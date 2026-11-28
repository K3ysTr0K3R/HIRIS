"""Log-based (Sigma-style) brute-force detection across services.

Each log source is tracked by a byte offset (for files) or a timestamp
watermark (for journalctl), so the same failure is reported exactly once.

Supported sources (each optional; absent files are skipped):
  - sshd / pam_unix:       failed password / invalid user / auth failure
  - nginx / apache:        401/403 floods per client IP
  - postgresql:            FATAL: password authentication failed
                           (requires log_line_prefix with %h, e.g.
                            '%m [%p] %q%u@%d %h ')
  - mysql:                 Access denied for user ...@'host'
  - vsftpd / proftpd:      FAIL LOGIN
"""
from __future__ import annotations

import logging
import re
import subprocess
from collections import defaultdict
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from pathlib import Path
from typing import Iterable

from ..config import Config
from ..models import Finding, Severity

log = logging.getLogger(__name__)

# Timestamp formats, tried in order.
_ISO_SPACE_TS = re.compile(r'^(\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2})')
_JOURNAL_TS   = re.compile(r'^(\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2})')
_SYSLOG_TS    = re.compile(r'^(\w{3}\s+\d+\s+\d{2}:\d{2}:\d{2})')
_NGINX_TS     = re.compile(r'^(\d{4}/\d{2}/\d{2} \d{2}:\d{2}:\d{2})')


@dataclass(frozen=True)
class _Pattern:
    regex: re.Pattern[str]
    port: int
    ip_group: int = 1


_PATTERNS: tuple[_Pattern, ...] = (
    # --- sshd / pam (port 22) ---
    _Pattern(re.compile(r'Failed password for (?:invalid user )?\S+ from (\S+)'), 22),
    _Pattern(re.compile(r'Invalid user \S+ from (\S+)'), 22),
    _Pattern(re.compile(r'authentication failure.*rhost=(\S+)'), 22),
    _Pattern(re.compile(r'Connection closed by authenticating user \S+ (\S+)'), 22),
    _Pattern(re.compile(r'pam_unix\([^)]+\): authentication failure.*rhost=(\S+)'), 22),

    # --- nginx / apache 401/403 ---
    _Pattern(re.compile(r'client: (\S+).*returned 40[13]'), 80),
    _Pattern(re.compile(r'\[error\].*client: (\S+)'), 80),

    # --- postgres (needs %h in log_line_prefix) ---
    _Pattern(
        re.compile(r'\S+@\S+\s+(\S+)\s+FATAL:\s+password authentication failed'),
        5432,
    ),
    _Pattern(
        re.compile(r'FATAL:.*password authentication failed.*host=([^\s,"]+)'),
        5432,
    ),

    # --- mysql ---
    _Pattern(re.compile(r"Access denied for user '[^']*'@'([^']+)'"), 3306),

    # --- ftp ---
    _Pattern(re.compile(r'FAIL LOGIN.*from (\S+)'), 21),
    _Pattern(re.compile(r'USER .* failed.*from (\S+)'), 21),
)


@dataclass
class LogCursor:
    file_offsets: dict[str, int] = field(default_factory=dict)
    journal_watermark: datetime | None = None
    failures: dict[tuple[str, int], list[datetime]] = field(
        default_factory=lambda: defaultdict(list)
    )


def _parse_ts(line: str) -> datetime | None:
    m = _ISO_SPACE_TS.match(line)
    if m:
        try:
            return datetime.strptime(m.group(1), "%Y-%m-%d %H:%M:%S")
        except ValueError:
            pass
    m = _JOURNAL_TS.match(line)
    if m:
        try:
            return datetime.fromisoformat(m.group(1))
        except ValueError:
            return None
    m = _SYSLOG_TS.match(line)
    if m:
        try:
            return datetime.strptime(
                f"{datetime.now().year} {m.group(1)}", "%Y %b %d %H:%M:%S"
            )
        except ValueError:
            return None
    m = _NGINX_TS.match(line)
    if m:
        try:
            return datetime.strptime(m.group(1), "%Y/%m/%d %H:%M:%S")
        except ValueError:
            return None
    return None


def _extract(line: str) -> tuple[str, int] | None:
    for p in _PATTERNS:
        m = p.regex.search(line)
        if m:
            try:
                ip = m.group(p.ip_group)
            except IndexError:
                continue
            if not ip:
                continue
            return ip, p.port
    return None


def _read_new_lines_from_file(path: Path, cursor: LogCursor) -> list[str]:
    key = str(path)
    offset = cursor.file_offsets.get(key, 0)
    try:
        size = path.stat().st_size
    except OSError:
        return []
    if size < offset:
        offset = 0
    if size == offset:
        return []
    try:
        with path.open(errors="replace") as f:
            f.seek(offset)
            lines = f.readlines()
            cursor.file_offsets[key] = f.tell()
    except OSError:
        return []
    return lines


def _read_new_lines_from_journal(cursor: LogCursor) -> list[str]:
    since_arg = "-1 hour"
    if cursor.journal_watermark is not None:
        since_arg = cursor.journal_watermark.strftime("%Y-%m-%d %H:%M:%S")
    try:
        out = subprocess.run(
            ["journalctl", "-u", "ssh", "-u", "sshd", "-u", "sshd.service",
             "-u", "postgresql", "-u", "mysql", "-u", "nginx",
             "--no-pager", "--output=short-iso", "--since", since_arg],
            capture_output=True, text=True, timeout=10, check=False,
        ).stdout
    except (OSError, subprocess.SubprocessError):
        return []

    lines: list[str] = []
    newest: datetime | None = None
    for line in out.splitlines():
        ts = _parse_ts(line)
        if ts is None:
            continue
        if cursor.journal_watermark is not None and ts <= cursor.journal_watermark:
            continue
        lines.append(line)
        if newest is None or ts > newest:
            newest = ts
    if newest is not None:
        cursor.journal_watermark = newest
    return lines


def _log_paths(cfg: Config) -> dict[int, Path]:
    paths: dict[int, Path] = {22: Path(cfg.auth_log_path)}
    raw = cfg.auth_log_paths
    items = raw.items() if hasattr(raw, "items") else raw
    for k, v in items:
        try:
            paths[int(k)] = Path(v)
        except (TypeError, ValueError):
            log.warning("ignoring bad auth_log_paths entry",
                        extra={"key": k, "value": v})
    return paths


def _iter_new_failures(
    cfg: Config, cursor: LogCursor
) -> Iterable[tuple[datetime, str, int]]:
    any_file = False
    for _port, path in _log_paths(cfg).items():
        if not path.is_file():
            continue
        any_file = True
        for line in _read_new_lines_from_file(path, cursor):
            hit = _extract(line)
            if not hit:
                continue
            ip, p = hit
            ts = _parse_ts(line)
            if ts is None:
                continue
            yield ts, ip, p

    if not any_file:
        for line in _read_new_lines_from_journal(cursor):
            hit = _extract(line)
            if not hit:
                continue
            ip, p = hit
            ts = _parse_ts(line)
            if ts is None:
                continue
            yield ts, ip, p


def detect_auth_brute(cfg: Config, cursor: LogCursor | None = None) -> list[Finding]:
    if cursor is None:
        cursor = LogCursor()
    threshold = cfg.ssh_brute_threshold
    window_sec = cfg.ssh_brute_window_sec
    window = timedelta(seconds=window_sec)
    now = datetime.now()

    new_failures = list(_iter_new_failures(cfg, cursor))
    for ts, ip, port in new_failures:
        cursor.failures[(ip, port)].append(ts)

    cutoff = now - window
    for key in list(cursor.failures.keys()):
        cursor.failures[key] = [t for t in cursor.failures[key] if t >= cutoff]
        if not cursor.failures[key]:
            del cursor.failures[key]

    findings: list[Finding] = []
    for (ip, port), stamps in cursor.failures.items():
        if len(stamps) < threshold:
            continue
        new_for_key = [ts for ts, i, p in new_failures if i == ip and p == port]
        if not new_for_key:
            continue
        stamps_sorted = sorted(stamps)
        hit = False
        for i in range(len(stamps_sorted) - threshold + 1):
            if stamps_sorted[i + threshold - 1] - stamps_sorted[i] <= window:
                hit = True
                break
        if not hit:
            continue
        service = _SERVICE_NAMES.get(port, f"port {port}")
        findings.append(Finding(
            id="ssh_bruteforce" if port == 22 else "auth_bruteforce",
            severity=Severity.HIGH,
            title=f"{service} brute force from {ip}",
            detail=(
                f"{len(stamps)} failed auth attempts from {ip} on port {port} "
                f"in {window_sec}s; {len(new_for_key)} new this cycle"
            ),
            remotes=(ip,),
            evidence={
                "source_ip": ip,
                "port": port,
                "service": service,
                "total_in_window": len(stamps),
                "new_this_cycle": len(new_for_key),
                "threshold": threshold,
                "window_sec": window_sec,
                "first_seen": stamps_sorted[0].isoformat(),
                "last_seen": stamps_sorted[-1].isoformat(),
            },
        ))
    return findings


_SERVICE_NAMES: dict[int, str] = {
    21: "FTP",
    22: "SSH",
    80: "HTTP",
    443: "HTTPS",
    3306: "MySQL",
    5432: "PostgreSQL",
    3389: "RDP",
}


def detect(
    procs: dict, cfg: Config, cursor: LogCursor | None = None
) -> list[Finding]:
    findings = detect_auth_brute(cfg, cursor)
    log.info("log detector finished",
             extra={"findings": len(findings),
                    "services": sorted({f.evidence.get("port")
                                        for f in findings})})
    return findings

#!/usr/bin/env python3
import os
import time
import logging

from pathlib import Path
from ..config import Config
from collections.abc import Mapping
from ..models import Finding, Process, Severity

log = logging.getLogger(__name__)

persist_dirs = ["/etc/cron.d", "/etc/cron.hourly", "/etc/cron.daily", "/etc/cron.weekly", "/etc/cron.monthly", "/var/spool/cron", "/var/spool/cron/crontabs", "/etc/systemd/system"]
authorized_keys_dirs = ["/root", "/home"]

noise_substrings = ("systemd-rfkill", "systemd-logind", "systemd-timesyncd", "systemd-networkd", "systemd-resolved")


def _collect_targets() -> list[Path]:
    targets: list[Path] = []
    for base in persist_dirs:
        root = Path(base)
        if not root.is_dir():
            continue
        for dirpath, _dirs, files in os.walk(root, onerror=lambda _e: None):
            targets.extend(Path(dirpath) / f for f in files)
    for base in authorized_keys_dirs:
        root = Path(base)
        if not root.is_dir():
            continue
        try:
            entries = list(root.iterdir())
        except OSError as exc:
            log.debug("skipping unreadable dir", extra={"path": str(root), "error": str(exc)})
            continue
        for entry in entries:
            try:
                if not entry.is_dir():
                    continue
            except OSError:
                continue
            ak = entry / ".ssh" / "authorized_keys"
            try:
                if ak.is_file():
                    targets.append(ak)
            except OSError:
                continue
    return targets


def _is_masked(path: Path) -> bool:

    try:
        return path.is_symlink() and os.readlink(path) == "/dev/null"
    except OSError:
        return False


def detect(procs: Mapping[int, Process], cfg: Config) -> list[Finding]:
    findings: list[Finding] = []
    cutoff = time.time() - cfg.persistence_window_days * 86400
    for path in _collect_targets():
        if any(s in path.name for s in noise_substrings):
            continue
        if _is_masked(path):
            continue
        try:
            mtime = path.lstat().st_mtime
        except OSError:
            continue
        if mtime < cutoff:
            continue
        findings.append(Finding(id="recent_persistence", severity=Severity.LOW, title="Recently modified persistence file", detail=(f"{path} modified {time.strftime('%Y-%m-%d %H:%M', time.localtime(mtime))}"), evidence={"path": str(path), "mtime": mtime}))
    log.info("persistence detector finished", extra={"findings": len(findings)})
    return findings

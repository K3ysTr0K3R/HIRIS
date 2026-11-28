"""Recently modified persistence files (cron, systemd, authorized_keys)."""
from __future__ import annotations

import logging
import os
import time
from pathlib import Path
from typing import Mapping

from ..config import Config
from ..models import Finding, Process, Severity

log = logging.getLogger(__name__)

PERSIST_DIRS = [
    "/etc/cron.d", "/etc/cron.hourly", "/etc/cron.daily",
    "/etc/cron.weekly", "/etc/cron.monthly",
    "/var/spool/cron", "/var/spool/cron/crontabs",
    "/etc/systemd/system",
]
AUTHORIZED_KEYS_DIRS = ["/root", "/home"]

# distro-shipped units that legitimately rewrite themselves on boot/reload.
NOISE_SUBSTRINGS = (
    "systemd-rfkill",
    "systemd-logind",
    "systemd-timesyncd",
    "systemd-networkd",
    "systemd-resolved",
)


def _collect_targets() -> list[Path]:
    targets: list[Path] = []
    for base in PERSIST_DIRS:
        root = Path(base)
        if not root.is_dir():
            continue
        for dirpath, _dirs, files in os.walk(root, onerror=lambda _e: None):
            targets.extend(Path(dirpath) / f for f in files)
    for base in AUTHORIZED_KEYS_DIRS:
        root = Path(base)
        if not root.is_dir():
            continue
        try:
            entries = list(root.iterdir())
        except OSError as exc:
            log.debug("skipping unreadable dir",
                      extra={"path": str(root), "error": str(exc)})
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
    """A symlink to /dev/null is systemd's 'masked' marker, not persistence."""
    try:
        return path.is_symlink() and os.readlink(path) == "/dev/null"
    except OSError:
        return False


def detect(procs: Mapping[int, Process], cfg: Config) -> list[Finding]:
    findings: list[Finding] = []
    cutoff = time.time() - cfg.persistence_window_days * 86400
    for path in _collect_targets():
        if any(s in path.name for s in NOISE_SUBSTRINGS):
            continue
        if _is_masked(path):
            continue
        try:
            # lstat(), not stat(): we want the link's own mtime, not its target's.
            mtime = path.lstat().st_mtime
        except OSError:
            continue
        if mtime < cutoff:
            continue
        findings.append(Finding(
            id="recent_persistence",
            severity=Severity.LOW,
            title="Recently modified persistence file",
            detail=(
                f"{path} modified "
                f"{time.strftime('%Y-%m-%d %H:%M', time.localtime(mtime))}"
            ),
            evidence={"path": str(path), "mtime": mtime},
        ))
    log.info("persistence detector finished", extra={"findings": len(findings)})
    return findings

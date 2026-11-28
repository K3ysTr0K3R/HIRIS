"""Rootkit indicators: hidden PIDs, orphaned parents, ld.so.preload, hidden LKMs."""
from __future__ import annotations

import logging
import os
import subprocess
from pathlib import Path
from typing import Mapping

from .. import procfs
from ..config import Config
from ..models import Finding, Process, Severity

log = logging.getLogger(__name__)

PROC = Path("/proc")
SYS_MODULE = Path("/sys/module")


def _ps_pids() -> set[int] | None:
    try:
        out = subprocess.run(
            ["ps", "-eo", "pid="],
            capture_output=True, text=True, timeout=5, check=False,
        ).stdout
    except (OSError, subprocess.SubprocessError):
        return None
    return {int(x) for x in out.split() if x.strip().isdigit()}


def _hidden_processes(procs: Mapping[int, Process]) -> list[Finding]:
    ps = _ps_pids()
    if ps is None:
        log.warning("ps unavailable; skipping hidden-process check")
        return []
    hidden = set(procs) - ps
    confirmed = [p for p in hidden if procfs.read_text(PROC / str(p) / "status")]
    if not confirmed:
        return []
    return [Finding(
        id="hidden_process",
        severity=Severity.CRITICAL,
        title="Processes visible in /proc but not in ps",
        detail="Possible rootkit hiding processes from userspace tools.",
        pids=tuple(confirmed),
        evidence={"pids": confirmed},
    )]


def _hidden_parents(procs: Mapping[int, Process]) -> list[Finding]:
    orphans = [(pid, p.ppid) for pid, p in procs.items()
               if p.ppid != 0 and p.ppid not in procs]
    if not orphans:
        return []
    return [Finding(
        id="hidden_parent",
        severity=Severity.HIGH,
        title="Processes reference a parent PID that does not exist",
        detail="PPid points to a missing /proc entry; the parent is likely hidden.",
        pids=tuple(p for p, _ in orphans),
        evidence={"orphans": [{"pid": p, "missing_ppid": pp} for p, pp in orphans]},
    )]


def _ld_preload() -> list[Finding]:
    content = procfs.read_text(Path("/etc/ld.so.preload")).strip()
    if not content:
        return []
    return [Finding(
        id="ld_preload",
        severity=Severity.CRITICAL,
        title="/etc/ld.so.preload is set",
        detail="A library is force-loaded into every process (classic rootkit hook).",
        evidence={"path": "/etc/ld.so.preload", "content": content},
    )]


def _hidden_lkms() -> list[Finding]:
    """Only loaded modules (those with a `refcnt` file) should appear in
    /proc/modules. If one is missing from /proc/modules but present in
    /sys/module *and* loaded, it has been hidden from userspace."""
    proc_mods = {
        ln.split()[0]
        for ln in procfs.read_text(Path("/proc/modules")).splitlines()
        if ln.split()
    }
    hidden: list[str] = []
    try:
        for name in os.listdir(SYS_MODULE):
            if not (SYS_MODULE / name / "refcnt").exists():
                # No refcnt => not a loaded module (built-in or param-only node).
                continue
            if name not in proc_mods:
                hidden.append(name)
    except OSError:
        return []
    if not hidden:
        return []
    return [Finding(
        id="hidden_module",
        severity=Severity.CRITICAL,
        title="Loaded kernel modules absent from /proc/modules",
        detail="A module is loaded in the kernel but hidden from /proc/modules.",
        evidence={"modules": hidden},
    )]


def detect(procs: Mapping[int, Process], cfg: Config) -> list[Finding]:
    findings: list[Finding] = []
    findings += _hidden_processes(procs)
    findings += _hidden_parents(procs)
    findings += _ld_preload()
    findings += _hidden_lkms()
    log.info("rootkit detector finished", extra={"findings": len(findings)})
    return findings

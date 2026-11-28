"""Suspicious binaries: deleted executables, world-writable paths, optional YARA."""
from __future__ import annotations

import hashlib
import logging
from pathlib import Path
from typing import Mapping

from .. import procfs
from ..config import Config
from ..models import Finding, Process, Severity

log = logging.getLogger(__name__)

SUSPICIOUS_EXEC_DIRS = ("/tmp/", "/dev/shm/", "/var/tmp/", "/run/shm/")


def _deleted_and_suspicious(procs: Mapping[int, Process]) -> list[Finding]:
    findings: list[Finding] = []
    for pid, proc in procs.items():
        exe = proc.exe
        if not exe:
            continue
        if exe.endswith(" (deleted)"):
            findings.append(Finding(
                id="deleted_exe",
                severity=Severity.HIGH,
                title=f"Process {pid} ({proc.comm}) is running a deleted binary",
                detail="Binary was unlinked after execution - common malware tactic.",
                pids=(pid,),
                ttys=(proc.tty,) if proc.tty else (),
                evidence={"exe": exe, "cmdline": proc.cmdline},
            ))
        if exe.startswith(SUSPICIOUS_EXEC_DIRS):
            findings.append(Finding(
                id="suspicious_exec_path",
                severity=Severity.MEDIUM,
                title=f"Process {pid} ({proc.comm}) executes from a world-writable dir",
                detail=f"Binary path: {exe}",
                pids=(pid,),
                ttys=(proc.tty,) if proc.tty else (),
                evidence={"exe": exe, "cmdline": proc.cmdline},
            ))
    return findings


def _yara(procs: Mapping[int, Process], rules_path: Path) -> list[Finding]:
    try:
        import yara  # type: ignore[import-not-found]
    except ImportError:
        log.warning("yara-python not installed; skipping YARA scan")
        return []
    try:
        rules = yara.compile(filepath=str(rules_path))
    except Exception as exc:  # noqa: BLE001
        log.error("YARA compile failed", extra={"error": str(exc)})
        return [Finding(id="yara_error", severity=Severity.INFO,
                        title="YARA rules failed to compile", detail=str(exc))]
    findings: list[Finding] = []
    for pid, proc in procs.items():
        data = procfs.read_bytes(Path(f"/proc/{pid}/exe"))
        if not data:
            continue
        try:
            matches = rules.match(data=data)
        except Exception:  # noqa: BLE001
            continue
        for m in matches:
            findings.append(Finding(
                id="yara_match",
                severity=Severity.CRITICAL,
                title=f"YARA rule '{m.rule}' matched process {pid} ({proc.comm})",
                detail="Binary matches a known-bad signature.",
                pids=(pid,),
                ttys=(proc.tty,) if proc.tty else (),
                evidence={"rule": m.rule, "sha256": hashlib.sha256(data).hexdigest()},
            ))
    return findings


def detect(procs: Mapping[int, Process], cfg: Config) -> list[Finding]:
    findings = _deleted_and_suspicious(procs)
    if cfg.yara_rules and cfg.yara_rules.is_file():
        findings += _yara(procs, cfg.yara_rules)
    log.info("artifacts detector finished", extra={"findings": len(findings)})
    return findings

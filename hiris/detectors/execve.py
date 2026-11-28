"""Detect suspicious execve events from the audit stream (IPS path)."""
from __future__ import annotations

import logging
from typing import Iterable, Mapping

from ..audit import ExecEvent
from ..config import Config
from ..models import Finding, Process, Severity

log = logging.getLogger(__name__)

SHELLS = {"bash", "sh", "dash", "zsh", "ksh", "mksh", "fish", "ash"}
SUSPICIOUS_DIRS = ("/tmp/", "/dev/shm/", "/var/tmp/", "/run/shm/")
WEB_SERVERS = {"nginx", "apache2", "httpd", "php-fpm", "php-fpm8",
               "gunicorn", "uwsgi", "node", "caddy"}
NET_TOOLS = {"nc", "ncat", "netcat", "socat", "telnet", "curl", "wget"}


def detect_events(
    events: Iterable[ExecEvent],
    cfg: Config,
    procs: Mapping[int, Process] | None = None,
) -> list[Finding]:
    findings: list[Finding] = []
    for ev in events:
        comm = ev.comm.lower()
        exe = ev.exe or ""
        argv0 = (ev.argv[0] if ev.argv else "")
        parent_comm = ""
        if procs is not None and ev.ppid in procs:
            parent_comm = procs[ev.ppid].comm.lower()

        # 1) Web server spawning a shell/net tool — highest signal.
        if parent_comm in WEB_SERVERS and comm in (SHELLS | NET_TOOLS):
            findings.append(Finding(
                id="execve_web_spawn",
                severity=Severity.CRITICAL,
                title=f"Web server spawned {ev.comm}",
                detail=(
                    f"{ev.comm} ({ev.pid}) exec'd by {parent_comm} ({ev.ppid}); "
                    f"argv0={argv0}"
                ),
                pids=(ev.pid,),
                evidence=ev.to_dict(),
            ))

        # 2) Execution from a world-writable dir.
        if any(exe.startswith(d) for d in SUSPICIOUS_DIRS):
            findings.append(Finding(
                id="execve_suspicious_path",
                severity=Severity.HIGH,
                title=f"Executable started from {exe.split('/')[1]}",
                detail=f"{ev.comm} ({ev.pid}) exe={exe} argv={argv0}",
                pids=(ev.pid,),
                evidence=ev.to_dict(),
            ))

        # 3) Any shell exec with a parent. Kept for AUTO_RESPOND_IDS compat;
        # the web-server case above is a stronger, more targeted signal.
        if comm in SHELLS and ev.ppid:
            findings.append(Finding(
                id="execve_shell_from_parent",
                severity=Severity.HIGH,
                title=f"Shell exec: {ev.comm}",
                detail=(
                    f"{ev.comm} ({ev.pid}) from ppid {ev.ppid}"
                    + (f" ({parent_comm})" if parent_comm else "")
                ),
                pids=(ev.pid,),
                evidence=ev.to_dict(),
            ))
    return findings

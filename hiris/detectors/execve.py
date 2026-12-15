#!/usr/bin/env python3
import logging

from ..config import Config
from ..audit import ExecEvent
from collections.abc import Iterable, Mapping
from ..models import Finding, Process, Severity

log = logging.getLogger(__name__)

shell_names = {"bash", "sh", "dash", "zsh", "ksh", "mksh", "fish", "ash"}
suspicious_dirs = ("/tmp/", "/dev/shm/", "/var/tmp/", "/run/shm/")
web_servers = {"nginx", "apache2", "httpd", "php-fpm", "php-fpm8", "gunicorn", "uwsgi", "node", "caddy"}
net_tools = {"nc", "ncat", "netcat", "socat", "telnet", "curl", "wget"}


def detect_events(events: Iterable[ExecEvent], cfg: Config, procs: Mapping[int, Process] | None = None) -> list[Finding]:
    findings: list[Finding] = []
    for ev in events:
        comm = ev.comm.lower()
        exe = ev.exe or ""
        argv0 = ev.argv[0] if ev.argv else ""
        parent_comm = ""
        if procs is not None and ev.ppid in procs:
            parent_comm = procs[ev.ppid].comm.lower()

        if parent_comm in web_servers and comm in (shell_names | net_tools):
            findings.append(Finding(id="execve_web_spawn", severity=Severity.CRITICAL, title=f"Web server spawned {ev.comm}", detail=(f"{ev.comm} ({ev.pid}) exec'd by {parent_comm} ({ev.ppid}); argv0={argv0}"), pids=(ev.pid,), evidence=ev.to_dict()))

        if any(exe.startswith(d) for d in suspicious_dirs):
            findings.append(Finding(id="execve_suspicious_path", severity=Severity.HIGH, title=f"Executable started from {exe.split('/')[1]}", detail=f"{ev.comm} ({ev.pid}) exe={exe} argv={argv0}", pids=(ev.pid,), evidence=ev.to_dict()))

        if comm in shell_names and ev.ppid:
            findings.append(Finding(id="execve_shell_from_parent", severity=Severity.HIGH, title=f"Shell exec: {ev.comm}", detail=(f"{ev.comm} ({ev.pid}) from ppid {ev.ppid}" + (f" ({parent_comm})" if parent_comm else "")), pids=(ev.pid,), evidence=ev.to_dict()))
    return findings

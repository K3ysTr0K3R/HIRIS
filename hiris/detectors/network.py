"""Reverse shells and interactive remote sockets."""
from __future__ import annotations

import logging
from typing import Mapping

from ..config import Config
from ..models import Finding, Process, Severity

log = logging.getLogger(__name__)

SHELLS = {
    "bash", "sh", "dash", "zsh", "ksh", "ksh93", "mksh",
    "fish", "ash", "busybox", "csh", "tcsh",
}
INTERPRETERS = {"python", "python3", "perl", "ruby", "php", "node", "lua"}


def detect(procs: Mapping[int, Process], cfg: Config) -> list[Finding]:
    findings: list[Finding] = []
    for pid, proc in procs.items():
        if not proc.sockets:
            continue

        # Collect the *relevant* sockets once, per PID.
        established = [
            (fd, sock) for fd, sock in proc.sockets.items()
            if sock.state == "ESTABLISHED"
            and not (cfg.ignore_loopback and not sock.is_remote)
        ]
        if not established:
            continue

        std_fds = [fd for fd, _ in established if fd in ("0", "1", "2")]
        comm = proc.comm.lower()

        if std_fds:
            # Pick the first std socket's remote for the finding; they all
            # point at the same listener in a real reverse shell.
            _, sock = next((fd, s) for fd, s in established if fd in ("0", "1", "2"))
            raddr, rport = sock.remote
            findings.append(Finding(
                id="interactive_socket",
                severity=Severity.HIGH,
                title=f"{proc.comm} ({pid}) has remote I/O over a socket",
                detail=f"fds {std_fds} are live sockets to {raddr}:{rport}.",
                pids=(pid,),
                ttys=(proc.tty,) if proc.tty else (),
                remotes=(raddr,),
                evidence={"fds": std_fds,
                          "remote": [raddr, rport],
                          "cmdline": proc.cmdline},
            ))
        elif comm in SHELLS or comm in INTERPRETERS:
            fd, sock = established[0]
            raddr, rport = sock.remote
            findings.append(Finding(
                id="reverse_shell",
                severity=Severity.MEDIUM,
                title=f"{proc.comm} ({pid}) holds a remote socket",
                detail=f"Interpreter/shell with socket fd {fd} to {raddr}:{rport}.",
                pids=(pid,),
                ttys=(proc.tty,) if proc.tty else (),
                remotes=(raddr,),
                evidence={"fd": fd, "remote": [raddr, rport],
                          "cmdline": proc.cmdline},
            ))

    log.info("network detector finished", extra={"findings": len(findings)})
    return findings

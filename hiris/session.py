#!/usr/bin/env python3
import os
import logging

from .config import Config
from typing import Mapping
from .guard import is_blockable, own_ssh_source_ips
from .models import Finding, Process, ResponsePlan, Severity

log = logging.getLogger(__name__)

network_session_leaders = {"sshd", "login", "getty", "systemd-logind"}


class Protector:
    def __init__(self, procs: Mapping[int, Process]) -> None:
        self.own_pid = os.getpid()
        self.chain: set[int] = set()
        pid = self.own_pid
        while pid and pid != 1:
            self.chain.add(pid)
            proc = procs.get(pid)
            if not proc:
                break
            pid = proc.ppid
        self.chain.add(1)
        own = procs.get(self.own_pid)
        self.own_tty = own.tty if own else ""
        self.own_session = own.session if own else 0

    def is_protected(self, pid: int, proc: Process) -> bool:
        if pid in (1, self.own_pid) or pid in self.chain:
            return True
        if self.own_tty and proc.tty == self.own_tty:
            return True
        if self.own_session and proc.session == self.own_session:
            return True
        return False


def build_plan(findings: list[Finding], procs: Mapping[int, Process], protector: Protector, cfg: Config | None = None) -> ResponsePlan:
    operator_ips = own_ssh_source_ips()
    if operator_ips:
        log.info("operator SSH source IPs detected", extra={"ips": sorted(operator_ips)})

    protected_uids = cfg.protected_uids if cfg else frozenset()
    protected_ttys = cfg.protected_ttys if cfg else frozenset()

    ips: set[str] = set()
    ttys: set[str] = set()
    freeze: set[int] = set()
    quarantine: set[int] = set()

    for f in findings:
        if f.severity not in (Severity.CRITICAL, Severity.HIGH):
            continue

        if f.remotes and all(r in operator_ips for r in f.remotes):
            log.critical("Lane C: finding only touches operator's SSH source; not enforcing", extra={"finding": f.id, "remotes": list(f.remotes)})
            continue

        for remote in f.remotes:
            if remote in operator_ips:
                log.critical("Lane C remote: not blocking", extra={"finding": f.id, "remote": remote})
            elif is_blockable(remote):
                ips.add(remote)
            else:
                log.info("Lane B remote: freeze-only (no IP block)", extra={"finding": f.id, "remote": remote})

        for pid in f.pids:
            proc = procs.get(pid)
            if not proc or protector.is_protected(pid, proc):
                log.info("skipping protected pid", extra={"pid": pid})
                continue
            if proc.uid in protected_uids:
                log.info("skipping protected uid", extra={"pid": pid, "uid": proc.uid})
                continue
            if proc.tty and proc.tty in protected_ttys:
                log.info("skipping protected tty", extra={"pid": pid, "tty": proc.tty})
                continue
            freeze.add(pid)
            quarantine.add(pid)
            if proc.tty:
                ttys.add(proc.tty)
            leader = procs.get(proc.session)
            if leader and not protector.is_protected(leader.pid, leader) and any(leader.comm.startswith(n) for n in network_session_leaders):
                freeze.add(leader.pid)

    return ResponsePlan(isolate_ips=tuple(sorted(ips)), freeze_pids=tuple(sorted(freeze)), kill_ttys=tuple(sorted(ttys)), quarantine_pids=tuple(sorted(quarantine)))

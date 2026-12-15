#!/usr/bin/env python3
import time

from ..config import Config
from .shells import _norm_ip
from dataclasses import dataclass
from collections.abc import Mapping
from ..guard import is_protected_comm
from ..models import Finding, Process, Severity

brute_ids = frozenset({"auth_bruteforce", "ssh_bruteforce"})
descendant_depth = 3


@dataclass
class BruteRecord:
    ip: str
    port: int
    service: str
    source_finding: str
    first_seen: float
    last_seen: float
    attempts: int


def record_bruteforce(findings: list[Finding], brute: dict[tuple[str, int], BruteRecord]) -> None:

    now = time.monotonic()
    for f in findings:
        if f.id not in brute_ids:
            continue
        port = _port_of(f)
        if port is None:
            continue
        attempts = f.evidence.get("total_in_window", 0)
        service = str(f.evidence.get("service", "ssh" if port == 22 else port))
        for raw_ip in f.remotes:
            ip = _norm_ip(raw_ip)
            rec = brute.get((ip, port))
            if rec is None:
                brute[(ip, port)] = BruteRecord(ip, port, service, f.id, now, now, attempts if isinstance(attempts, int) else 0)
            else:
                rec.last_seen = now
                if isinstance(attempts, int):
                    rec.attempts = max(rec.attempts, attempts)


def expire(brute: dict[tuple[str, int], BruteRecord], window_sec: float) -> None:
    now = time.monotonic()
    for key in [k for k, r in brute.items() if now - r.last_seen > window_sec]:
        del brute[key]


def _port_of(f: Finding) -> int | None:
    port = f.evidence.get("port")
    if port is None:
        return 22 if f.id == "ssh_bruteforce" else None
    try:
        return int(port)
    except (TypeError, ValueError):
        return None


def _children(procs: Mapping[int, Process]) -> dict[int, list[int]]:
    out: dict[int, list[int]] = {}
    for pid, p in procs.items():
        out.setdefault(p.ppid, []).append(pid)
    return out


def _targets(holder: Process, procs: Mapping[int, Process], kids: dict[int, list[int]]) -> list[int]:

    if not is_protected_comm(holder.comm):
        return [holder.pid]
    out: list[int] = []
    frontier = [holder.pid]
    for _ in range(descendant_depth):
        nxt: list[int] = []
        for pid in frontier:
            for c in kids.get(pid, []):
                proc = procs.get(c)
                if proc is None:
                    continue
                if is_protected_comm(proc.comm):
                    nxt.append(c)
                else:
                    out.append(c)
                    nxt.append(c)
        frontier = nxt
    return out


def detect(brute: Mapping[tuple[str, int], BruteRecord], procs: Mapping[int, Process], cfg: Config) -> list[Finding]:
    if not brute:
        return []
    kids = _children(procs)
    findings: list[Finding] = []
    for pid, proc in procs.items():
        for s in proc.sockets.values():
            if s.state != "ESTABLISHED":
                continue
            ip = _norm_ip(s.remote[0])
            rec = brute.get((ip, s.local[1]))
            if rec is None:
                continue
            targets = _targets(proc, procs, kids)
            if not targets:
                continue
            findings.append(Finding(id="bruteforce_then_session", severity=Severity.CRITICAL, title=(f"Brute force succeeded: {rec.service} session from {ip} (pid {pid})"), detail=(f"{ip} brute-forced port {rec.port} ({rec.attempts or 'several'} failed attempts), and now holds an established session to it: {proc.comm} pid {pid}. The guess probably worked."), pids=tuple(sorted(targets)), remotes=(ip,), evidence={"session_pid": pid, "session_comm": proc.comm, "session_cmdline": proc.cmdline[:200], "brute_port": rec.port, "brute_attempts": rec.attempts, "brute_finding": rec.source_finding, "brute_age_sec": round(time.monotonic() - rec.first_seen)}))
            break
    return findings

#!/usr/bin/env python3
import time
import signal
import logging

from . import procfs
from .audit import tail
from .config import Config
from .models import Process
from .responder import execute
from .collector import snapshot
from .session import Protector, build_plan
from .detectors.execve import detect_events

log = logging.getLogger(__name__)


def _process_from_event(ev, procs: dict[int, Process]) -> Process:
    st = procfs.parse_stat(ev.pid) or {}
    return Process(pid=ev.pid, comm=ev.comm, ppid=ev.ppid, uid=ev.uid, session=int(st.get("session", 0)), tty=procfs.tty_of(ev.pid), exe=ev.exe, cmdline=" ".join(ev.argv), sockets={})


def _ensure_ancestors(pid: int, procs: dict[int, Process], depth: int = 64) -> None:

    cur = pid
    for _ in range(depth):
        if cur in procs:
            ppid = procs[cur].ppid
        else:
            st = procfs.parse_stat(cur)
            if st is None:
                return
            ppid = int(st["ppid"])
            procs[cur] = Process(pid=cur, comm=str(st["comm"]), ppid=ppid, uid=-1, session=int(st["session"]), tty="", exe="", cmdline="", sockets={})
        if ppid == 0:
            return
        cur = ppid


class AuditIPS:
    def __init__(self, cfg: Config, *, auto_respond: bool = False, break_glass: bool = False, kill: bool = False, max_runtime: float | None = None):
        self.cfg = cfg
        self.auto_respond = auto_respond
        self.break_glass = break_glass
        self.kill = kill
        self.max_runtime = max_runtime
        self._running = False

    def run(self) -> int:
        self._running = True
        signal.signal(signal.SIGINT, lambda *_: setattr(self, "_running", False))
        signal.signal(signal.SIGTERM, lambda *_: setattr(self, "_running", False))
        deadline = time.monotonic() + self.max_runtime if self.max_runtime else None
        log.info("audit IPS starting", extra={"auto_respond": self.auto_respond, "kill": self.kill, "max_runtime": self.max_runtime})
        baseline = snapshot()
        try:
            for ev in tail():
                if not self._running:
                    break
                if deadline and time.monotonic() >= deadline:
                    break

                findings = detect_events([ev], self.cfg, procs=baseline)
                if not findings:
                    continue
                for f in findings:
                    print(f"[{f.severity.value.upper():8}] {f.title}\n           {f.detail}")
                if not self.auto_respond:
                    continue

                procs = dict(baseline)
                procs[ev.pid] = _process_from_event(ev, procs)
                _ensure_ancestors(ev.pid, procs)

                protector = Protector(procs)
                plan = build_plan(findings, procs, protector, cfg=self.cfg)
                if not plan.freeze_pids and not plan.isolate_ips:
                    continue

                result = execute(plan, self.cfg, procs, force=True, break_glass=self.break_glass, kill=self.kill)
                log.info("IPS response", extra={"result": result})
        finally:
            log.info("audit IPS stopping")
        return 0

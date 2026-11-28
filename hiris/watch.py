import os
import time
import signal
import logging

from pathlib import Path
from .config import Config
from datetime import datetime
from .responder import execute
from .collector import snapshot
from . import __version__, procfs, ui
from dataclasses import dataclass, field
from .detectors.log_rules import LogCursor
from .session import Protector, build_plan
from .detectors.correlate import BruteRecord
from .models import Finding, Process, Severity

log = logging.getLogger(__name__)

persistence_watch_dirs = ["/etc/cron.d", "/etc/cron.hourly", "/etc/cron.daily", "/etc/cron.weekly", "/etc/cron.monthly", "/var/spool/cron", "/var/spool/cron/crontabs", "/etc/systemd/system", "/root/.ssh", "/etc"]

auto_respond_ids = {"interactive_socket", "reverse_shell", "ld_preload", "hidden_process", "hidden_parent", "deleted_exe", "hidden_module", "execve_suspicious_path", "execve_shell_from_parent", "execve_web_spawn", "ssh_bruteforce", "auth_bruteforce", "shell_socket_stdio", "shell_parent_socket", "shell_web_parent", "shell_ssh_no_pty", "implant_socket", "shell_implant_parent", "shell_db_parent", "bruteforce_then_session", "memfd_exec", "memfd_mapped_exec", "anon_exec_socket"}


@dataclass
class WatchState:
    last_procs: dict[int, Process] = field(default_factory=dict)
    last_fire: dict[str, float] = field(default_factory=dict)
    log_cursor: LogCursor = field(default_factory=LogCursor)
    seen_events: int = 0
    total_findings: int = 0
    total_frozen: int = 0

    reported: set[tuple[str, tuple[tuple[int, int], ...]]] = field(default_factory=set)
    last_sweep: float = 0.0

    brute: dict[tuple[str, int], BruteRecord] = field(default_factory=dict)


class WatchDaemon:
    def __init__(self, cfg: Config, *, interval: float = 2.0, auto_respond: bool = False, break_glass: bool = False, kill: bool = False, max_runtime: float | None = None, network: bool = False, rules_path: str | None = None, interface: str = "any", sweep_interval: float = 60.0) -> None:
        self.cfg = cfg
        self.interval = interval
        self.auto_respond = auto_respond
        self.break_glass = break_glass
        self.kill = kill
        self.max_runtime = max_runtime
        self.network = network
        self.rules_path = rules_path
        self.interface = interface
        self.sweep_interval = sweep_interval
        self.state = WatchState()
        self._running = False
        self._inotify_fd: int | None = None
        self._libc = None
        self._wds: dict[int, str] = {}

    def _init_inotify(self) -> None:
        try:
            import ctypes
            import ctypes.util
        except ImportError:
            log.warning("ctypes unavailable; file watching disabled")
            return
        libc = ctypes.CDLL(ctypes.util.find_library("c"), use_errno=True)
        fd = libc.inotify_init1(0o4000 | 0o2000000)
        if fd < 0:
            log.warning("inotify_init1 failed; file watching disabled")
            return
        self._inotify_fd = fd
        self._libc = libc
        for base in persistence_watch_dirs:
            self._add_recursive(base)

    def _add_recursive(self, base: str) -> None:
        if not os.path.isdir(base):
            return
        mask = 0x2 | 0x4 | 0x8
        for root, _dirs, _files in os.walk(base):
            wd = self._libc.inotify_add_watch(self._inotify_fd, root.encode(), mask)
            if wd >= 0:
                self._wds[wd] = root

    def _drain_inotify(self) -> list[Finding]:
        if self._inotify_fd is None:
            return []
        findings: list[Finding] = []
        while True:
            try:
                data = os.read(self._inotify_fd, 4096)
            except BlockingIOError:
                break
            except OSError:
                break
            if not data:
                break
            n = len(data)
            offset = 0
            while offset + 16 <= n:
                wd = int.from_bytes(data[offset : offset + 4], "little")
                name_len = int.from_bytes(data[offset + 12 : offset + 16], "little")
                if offset + 16 + name_len > n:
                    break
                name = data[offset + 16 : offset + 16 + name_len].rstrip(b"\x00").decode(errors="replace")
                offset += 16 + name_len
                path = os.path.join(self._wds.get(wd, ""), name)
                if not path or not os.path.exists(path):
                    continue
                findings.append(Finding(id="file_modified", severity=Severity.LOW, title="Persistence file modified", detail=f"{path} changed (inotify)", evidence={"path": path, "watch_dir": self._wds.get(wd, "")}))
        return findings

    def _poll_procs(self, full: bool = False) -> list[Finding]:

        current = snapshot()
        new_pids = set(current) - set(self.state.last_procs)
        if new_pids:
            log.debug("new processes observed", extra={"count": len(new_pids), "pids": sorted(new_pids)[:20]})
        self.state.last_procs = current

        targets = set(current) if full else new_pids
        if full:
            log.info("full sweep", extra={"processes": len(current)})

        findings: list[Finding] = []

        if targets:
            from .detectors import artifacts, memory, network, shells

            sub = {pid: current[pid] for pid in targets if pid in current}
            detectors = (("network", lambda s: network.detect(s, self.cfg)), ("artifacts", lambda s: artifacts.detect(s, self.cfg)), ("shells", lambda s: shells.detect(s, self.cfg, all_procs=current)), ("memory", lambda s: memory.detect(s, self.cfg)))
            for name, fn in detectors:
                try:
                    findings += fn(sub)
                except Exception:
                    log.exception("detector failed in watcher", extra={"detector": name})

        from .detectors import log_rules

        try:
            findings += log_rules.detect(current, self.cfg, self.state.log_cursor)
        except Exception:
            log.exception("log detector failed")

        from .detectors import correlate

        try:
            correlate.record_bruteforce(findings, self.state.brute)
            correlate.expire(self.state.brute, self.cfg.correlation_window_sec)
            findings += correlate.detect(self.state.brute, current, self.cfg)
        except Exception:
            log.exception("correlation failed")

        findings = self._drop_already_reported(findings, current)

        now = time.monotonic()
        coalesced: list[Finding] = []
        for f in findings:
            ip_key = f.remotes[0] if f.remotes else ""
            key = f"{f.id}:{ip_key}:{','.join(map(str, f.pids))}"

            last = self.state.last_fire.get(key)
            if last is not None and now - last < 30:
                continue
            self.state.last_fire[key] = now
            coalesced.append(f)
        return coalesced

    def _drop_already_reported(self, findings: list[Finding], current: dict[int, Process]) -> list[Finding]:

        out: list[Finding] = []
        for f in findings:
            if not f.pids:
                out.append(f)
                continue
            ident = tuple(sorted((pid, self._starttime(pid)) for pid in f.pids))
            key = (f.id, ident)
            if key in self.state.reported:
                continue
            self.state.reported.add(key)
            out.append(f)

        self.state.reported = {k for k in self.state.reported if all(p in current for p, _ in k[1])}
        return out

    @staticmethod
    def _starttime(pid: int) -> int:
        st = procfs.parse_stat(pid)
        return int(st["starttime"]) if st else 0

    def _start_network_thread(self) -> None:
        import threading

        from .detectors.network_ids import detect_packets
        from .network.rules import load_rules
        from .network.source import capture

        if not self.rules_path:
            log.warning("network enabled without rules; skipping capture")
            return
        try:
            rules = load_rules(self.rules_path)
        except (OSError, FileNotFoundError) as exc:
            log.error("failed to load rules; network monitoring disabled", extra={"path": self.rules_path, "error": str(exc)})
            return
        if not rules:
            log.warning("rules file produced zero rules; network monitoring disabled", extra={"path": self.rules_path})
            return

        def _loop() -> None:
            log.info("network thread starting", extra={"interface": self.interface, "rules": len(rules)})
            try:
                for pkt in capture(self.interface):
                    if not self._running:
                        break
                    try:
                        findings = detect_packets([pkt], rules)
                    except Exception:
                        log.exception("network detector raised")
                        continue
                    if findings:
                        self._handle(findings)
            except Exception:
                log.exception("network capture thread crashed")
            finally:
                log.info("network thread stopped")

        threading.Thread(target=_loop, name="hiris-network", daemon=True).start()

    def run(self) -> int:
        self._init_inotify()
        self._running = True
        deadline = time.monotonic() + self.max_runtime if self.max_runtime else None
        signal.signal(signal.SIGINT, lambda *_: setattr(self, "_running", False))
        signal.signal(signal.SIGTERM, lambda *_: setattr(self, "_running", False))

        self.state.last_procs = snapshot()

        self.state.log_cursor.journal_watermark = datetime.now()
        try:
            paths = [Path(self.cfg.auth_log_path)]
            raw = self.cfg.auth_log_paths
            items = raw.items() if hasattr(raw, "items") else raw
            for _port, p in items:
                paths.append(Path(p))
            for path in paths:
                if path.is_file():
                    self.state.log_cursor.file_offsets[str(path)] = path.stat().st_size
        except OSError:
            pass

        mode = "watch · auto-respond" if self.auto_respond else "watch · alert-only"
        if self.kill:
            mode += " · kill"
        if self.sweep_interval > 0:
            mode += f" · sweep {self.sweep_interval:g}s"
        ui.print_banner(os.uname().nodename, mode, version=__version__, is_root=(os.geteuid() == 0), processes=len(self.state.last_procs))

        if self.network:
            self._start_network_thread()

        self.spinner = ui.Spinner()
        self.spinner.start()
        try:
            self._loop(deadline)
        finally:
            self.spinner.stop()

        log.info("watcher stopping", extra={"events": self.state.seen_events, "findings": self.state.total_findings})
        return 0

    def _wait(self, seconds: float, deadline: float | None) -> None:
        end = time.monotonic() + seconds
        while self._running and time.monotonic() < end:
            if deadline and time.monotonic() >= deadline:
                return
            sweep_in = max(0.0, self.sweep_interval - (time.monotonic() - self.state.last_sweep)) if self.sweep_interval > 0 else None
            self.spinner.tick(len(self.state.last_procs), self.state.total_findings, self.state.total_frozen, sweep_in)
            time.sleep(min(0.1, max(0.0, end - time.monotonic())))

    def _loop(self, deadline: float | None) -> None:
        while self._running:
            if deadline and time.monotonic() >= deadline:
                break
            findings: list[Finding] = []
            findings += self._drain_inotify()
            now = time.monotonic()

            full = self.state.last_sweep == 0.0 or (self.sweep_interval > 0 and now - self.state.last_sweep >= self.sweep_interval)
            try:
                findings += self._poll_procs(full=full)
                if full:
                    self.state.last_sweep = now
            except Exception:
                log.exception("poll failed")
            if findings:
                self.state.total_findings += len(findings)
                try:
                    self._handle(findings)
                except Exception:
                    log.exception("response failed")
            self._wait(self.interval, deadline)

    def _handle(self, findings: list[Finding]) -> None:
        spinner = getattr(self, "spinner", None)
        if spinner is None:
            self._respond(findings)
            return
        with spinner.lock:
            spinner.clear()
            self._respond(findings)

    def _respond(self, findings: list[Finding]) -> None:
        stamp = time.strftime("%H:%M:%S")
        for f in findings:
            ui.print_finding(f, timestamp=stamp)

        if not self.auto_respond:
            return

        eligible: list[Finding] = []
        for f in findings:
            if f.id in auto_respond_ids or (f.id == "db_superuser_session" and self.cfg.db_auto_respond):
                eligible.append(f)
            elif f.id.startswith("network_"):
                sid = f.evidence.get("sid")
                if sid in self.cfg.network_auto_respond_sids:
                    eligible.append(f)

        if not eligible:
            return

        procs = self.state.last_procs
        protector = Protector(procs)
        plan = build_plan(eligible, procs, protector, cfg=self.cfg)
        if not plan.freeze_pids and not plan.isolate_ips and not plan.kill_ttys:
            return

        log.info("auto-respond triggered", extra={"plan": plan.to_dict(), "finding_ids": [f.id for f in eligible]})
        result = execute(plan, self.cfg, procs, force=True, break_glass=self.break_glass, kill=self.kill)
        log.info("auto-respond result", extra={"result": result, "kill": self.kill, "break_glass": self.break_glass})
        if result.get("refused"):
            ui.print_refused(result.get("reasons", []))
            return
        self.state.total_frozen += sum(1 for a in result.get("actions", []) if a.get("type") == "freeze" and a.get("method") != "failed")
        ui.print_auto_respond(plan, result)

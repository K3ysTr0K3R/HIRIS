#!/usr/bin/env python3
import os
import time
import signal
import hashlib
import logging
import threading
import subprocess

from . import procfs
from typing import Any
from pathlib import Path
from .config import Config
from .journal import Journal
from .models import ResponsePlan
from .freezer import freeze_pid, thaw_entry
from .guard import is_blockable, is_protected_comm, own_pid_chain, preflight, safe_plan_filter

log = logging.getLogger(__name__)

system_bin_dirs = ("/bin/", "/usr/bin/", "/sbin/", "/usr/sbin/")
hiris_chain = "HIRIS"


def _run(cmd: list[str], *, actions: list[dict], journal: Journal, force: bool = True, reversible: list[str] | None = None) -> subprocess.CompletedProcess[str] | None:
    entry: dict[str, Any] = {"type": "cmd", "cmd": cmd, "executed": force}
    if reversible is not None:
        entry["reversible"] = reversible
    actions.append(entry)
    journal.append(entry)
    if not force:
        return None
    try:
        result = subprocess.run(cmd, capture_output=True, text=True, timeout=10, check=False)
    except (OSError, subprocess.SubprocessError) as exc:
        entry["error"] = str(exc)
        log.error("command failed", extra={"cmd": cmd, "error": str(exc)})
        return None
    if result.returncode != 0:
        entry["stderr"] = result.stderr.strip()
        log.warning("command returned non-zero", extra={"cmd": cmd, "rc": result.returncode})
    return result


def _iptables_present(spec: list[str]) -> bool:
    try:
        return subprocess.run(["iptables", "-C", *spec], capture_output=True, timeout=5, check=False).returncode == 0
    except (OSError, subprocess.SubprocessError):
        return False


def _chain_exists(name: str) -> bool:
    try:
        return subprocess.run(["iptables", "-L", name, "-n"], capture_output=True, timeout=5, check=False).returncode == 0
    except (OSError, subprocess.SubprocessError):
        return False


def _ensure_chain(actions: list[dict], journal: Journal) -> None:
    if not _chain_exists(hiris_chain):
        _run(["iptables", "-N", hiris_chain], actions=actions, journal=journal, reversible=["iptables", "-X", hiris_chain])
    for parent in ("INPUT", "OUTPUT"):
        if not _iptables_present([parent, "-j", hiris_chain]):
            _run(["iptables", "-I", parent, "1", "-j", hiris_chain], actions=actions, journal=journal, reversible=["iptables", "-D", parent, "-j", hiris_chain])


def _isolate_ip(ip: str, actions: list[dict], journal: Journal) -> None:
    if not is_blockable(ip):
        entry = {"type": "isolate", "ip": ip, "skipped": True, "reason": "not blockable"}
        actions.append(entry)
        journal.append(entry)
        return
    _ensure_chain(actions, journal)
    for spec in (["-s", ip, "-j", "DROP"], ["-d", ip, "-j", "DROP"]):
        if _iptables_present([hiris_chain, *spec]):
            continue
        rev = ["iptables", "-D", hiris_chain, *spec]
        _run(["iptables", "-A", hiris_chain, *spec], actions=actions, journal=journal, reversible=rev)
    _run(["ss", "-K", "dst", ip], actions=actions, journal=journal)


def _exe_path(pid: int) -> str | None:
    exe = procfs.readlink(Path(f"/proc/{pid}/exe"))
    if not exe or any(exe.startswith(d) for d in system_bin_dirs):
        return None
    return exe


def _quarantine_pid(pid: int, cfg: Config, actions: list[dict], journal: Journal) -> None:
    exe = _exe_path(pid)
    if not exe:
        entry = {"type": "quarantine", "pid": pid, "skipped": True, "reason": "system binary or unreadable"}
        actions.append(entry)
        journal.append(entry)
        return
    data = procfs.read_bytes(Path(f"/proc/{pid}/exe"))
    if not data:
        entry = {"type": "quarantine", "pid": pid, "skipped": True, "reason": "exe vanished"}
        actions.append(entry)
        journal.append(entry)
        return
    digest = hashlib.sha256(data).hexdigest()
    cfg.quarantine_dir.mkdir(parents=True, exist_ok=True, mode=0o700)
    target = cfg.quarantine_dir / digest
    if not target.exists():
        target.write_bytes(data)
        target.chmod(0o400)
    entry = {"type": "quarantine", "pid": pid, "sha256": digest, "path": str(target), "src": exe}
    actions.append(entry)
    journal.append(entry)


def _kill_signal(pid: int) -> signal.Signals:

    st = procfs.parse_stat(pid)
    if st and st.get("comm") == "postgres":
        return signal.SIGTERM
    return signal.SIGKILL


def _kill_pid(pid: int, actions: list[dict], journal: Journal) -> None:
    try:
        sig = _kill_signal(pid)
        os.kill(pid, sig)
        if sig == signal.SIGTERM:
            os.kill(pid, signal.SIGCONT)
        entry = {"type": "kill", "pid": pid, "signal": sig.name, "executed": True}
    except ProcessLookupError:
        entry = {"type": "kill", "pid": pid, "executed": True, "note": "already gone"}
    except PermissionError as exc:
        entry = {"type": "kill", "pid": pid, "executed": False, "error": str(exc)}
    actions.append(entry)
    journal.append(entry)


def _kill_tty(tty: str, procs: dict, actions: list[dict], journal: Journal) -> None:
    if not (tty.startswith("/dev/pts/") or tty.startswith("/dev/tty")):
        entry = {"type": "kill_tty", "tty": tty, "skipped": True, "reason": "invalid tty path"}
        actions.append(entry)
        journal.append(entry)
        return
    targets = [pid for pid, p in procs.items() if p.tty == tty]
    if not targets:
        entry = {"type": "kill_tty", "tty": tty, "skipped": True, "reason": "no processes on tty"}
        actions.append(entry)
        journal.append(entry)
        return
    own_pids = own_pid_chain(procs)
    for pid in targets:
        proc = procs.get(pid)
        if pid in own_pids or (proc is not None and is_protected_comm(proc.comm)):
            entry = {"type": "kill_tty", "tty": tty, "pid": pid, "skipped": True, "reason": "protected process"}
            actions.append(entry)
            journal.append(entry)
            continue
        try:
            os.kill(pid, signal.SIGKILL)
            entry = {"type": "kill_tty", "tty": tty, "pid": pid, "signal": "SIGKILL", "executed": True}
        except ProcessLookupError:
            entry = {"type": "kill_tty", "tty": tty, "pid": pid, "executed": True, "note": "already gone"}
        except PermissionError as exc:
            entry = {"type": "kill_tty", "tty": tty, "pid": pid, "executed": False, "error": str(exc)}
        actions.append(entry)
        journal.append(entry)


def _schedule_auto_thaw(entry: dict, journal: Journal, cfg: Config) -> None:
    if cfg.freeze_timeout <= 0:
        return
    if entry.get("method") not in ("sigstop", "cgroup"):
        return
    entry["expires_at"] = time.time() + cfg.freeze_timeout

    def _fire() -> None:
        result = thaw_entry(entry)
        result["auto"] = True
        result["reason"] = f"freeze_timeout={cfg.freeze_timeout}s"
        journal.append(result)
        log.warning("auto-thaw fired", extra={"pid": entry.get("pid"), "result": result})

    t = threading.Timer(cfg.freeze_timeout, _fire)
    t.daemon = True
    t.start()


def execute(plan: ResponsePlan, cfg: Config, procs: dict, force: bool, break_glass: bool = False, kill: bool = False) -> dict[str, Any]:
    if not force:
        log.info("dry-run: no changes applied")
        return {"dry_run": True, "plan": plan.to_dict()}

    problems = preflight(plan, procs)
    if problems and not break_glass:
        for p in problems:
            log.error("preflight violation", extra={"reason": p})
        return {"dry_run": False, "refused": True, "reasons": problems}
    if problems and break_glass:
        log.critical("BREAK-GLASS: stripping unsafe actions", extra={"problems": problems})
        plan = safe_plan_filter(plan, procs)

    journal = Journal.create(cfg.report_dir)
    journal.append({"type": "header", "host": os.uname().nodename, "hiris_pid": os.getpid(), "plan": plan.to_dict(), "kill": kill, "break_glass": break_glass, "preflight_problems": problems})

    actions: list[dict] = []

    for ip in plan.isolate_ips:
        _isolate_ip(ip, actions, journal)

    for pid in plan.freeze_pids:
        entry = freeze_pid(pid, method=cfg.freeze_method)
        _schedule_auto_thaw(entry, journal, cfg)
        actions.append(entry)
        journal.append(entry)

    for pid in plan.quarantine_pids:
        _quarantine_pid(pid, cfg, actions, journal)

    if kill:
        for tty in plan.kill_ttys:
            _kill_tty(tty, procs, actions, journal)
        for pid in plan.freeze_pids:
            _kill_pid(pid, actions, journal)

    return {"dry_run": False, "journal": str(journal.path), "kill": kill, "break_glass": break_glass, "actions": actions}


def thaw(journal_path: str | Path, *, force: bool) -> list[dict]:

    journal = Journal.open(Path(journal_path))
    actions = journal.read_all()
    result: list[dict] = []

    for entry in reversed(actions):
        t = entry.get("type")
        if t == "freeze":
            result.append(thaw_entry(entry) if force else {"type": "thaw", "pid": entry.get("pid"), "method": entry.get("method"), "dry_run": True})
        elif t == "kill":
            result.append({"type": "unthawable", "pid": entry.get("pid"), "reason": "kill cannot be undone"})
        elif t == "cmd":
            rev = entry.get("reversible")
            if rev is not None:
                _run(rev, actions=result, journal=journal, force=force)

    return result

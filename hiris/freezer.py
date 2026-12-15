#!/usr/bin/env python3
import os
import signal
import logging

from . import procfs
from pathlib import Path

log = logging.getLogger(__name__)


def _starttime(pid: int) -> int:
    st = procfs.parse_stat(pid)
    if not st:
        return 0
    try:
        return int(st.get("starttime", 0))
    except (TypeError, ValueError):
        return 0


def freeze_pid(pid: int, method: str = "sigstop") -> dict:

    starttime = _starttime(pid)
    if method in ("cgroup", "both"):
        cg = _find_pid_cgroup(pid)
        if cg is not None and _set_cgroup_freeze(cg, True):
            return {"type": "freeze", "pid": pid, "method": "cgroup", "cgroup": str(cg), "starttime": starttime}
        if method == "cgroup":
            return {"type": "freeze", "pid": pid, "method": "failed", "error": "cgroup freeze unavailable", "starttime": starttime}
        log.warning("cgroup freeze failed, falling back to SIGSTOP", extra={"pid": pid})
    try:
        os.kill(pid, signal.SIGSTOP)
        return {"type": "freeze", "pid": pid, "method": "sigstop", "starttime": starttime}
    except ProcessLookupError:
        return {"type": "freeze", "pid": pid, "method": "failed", "error": "no such process", "starttime": starttime}
    except PermissionError:
        return {"type": "freeze", "pid": pid, "method": "failed", "error": "permission denied", "starttime": starttime}


def thaw_entry(entry: dict) -> dict:
    method = entry.get("method")
    pid = entry.get("pid")
    expected = entry.get("starttime", 0)
    if expected and isinstance(pid, int):
        actual = _starttime(pid)
        if actual and actual != expected:
            return {"type": "thaw", "pid": pid, "method": method, "ok": False, "error": "pid was reused; refusing SIGCONT", "expected_starttime": expected, "actual_starttime": actual}
    if method == "cgroup":
        ok = _set_cgroup_freeze(Path(entry["cgroup"]), False)
        return {"type": "thaw", "pid": pid, "method": "cgroup", "ok": ok}
    if method == "sigstop":
        try:
            os.kill(pid, signal.SIGCONT)
            return {"type": "thaw", "pid": pid, "method": "sigstop", "ok": True}
        except ProcessLookupError:
            return {"type": "thaw", "pid": pid, "method": "sigstop", "ok": True, "note": "already gone"}
        except PermissionError as exc:
            return {"type": "thaw", "pid": pid, "method": "sigstop", "ok": False, "error": str(exc)}
    return {"type": "thaw", "pid": pid, "ok": False, "error": f"unknown method: {method}"}


def _find_pid_cgroup(pid: int) -> Path | None:
    try:
        for line in Path(f"/proc/{pid}/cgroup").read_text().splitlines():
            if line.startswith("0::"):
                return Path("/sys/fs/cgroup") / line[3:].lstrip("/")
    except OSError:
        return None
    return None


def _set_cgroup_freeze(path: Path, frozen: bool) -> bool:
    try:
        (path / "cgroup.freeze").write_text("1" if frozen else "0")
        return True
    except OSError:
        return False

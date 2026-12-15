#!/usr/bin/env python3
import os
import logging

from . import procfs
from pathlib import Path
from .models import Process, SocketInfo

log = logging.getLogger(__name__)

proc_root = Path("/proc")


def _netns_id(pid: int) -> int:
    try:
        return os.stat(proc_root / str(pid) / "ns" / "net").st_ino
    except OSError:
        return 0


def _uid_of(pid: int) -> int:
    status = procfs.parse_status(pid)
    uid_field = status.get("Uid", "").split()
    if uid_field and uid_field[0].isdigit():
        return int(uid_field[0])
    return -1


def _build_net_cache(pid: int) -> dict[str, SocketInfo]:
    table: dict[str, SocketInfo] = {}
    table.update(procfs.parse_net(proc_root / str(pid) / "net" / "tcp"))
    table.update(procfs.parse_net(proc_root / str(pid) / "net" / "tcp6"))
    return table


def snapshot() -> dict[int, Process]:

    procs: dict[int, Process] = {}
    for pid in procfs.list_pids():
        st = procfs.parse_stat(pid)
        if not st:
            continue
        cmdline = procfs.read_text(proc_root / str(pid) / "cmdline").replace("\x00", " ").strip()
        procs[pid] = Process(pid=pid, comm=str(st["comm"]), ppid=int(st["ppid"]), uid=_uid_of(pid), session=int(st["session"]), tty=procfs.tty_of(pid), exe=procfs.readlink(proc_root / str(pid) / "exe"), cmdline=cmdline)

    net_cache: dict[int, dict[str, SocketInfo]] = {}
    for pid, proc in procs.items():
        ns = _netns_id(pid)
        if ns not in net_cache:
            net_cache[ns] = _build_net_cache(pid)
        table = net_cache[ns]
        sockets: dict[str, SocketInfo] = {}
        for fd, inode in procfs.pid_sockets(pid).items():
            info = table.get(inode)
            if info is not None:
                sockets[fd] = info
        if sockets:
            procs[pid] = Process(pid=proc.pid, comm=proc.comm, ppid=proc.ppid, uid=proc.uid, session=proc.session, tty=proc.tty, exe=proc.exe, cmdline=proc.cmdline, sockets=sockets)

    log.debug("snapshot complete", extra={"processes": len(procs)})
    return procs

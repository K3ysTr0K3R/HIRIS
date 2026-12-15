#!/usr/bin/env python3
import socket

from pathlib import Path
from .models import SocketInfo

proc_root = Path("/proc")

tcp_states: dict[str, str] = {"01": "ESTABLISHED", "02": "SYN_SENT", "03": "SYN_RECV", "04": "FIN_WAIT1", "05": "FIN_WAIT2", "06": "TIME_WAIT", "07": "CLOSE", "08": "CLOSE_WAIT", "09": "LAST_ACK", "0A": "LISTEN", "0B": "CLOSING"}


def list_pids() -> list[int]:
    try:
        return sorted(int(p.name) for p in proc_root.iterdir() if p.name.isdigit())
    except OSError:
        return []


def read_text(path: Path, default: str = "") -> str:
    try:
        return path.read_text(errors="replace")
    except OSError:
        return default


def read_bytes(path: Path, default: bytes = b"") -> bytes:
    try:
        return path.read_bytes()
    except OSError:
        return default


def readlink(path: Path, default: str = "") -> str:
    try:
        return str(path.readlink())
    except OSError:
        return default


def parse_status(pid: int) -> dict[str, str]:
    out: dict[str, str] = {}
    for line in read_text(proc_root / str(pid) / "status").splitlines():
        if ":" in line:
            k, v = line.split(":", 1)
            out[k.strip()] = v.strip()
    return out


def parse_stat(pid: int) -> dict[str, int | str] | None:
    raw = read_text(proc_root / str(pid) / "stat")
    if not raw:
        return None
    try:
        lparen = raw.index("(")
        rparen = raw.rindex(")")
    except ValueError:
        return None
    comm = raw[lparen + 1 : rparen]
    rest = raw[rparen + 2 :].split()
    if len(rest) < 20:
        return None
    try:
        return {"comm": comm, "state": rest[0], "ppid": int(rest[1]), "pgrp": int(rest[2]), "session": int(rest[3]), "tty_nr": int(rest[4]), "starttime": int(rest[19])}
    except ValueError:
        return None


def hex_to_addr(hexaddr: str, v6: bool = False) -> str:
    raw = bytes.fromhex(hexaddr)
    if v6:
        words = [raw[i : i + 4][::-1] for i in range(0, 16, 4)]
        return socket.inet_ntop(socket.AF_INET6, b"".join(words))
    return socket.inet_ntop(socket.AF_INET, raw[::-1])


def parse_net(path: Path) -> dict[str, SocketInfo]:
    table: dict[str, SocketInfo] = {}
    v6 = path.name.endswith("6")
    for line in read_text(path).splitlines()[1:]:
        parts = line.split()
        if len(parts) < 10:
            continue
        try:
            laddr, lport = parts[1].split(":")
            raddr, rport = parts[2].split(":")
            local = (hex_to_addr(laddr, v6), int(lport, 16))
            remote = (hex_to_addr(raddr, v6), int(rport, 16))
        except (ValueError, OSError):
            continue
        table[parts[9]] = SocketInfo(proto="tcp6" if v6 else "tcp", state=tcp_states.get(parts[3], parts[3]), local=local, remote=remote)
    return table


def pid_sockets(pid: int) -> dict[str, str]:
    out: dict[str, str] = {}
    fd_dir = proc_root / str(pid) / "fd"
    try:
        names = [p.name for p in fd_dir.iterdir()]
    except OSError:
        return out
    for name in names:
        link = readlink(fd_dir / name)
        if link.startswith("socket:["):
            out[name] = link[8:-1]
    return out


def tty_of(pid: int) -> str:

    for fd in ("0", "1", "2"):
        link = readlink(proc_root / str(pid) / "fd" / fd)
        if link.startswith(("/dev/pts/", "/dev/tty", "/dev/console")):
            return link
    return ""

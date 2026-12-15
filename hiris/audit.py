#!/usr/bin/env python3
import os
import re
import time
import logging

from pathlib import Path
from typing import Iterator
from dataclasses import dataclass, field

log = logging.getLogger(__name__)

audit_log = Path("/var/log/audit/audit.log")

_type_re = re.compile(r"\btype=(\w+)")
_key_re = re.compile(r"msg=audit\(([^)]+)\)")
_kv_re = re.compile(r'(\w+)=("([^"]*)"|(\S+))')
_hex_re = re.compile(r"^[0-9A-Fa-f]+$")


@dataclass(frozen=True)
class ExecEvent:
    ts: float
    pid: int
    ppid: int
    uid: int
    comm: str
    exe: str
    argv: tuple[str, ...]
    cwd: str

    def to_dict(self) -> dict:
        return {"ts": self.ts, "pid": self.pid, "ppid": self.ppid, "uid": self.uid, "comm": self.comm, "exe": self.exe, "argv": list(self.argv), "cwd": self.cwd}


@dataclass
class _Field:
    value: str
    quoted: bool


def _parse_fields(line: str) -> dict[str, _Field]:
    out: dict[str, _Field] = {}
    for m in _kv_re.finditer(line):
        k = m.group(1)
        if m.group(3) is not None:
            out[k] = _Field(m.group(3), quoted=True)
        elif m.group(4) is not None:
            out[k] = _Field(m.group(4), quoted=False)
    return out


def _decode_value(f: _Field | None) -> str:
    if f is None:
        return ""
    if f.quoted:
        return f.value
    v = f.value
    if len(v) % 2 == 0 and _hex_re.match(v):
        try:
            return bytes.fromhex(v).decode("utf-8", errors="replace")
        except ValueError:
            return v
    return v


def _int_field(f: _Field | None) -> int:
    if f is None or f.quoted:
        return 0
    try:
        return int(f.value, 10)
    except ValueError:
        return 0


@dataclass
class _Pending:
    syscall: dict[str, _Field] | None = None
    execve: dict[str, _Field] = field(default_factory=dict)
    cwd: str = ""
    cwd_seen: bool = False
    first_seen: float = field(default_factory=time.monotonic)


class AuditStream:
    def __init__(self, max_pending: int = 256, expiry_sec: float = 5.0) -> None:
        self._pending: dict[str, _Pending] = {}
        self._max_pending = max_pending
        self._expiry_sec = expiry_sec

    def feed(self, line: str) -> ExecEvent | None:

        evicted = self._evict()
        if evicted:
            return evicted

        m_type = _type_re.search(line)
        m_key = _key_re.search(line)
        if not m_type or not m_key:
            return None
        rtype = m_type.group(1)
        if rtype not in ("SYSCALL", "EXECVE", "CWD"):
            return None
        key = m_key.group(1)
        fields = _parse_fields(line)

        pending = self._pending.get(key)
        if pending is None:
            pending = _Pending()
            self._pending[key] = pending

        if rtype == "SYSCALL":
            pending.syscall = fields
        elif rtype == "EXECVE":
            pending.execve.update(fields)
        elif rtype == "CWD":
            pending.cwd = _decode_value(fields.get("cwd"))
            pending.cwd_seen = True
            return self._emit(key, pending)

        return None

    def _emit(self, key: str, p: _Pending) -> ExecEvent | None:
        if p.syscall is None or not p.execve:
            return None
        sc = p.syscall
        ev = p.execve
        argc = _int_field(ev.get("argc"))
        if argc > 0:
            for i in range(argc):
                if f"a{i}" not in ev:
                    return None
        self._pending.pop(key, None)
        argv = tuple(_decode_value(ev.get(f"a{i}")) for i in range(argc))
        try:
            ts = float(key.split(":")[0])
        except (ValueError, IndexError):
            ts = 0.0
        try:
            return ExecEvent(ts=ts, pid=_int_field(sc.get("pid")), ppid=_int_field(sc.get("ppid")), uid=_int_field(sc.get("uid")), comm=_decode_value(sc.get("comm")), exe=_decode_value(sc.get("exe")), argv=argv, cwd=p.cwd)
        except (ValueError, TypeError):
            return None

    def _evict(self) -> ExecEvent | None:
        now = time.monotonic()
        stale = [k for k, p in self._pending.items() if now - p.first_seen > self._expiry_sec]
        out: ExecEvent | None = None
        for k in stale:
            p = self._pending.pop(k, None)
            if p is None:
                continue
            ev = self._emit(k, p)
            if ev is not None and out is None:
                out = ev
        while len(self._pending) > self._max_pending:
            self._pending.pop(next(iter(self._pending)), None)
        return out


def parse_execve(line: str) -> ExecEvent | None:

    return AuditStream().feed(line)


def tail(path: Path = audit_log, poll: float = 0.5) -> Iterator[ExecEvent]:

    if not path.is_file():
        log.warning("audit log not found; audit IPS disabled", extra={"path": str(path)})
        return
    stream = AuditStream()
    f = path.open("r", errors="replace")
    try:
        f.seek(0, os.SEEK_END)
        inode = os.fstat(f.fileno()).st_ino
        while True:
            line = f.readline()
            if not line:
                try:
                    if os.stat(path).st_ino != inode:
                        f.close()
                        f = path.open("r", errors="replace")
                        inode = os.fstat(f.fileno()).st_ino
                        continue
                except OSError:
                    pass
                time.sleep(poll)
                continue
            ev = stream.feed(line)
            if ev is not None:
                yield ev
    finally:
        try:
            f.close()
        except OSError:
            pass

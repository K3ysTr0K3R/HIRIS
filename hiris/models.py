#!/usr/bin/env python3
from enum import Enum
from typing import Any
from dataclasses import dataclass, field


class Severity(str, Enum):
    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFO = "info"

    @property
    def rank(self) -> int:
        return {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}[self.value]


@dataclass(frozen=True, slots=True)
class SocketInfo:
    proto: str
    state: str
    local: tuple[str, int]
    remote: tuple[str, int]

    @property
    def is_remote(self) -> bool:
        return self.remote[0] not in ("0.0.0.0", "::", "127.0.0.1", "::1", "")

    def to_dict(self) -> dict[str, Any]:
        return {"proto": self.proto, "state": self.state, "local": list(self.local), "remote": list(self.remote)}


@dataclass(frozen=True, slots=True)
class Process:
    pid: int
    comm: str
    ppid: int
    uid: int
    session: int
    tty: str
    exe: str
    cmdline: str
    sockets: dict[str, SocketInfo] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return {"pid": self.pid, "comm": self.comm, "ppid": self.ppid, "uid": self.uid, "session": self.session, "tty": self.tty, "exe": self.exe, "cmdline": self.cmdline, "sockets": {fd: s.to_dict() for fd, s in self.sockets.items()}}


@dataclass(frozen=True, slots=True)
class Finding:
    id: str
    severity: Severity
    title: str
    detail: str
    pids: tuple[int, ...] = ()
    ttys: tuple[str, ...] = ()
    remotes: tuple[str, ...] = ()
    techniques: tuple[str, ...] = ()
    evidence: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return {"id": self.id, "severity": self.severity.value, "title": self.title, "detail": self.detail, "pids": list(self.pids), "ttys": list(self.ttys), "remotes": list(self.remotes), "techniques": list(self.techniques), "evidence": self.evidence}


@dataclass(frozen=True, slots=True)
class ResponsePlan:
    isolate_ips: tuple[str, ...] = ()
    freeze_pids: tuple[int, ...] = ()
    kill_ttys: tuple[str, ...] = ()
    quarantine_pids: tuple[int, ...] = ()

    def to_dict(self) -> dict[str, Any]:
        return {"isolate_ips": list(self.isolate_ips), "freeze_pids": list(self.freeze_pids), "kill_ttys": list(self.kill_ttys), "quarantine_pids": list(self.quarantine_pids)}

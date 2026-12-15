#!/usr/bin/env python3
import os

from .. import procfs
from pathlib import Path
from ..config import Config
from dataclasses import dataclass
from collections.abc import Mapping
from .shells import _norm_ip, _remote_sockets
from ..models import Finding, Process, Severity

proc_root = Path("/proc")

jit_comms = ("java", "node", "bun", "deno", "firefox", "Web Content", "Isolated Web", "WebExtensions", "Socket Process", "RDD Process", "Utility Process", "Privileged Cont", "thunderbird", "chrome", "chromium", "brave", "opera", "msedge", "code", "electron", "slack", "discord", "teams", "signal", "qemu", "dotnet", "mono", "ruby", "luajit", "pypy", "php", "gjs", "gnome-shell", "Xorg", "Xwayland", "burpsuite", "BurpSuite")

safe_memfd = ("libffi", "doublemapper", "jit", "JIT", "v8")

safe_memfd_exe = ("runc_cloned", "crun", "youki")

anon_exec_min_bytes = 64 * 1024
anon_exec_max_bytes = 32 * 1024 * 1024


@dataclass
class _MapStats:
    anon_exec_bytes: int = 0
    anon_exec_rwx: bool = False
    memfd_exec: list[str] | None = None


def _scan_maps(pid: int) -> _MapStats:
    st = _MapStats(memfd_exec=[])
    for line in procfs.read_text(proc_root / str(pid) / "maps").splitlines():
        parts = line.split(maxsplit=5)
        if len(parts) < 5 or "x" not in parts[1]:
            continue
        path = parts[5].strip() if len(parts) == 6 else ""
        if path.startswith("/memfd:"):
            name = path[len("/memfd:") :]
            if not name.startswith(safe_memfd) and path not in st.memfd_exec:
                st.memfd_exec.append(path)
        elif path == "" or path.startswith(("[heap]", "[stack", "[anon:", "[anon_shmem:")) or path == "/dev/zero (deleted)":
            try:
                lo, hi = (int(x, 16) for x in parts[0].split("-"))
            except ValueError:
                continue
            st.anon_exec_bytes += hi - lo
            if "w" in parts[1]:
                st.anon_exec_rwx = True
    return st


def _base(proc: Process, extra: dict[str, object]) -> dict[str, object]:
    return {"comm": proc.comm, "exe": proc.exe, "cmdline": proc.cmdline[:200], "uid": proc.uid, "ppid": proc.ppid, **extra}


def detect(procs: Mapping[int, Process], cfg: Config) -> list[Finding]:
    own = os.getpid()
    allow = jit_comms + tuple(cfg.memory_allow_comms)
    findings: list[Finding] = []

    for pid, proc in procs.items():
        if pid == own or pid <= 2:
            continue

        if proc.exe.startswith("/memfd:") and not proc.exe[len("/memfd:") :].startswith(safe_memfd_exe):
            socks = _remote_sockets(proc.sockets, cfg)
            findings.append(Finding(id="memfd_exec", severity=Severity.CRITICAL, title=f"Fileless process: {proc.comm} (pid {pid}) runs from {proc.exe}", detail=(f"pid {pid} was executed from an anonymous memory file ({proc.exe}); its binary never existed on disk. Legitimate software essentially never does this."), pids=(pid,), remotes=tuple(sorted({_norm_ip(s.remote[0]) for s in socks})), evidence=_base(proc, {})))
            continue

        st = _scan_maps(pid)

        if st.memfd_exec:
            socks = _remote_sockets(proc.sockets, cfg)
            findings.append(Finding(id="memfd_mapped_exec", severity=Severity.CRITICAL, title=f"In-memory code loaded: {proc.comm} (pid {pid}) maps {st.memfd_exec[0]}", detail=(f"pid {pid} has executable memory backed by {', '.join(st.memfd_exec[:3])}. Code loaded from a memory-only file is a hallmark of reflective loading."), pids=(pid,), remotes=tuple(sorted({_norm_ip(s.remote[0]) for s in socks})), evidence=_base(proc, {"memfd_mappings": st.memfd_exec[:5]})))
            continue

        if anon_exec_min_bytes <= st.anon_exec_bytes <= anon_exec_max_bytes and not proc.comm.startswith(allow):
            socks = _remote_sockets(proc.sockets, cfg)
            if socks:
                remotes = tuple(sorted({_norm_ip(s.remote[0]) for s in socks}))
                kib = st.anon_exec_bytes // 1024
                findings.append(Finding(id="anon_exec_socket", severity=Severity.HIGH, title=(f"Shellcode-like memory: {proc.comm} (pid {pid}) has {kib} KiB anonymous executable memory and a remote connection"), detail=(f"pid {pid} has {kib} KiB of executable memory not backed by any file{' (writable too: RWX)' if st.anon_exec_rwx else ''}, and is connected to {', '.join(remotes)}. Typical of a staged payload read off the network and executed."), pids=(pid,), remotes=remotes, evidence=_base(proc, {"anon_exec_kib": kib, "rwx": st.anon_exec_rwx})))

    return findings

#!/usr/bin/env python3
import re
import pwd

from ..config import Config
from collections.abc import Mapping
from ..models import Finding, Process, Severity, SocketInfo

shell_comms = frozenset({"sh", "bash", "dash", "zsh", "ksh", "mksh", "ash", "csh", "tcsh", "fish", "busybox"})

socket_wrappers = ("nc", "ncat", "netcat", "socat", "python", "perl", "ruby", "php", "lua", "telnet", "openssl", "awk", "gawk")

web_parents = ("nginx", "apache", "httpd", "php-fpm", "php-cgi", "lighttpd", "caddy", "tomcat", "uwsgi", "gunicorn")
web_users = frozenset({"www-data", "nginx", "apache", "http", "httpd", "tomcat"})

ssh_parents = ("sshd",)

writable_dirs = ("/tmp/", "/var/tmp/", "/dev/shm/", "/run/shm/", "/run/user/", "/var/run/user/")

db_parents = ("postgres", "postmaster", "mysqld", "mariadbd")

pg_shell_ok = ("archiver", "startup", "recovering", "walreceiver")
db_superusers = frozenset({"postgres"})

_pg_backend_re = re.compile(r"^postgres: (?:[^\s:]+: )?(\S+) (\S+) (\S+?)\((\d+)\)")

stdio_fds = ("0", "1", "2")
ancestor_depth = 3


def is_shell(proc: Process) -> bool:
    return proc.comm in shell_comms


def _norm_ip(ip: str) -> str:

    if ip.startswith("::ffff:") and "." in ip:
        return ip[7:]
    return ip


def _remote_sockets(sockets: Mapping[str, SocketInfo], cfg: Config, fds: tuple[str, ...] | None = None) -> list[SocketInfo]:
    out: list[SocketInfo] = []
    for fd, s in sockets.items():
        if fds is not None and fd not in fds:
            continue
        if s.state != "ESTABLISHED":
            continue
        if not s.is_remote and cfg.ignore_loopback:
            continue
        out.append(s)
    return out


def _user(uid: int) -> str:
    try:
        return pwd.getpwuid(uid).pw_name
    except (KeyError, OverflowError):
        return ""


def _ancestors(proc: Process, procs: Mapping[int, Process]) -> list[Process]:
    out: list[Process] = []
    cur = procs.get(proc.ppid)
    while cur is not None and len(out) < ancestor_depth and cur.pid > 1:
        out.append(cur)
        cur = procs.get(cur.ppid)
    return out


def _tty(proc: Process) -> tuple[str, ...]:
    return (proc.tty,) if proc.tty.startswith(("/dev/pts/", "/dev/tty")) else ()


def _evidence(proc: Process, **extra: object) -> dict[str, object]:
    return {"comm": proc.comm, "exe": proc.exe, "cmdline": proc.cmdline[:200], "uid": proc.uid, "ppid": proc.ppid, **extra}


def _is_dropped(proc: Process) -> bool:
    exe = proc.exe
    return bool(exe) and (exe.startswith(writable_dirs) or exe.endswith(" (deleted)"))


def _is_login_shell_no_cmd(proc: Process) -> bool:
    argv = proc.cmdline.split()
    return "-c" not in argv[1:]


def _implant_finding(proc: Process, cfg: Config) -> Finding | None:
    if is_shell(proc) or not _is_dropped(proc):
        return None
    socks = _remote_sockets(proc.sockets, cfg)
    if not socks:
        return None
    remotes = tuple(sorted({_norm_ip(s.remote[0]) for s in socks}))
    return Finding(id="implant_socket", severity=Severity.CRITICAL, title=f"Implant: {proc.comm} (pid {proc.pid}) runs from {proc.exe} with a remote connection", detail=(f"{proc.exe} is running from a temp/deleted location and is connected to {', '.join(remotes)}. Typical of a Meterpreter or msfvenom payload."), pids=(proc.pid,), ttys=_tty(proc), remotes=remotes, evidence=_evidence(proc, peers=[f"{s.remote[0]}:{s.remote[1]}" for s in socks]))


def _pg_session_finding(proc: Process, cfg: Config) -> Finding | None:
    if proc.comm != "postgres":
        return None
    m = _pg_backend_re.match(proc.cmdline)
    if not m:
        return None
    user, db, host, port = m.groups()
    if user not in db_superusers:
        return None
    socks = _remote_sockets(proc.sockets, cfg)
    remotes = tuple(sorted({_norm_ip(s.remote[0]) for s in socks}))
    if not remotes and cfg.ignore_loopback:
        return None
    return Finding(id="db_superuser_session", severity=Severity.HIGH, title=f"PostgreSQL superuser session: {user}@{db} from {host}:{port} (pid {proc.pid})", detail=(f"Backend pid {proc.pid} is a TCP login as superuser '{user}' to database '{db}' from {host}. Typical of a credential brute-force (e.g. Metasploit postgres_login). Freezing the backend stalls that session; other clients are unaffected."), pids=(proc.pid,), remotes=remotes, evidence=_evidence(proc, db_user=user, database=db, client=f"{host}:{port}"))


def detect(procs: Mapping[int, Process], cfg: Config, all_procs: Mapping[int, Process] | None = None) -> list[Finding]:

    lookup = all_procs if all_procs is not None else procs
    findings: list[Finding] = []

    for pid, proc in procs.items():
        implant = _implant_finding(proc, cfg)
        if implant is not None:
            findings.append(implant)
            continue
        pg = _pg_session_finding(proc, cfg)
        if pg is not None:
            findings.append(pg)
            continue
        if not is_shell(proc):
            continue

        stdio = _remote_sockets(proc.sockets, cfg, stdio_fds)
        if stdio:
            remotes = tuple(sorted({_norm_ip(s.remote[0]) for s in stdio}))
            findings.append(Finding(id="shell_socket_stdio", severity=Severity.CRITICAL, title=f"Reverse shell: {proc.comm} (pid {pid}) has stdio on a network socket", detail=(f"{proc.comm} pid {pid} has its standard input/output connected to {', '.join(remotes)}. Interactive shells should never read from a TCP socket."), pids=(pid,), ttys=_tty(proc), remotes=remotes, evidence=_evidence(proc, peers=[f"{s.remote[0]}:{s.remote[1]}" for s in stdio])))
            continue

        parent = lookup.get(proc.ppid)

        if parent is not None and parent.comm.startswith(socket_wrappers):
            psocks = _remote_sockets(parent.sockets, cfg)
            if psocks:
                remotes = tuple(sorted({_norm_ip(s.remote[0]) for s in psocks}))
                findings.append(Finding(id="shell_parent_socket", severity=Severity.HIGH, title=f"Shell under network-connected {parent.comm} (pid {parent.pid})", detail=(f"{proc.comm} pid {pid} was spawned by {parent.comm} pid {parent.pid}, which holds a connection to {', '.join(remotes)}. Typical of an upgraded reverse shell."), pids=(pid, parent.pid), ttys=_tty(proc), remotes=remotes, evidence=_evidence(proc, parent_comm=parent.comm, parent_cmdline=parent.cmdline[:200])))
                continue

        if parent is not None and _is_dropped(parent):
            psocks = _remote_sockets(parent.sockets, cfg)
            remotes = tuple(sorted({_norm_ip(s.remote[0]) for s in psocks}))
            findings.append(Finding(id="shell_implant_parent", severity=Severity.CRITICAL, title=f"Shell spawned by implant {parent.comm} (pid {parent.pid})", detail=(f"{proc.comm} pid {pid} was spawned by {parent.exe}, which runs from a temp/deleted location."), pids=(pid, parent.pid), ttys=_tty(proc), remotes=remotes, evidence=_evidence(proc, parent_exe=parent.exe)))
            continue

        db_anc = next((a for a in _ancestors(proc, lookup) if a.comm.startswith(db_parents) and not any(k in a.cmdline for k in pg_shell_ok)), None)
        if db_anc is not None:
            findings.append(Finding(id="shell_db_parent", severity=Severity.CRITICAL, title=f"Shell spawned by database: {proc.comm} (pid {pid}) under {db_anc.comm} (pid {db_anc.pid})", detail=(f"{proc.comm} pid {pid} descends from database process {db_anc.pid} ({db_anc.cmdline[:80]}). Typical of COPY ... FROM PROGRAM or UDF command execution."), pids=(pid,), ttys=_tty(proc), evidence=_evidence(proc, db_process=db_anc.cmdline[:200])))
            continue

        if parent is not None and parent.comm.startswith(ssh_parents) and not proc.tty.startswith("/dev/pts/") and _is_login_shell_no_cmd(proc):
            psocks = _remote_sockets(parent.sockets, cfg)
            remotes = tuple(sorted({_norm_ip(s.remote[0]) for s in psocks}))
            src = ", ".join(remotes) or "unknown source"
            findings.append(Finding(id="shell_ssh_no_pty", severity=Severity.HIGH, title=f"SSH shell without a terminal: {proc.comm} (pid {pid}) from {src}", detail=(f"{proc.comm} pid {pid} is an interactive SSH shell with no pty and no command. Humans get a terminal; scripts use `-c`. Typical of Metasploit ssh_login or other automated shell sessions."), pids=(pid,), remotes=remotes, evidence=_evidence(proc, sshd_pid=parent.pid)))
            continue

        web_anc = next((a for a in _ancestors(proc, lookup) if a.comm.startswith(web_parents)), None)
        user = _user(proc.uid) if proc.uid >= 0 else ""
        if web_anc is not None or user in web_users:
            why = f"descends from {web_anc.comm} pid {web_anc.pid}" if web_anc is not None else f"runs as web account '{user}'"
            findings.append(Finding(id="shell_web_parent", severity=Severity.HIGH, title=f"Possible web shell: {proc.comm} (pid {pid}) {why}", detail=(f"{proc.comm} pid {pid} {why}. Web servers rarely need to run a shell; this is a common post-exploitation pattern."), pids=(pid,), ttys=_tty(proc), evidence=_evidence(proc, user=user, web_ancestor=web_anc.comm if web_anc else "")))

    return findings

import os
import logging
import ipaddress
import subprocess

from pathlib import Path

log = logging.getLogger(__name__)

protected_comms = {"systemd", "init", "sshd", "sshd-session", "dbus-daemon", "dbus-broker", "systemd-logind", "systemd-journald", "systemd-udevd", "systemd-resolved", "systemd-networkd", "systemd-timesyncd", "polkitd", "auditd", "rsyslogd", "syslog-ng", "cron", "crond", "agetty", "login", "nscd", "accounts-daemon", "networkmanager", "wpa_supplicant", "dhclient", "systemd-user-sessions"}

non_blockable_nets = (ipaddress.ip_network("127.0.0.0/8"), ipaddress.ip_network("::1/128"), ipaddress.ip_network("0.0.0.0/8"), ipaddress.ip_network("169.254.0.0/16"), ipaddress.ip_network("fe80::/10"), ipaddress.ip_network("224.0.0.0/4"), ipaddress.ip_network("ff00::/8"))


def is_protected_comm(comm: str) -> bool:
    if comm in protected_comms:
        return True
    return any(comm.startswith(p) for p in protected_comms)


def is_blockable(ip: str) -> bool:
    try:
        addr = ipaddress.ip_address(ip)
    except ValueError:
        return False
    return not any(addr in net for net in non_blockable_nets)


def own_pid_chain(procs: dict) -> set[int]:

    chain: set[int] = set()
    pid = os.getpid()
    while pid and pid not in chain:
        chain.add(pid)
        proc = procs.get(pid)
        if not proc:
            break
        pid = proc.ppid
    chain.add(1)
    return chain


def own_ssh_source_ips() -> set[str]:

    ips: set[str] = set()
    try:
        pid = os.getpid()
        for _ in range(8):
            comm = Path(f"/proc/{pid}/comm").read_text().strip()
            if comm.startswith("sshd"):
                out = subprocess.run(["ss", "-tnp", "state", "established"], capture_output=True, text=True, timeout=5, check=False).stdout
                for line in out.splitlines():
                    if f"pid={pid}," not in line:
                        continue
                    parts = line.split()
                    if len(parts) < 5:
                        continue
                    peer = parts[4]
                    if peer.startswith("["):
                        peer = peer[1:].split("]")[0]
                    else:
                        peer = peer.rsplit(":", 1)[0]
                    ips.add(peer)
                break
            stat = Path(f"/proc/{pid}/stat").read_text()
            pid = int(stat.rsplit(")", 1)[1].split()[1])
    except (OSError, ValueError, IndexError):
        pass
    return ips


def preflight(plan, procs: dict) -> list[str]:

    problems: list[str] = []
    own_ips = own_ssh_source_ips()
    own_pids = own_pid_chain(procs)
    own_pid = os.getpid()

    for ip in plan.isolate_ips:
        if not is_blockable(ip):
            problems.append(f"isolate_ips: {ip} is not a blockable (external) address")
        if ip in own_ips:
            problems.append(f"isolate_ips: {ip} is the source IP of this SSH session")

    for pid in plan.freeze_pids:
        if pid in own_pids:
            problems.append(f"freeze_pids: {pid} is this process or an ancestor")
        proc = procs.get(pid)
        if proc is None:
            continue
        if is_protected_comm(proc.comm):
            problems.append(f"freeze_pids: {pid} is protected service '{proc.comm}'")

    for tty in plan.kill_ttys:
        if not tty.startswith("/dev/pts/") and not tty.startswith("/dev/tty"):
            problems.append(f"kill_ttys: {tty} is not a real TTY path")

    return problems


def safe_plan_filter(plan, procs: dict):

    from dataclasses import replace

    own_ips = own_ssh_source_ips()
    own_pids = own_pid_chain(procs)

    def pid_ok(pid: int) -> bool:
        if pid in own_pids:
            return False
        proc = procs.get(pid)
        return proc is None or not is_protected_comm(proc.comm)

    return replace(plan, isolate_ips=tuple(ip for ip in plan.isolate_ips if is_blockable(ip) and ip not in own_ips), freeze_pids=tuple(p for p in plan.freeze_pids if pid_ok(p)), quarantine_pids=tuple(p for p in plan.quarantine_pids if pid_ok(p)), kill_ttys=tuple(t for t in plan.kill_ttys if t.startswith(("/dev/pts/", "/dev/tty"))))

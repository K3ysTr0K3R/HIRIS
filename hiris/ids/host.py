#!/usr/bin/env python3
import fcntl
import socket
import struct
import ipaddress

from pathlib import Path

private_nets = ["10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "100.64.0.0/10", "fc00::/7", "fe80::/10"]


def _ioctl_addr(sock: socket.socket, iface: str, request: int) -> str | None:
    try:
        raw = fcntl.ioctl(sock.fileno(), request, struct.pack("256s", iface[:15].encode()))
    except OSError:
        return None
    return socket.inet_ntoa(raw[20:24])


def interfaces() -> list[tuple[str, str, str]]:
    out = []
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
        for _idx, name in socket.if_nameindex():
            addr = _ioctl_addr(sock, name, 0x8915)
            mask = _ioctl_addr(sock, name, 0x891B)
            if addr and mask:
                out.append((name, addr, mask))
    return out


def local_ips() -> set[str]:
    ips = {addr for _name, addr, _mask in interfaces()}
    try:
        for line in Path("/proc/net/if_inet6").read_text().splitlines():
            raw = line.split()[0]
            ips.add(str(ipaddress.ip_address(bytes.fromhex(raw))))
    except (OSError, ValueError, IndexError):
        pass
    return ips


def gateways() -> set[str]:
    out = set()
    try:
        for line in Path("/proc/net/route").read_text().splitlines()[1:]:
            parts = line.split()
            if len(parts) > 3 and parts[1] == "00000000" and int(parts[3], 16) & 0x2:
                out.add(socket.inet_ntoa(struct.pack("<I", int(parts[2], 16))))
    except (OSError, ValueError):
        pass
    return out


def home_net() -> list[str]:
    nets = set(private_nets)
    for _name, addr, mask in interfaces():
        if not addr.startswith("127."):
            nets.add(str(ipaddress.ip_network(f"{addr}/{mask}", strict=False)))
    return sorted(nets)

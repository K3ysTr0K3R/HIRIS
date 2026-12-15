#!/usr/bin/env python3
import time
import socket
import struct
import logging

from typing import Iterator
from dataclasses import dataclass

log = logging.getLogger(__name__)

eth_p_all = 0x0003
eth_p_ip = 0x0800
eth_p_ipv6 = 0x86DD
eth_p_arp = 0x0806
eth_p_vlan = (0x8100, 0x88A8)
ether_hatypes = (1, 772)
pkttype_names = {0: "in", 1: "broadcast", 2: "multicast", 3: "lan", 4: "out"}

tcp_fin, tcp_syn, tcp_rst, tcp_psh, tcp_ack, tcp_urg, tcp_ece, tcp_cwr = 0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40, 0x80


@dataclass(slots=True)
class Packet:
    ts: float
    iface: str
    direction: str
    proto: str
    src: str = ""
    dst: str = ""
    sport: int = 0
    dport: int = 0
    flags: int = 0
    ttl: int = 0
    icmp_type: int = -1
    icmp_code: int = -1
    payload: bytes = b""
    size: int = 0
    eth_src: str = ""
    eth_dst: str = ""
    arp_op: int = 0
    arp_sha: str = ""
    arp_spa: str = ""
    arp_tpa: str = ""
    loopback: bool = False

    @property
    def inbound(self) -> bool:
        return self.direction in ("in", "broadcast", "multicast", "lan")

    @property
    def remote(self) -> str:
        return self.dst if self.direction == "out" else self.src


def _mac(raw: bytes) -> str:
    return ":".join(f"{b:02x}" for b in raw)


def _decode_l4(pkt: Packet, proto: int, data: bytes) -> None:
    if proto == 6 and len(data) >= 20:
        pkt.proto = "tcp"
        pkt.sport, pkt.dport = struct.unpack_from("!HH", data)
        off = (data[12] >> 4) * 4
        pkt.flags = data[13]
        pkt.payload = data[off:] if off >= 20 else b""
    elif proto == 17 and len(data) >= 8:
        pkt.proto = "udp"
        pkt.sport, pkt.dport = struct.unpack_from("!HH", data)
        pkt.payload = data[8:]
    elif proto in (1, 58) and len(data) >= 4:
        pkt.proto = "icmp"
        pkt.icmp_type, pkt.icmp_code = data[0], data[1]
        pkt.payload = data[8:]
    else:
        pkt.proto = "ip"
        pkt.payload = data


def _decode_ip(pkt: Packet, data: bytes) -> bool:
    if not data:
        return False
    version = data[0] >> 4
    if version == 4 and len(data) >= 20:
        ihl = (data[0] & 0x0F) * 4
        total = struct.unpack_from("!H", data, 2)[0] or len(data)
        frag = struct.unpack_from("!H", data, 6)[0] & 0x1FFF
        pkt.ttl = data[8]
        pkt.src = socket.inet_ntop(socket.AF_INET, data[12:16])
        pkt.dst = socket.inet_ntop(socket.AF_INET, data[16:20])
        body = data[ihl:total]
        if frag:
            pkt.proto = "ip"
            pkt.payload = body
            return True
        _decode_l4(pkt, data[9], body)
        return True
    if version == 6 and len(data) >= 40:
        pkt.ttl = data[7]
        pkt.src = socket.inet_ntop(socket.AF_INET6, data[8:24])
        pkt.dst = socket.inet_ntop(socket.AF_INET6, data[24:40])
        nxt, body = data[6], data[40:]
        while nxt in (0, 43, 60) and len(body) >= 8:
            nxt, body = body[0], body[(body[1] + 1) * 8 :]
        _decode_l4(pkt, nxt, body)
        return True
    return False


def _decode_arp(pkt: Packet, data: bytes) -> bool:
    if len(data) < 28 or data[4] != 6 or data[5] != 4:
        return False
    pkt.proto = "arp"
    pkt.arp_op = struct.unpack_from("!H", data, 6)[0]
    pkt.arp_sha = _mac(data[8:14])
    pkt.arp_spa = socket.inet_ntop(socket.AF_INET, data[14:18])
    pkt.arp_tpa = socket.inet_ntop(socket.AF_INET, data[24:28])
    pkt.src, pkt.dst = pkt.arp_spa, pkt.arp_tpa
    return True


def decode(frame: bytes, iface: str, pkttype: int, hatype: int, ts: float | None = None) -> Packet | None:
    pkt = Packet(ts=ts or time.time(), iface=iface, direction=pkttype_names.get(pkttype, "in"), proto="", size=len(frame), loopback=hatype == 772 or iface == "lo")
    if hatype not in ether_hatypes:
        return pkt if _decode_ip(pkt, frame) else None
    if len(frame) < 14:
        return None
    pkt.eth_dst, pkt.eth_src = _mac(frame[0:6]), _mac(frame[6:12])
    ethertype, body = struct.unpack_from("!H", frame, 12)[0], frame[14:]
    while ethertype in eth_p_vlan and len(body) >= 4:
        ethertype, body = struct.unpack_from("!H", body, 2)[0], body[4:]
    if ethertype in (eth_p_ip, eth_p_ipv6):
        return pkt if _decode_ip(pkt, body) else None
    if ethertype == eth_p_arp:
        return pkt if _decode_arp(pkt, body) else None
    return None


def open_socket(interface: str = "any") -> socket.socket:
    sock = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(eth_p_all))
    try:
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 8 * 1024 * 1024)
    except OSError:
        pass
    if interface and interface != "any":
        sock.bind((interface, 0))
    sock.settimeout(0.5)
    return sock


def capture(sock: socket.socket, running=lambda: True) -> Iterator[Packet]:
    try:
        while running():
            try:
                frame, addr = sock.recvfrom(65535)
            except socket.timeout:
                continue
            except InterruptedError:
                continue
            iface, _proto, pkttype, hatype = addr[0], addr[1], addr[2], addr[3]
            if pkttype == 4 and (hatype == 772 or iface == "lo"):
                continue
            try:
                pkt = decode(frame, iface, pkttype, hatype)
            except (struct.error, ValueError, IndexError):
                continue
            if pkt is not None:
                yield pkt
    finally:
        sock.close()

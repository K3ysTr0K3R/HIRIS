"""Packet capture. AF_PACKET raw socket; falls back to pcap file for tests."""
from __future__ import annotations

import logging
import socket
import struct
import time
from dataclasses import dataclass
from typing import Iterator

log = logging.getLogger(__name__)

ETH_P_ALL = 0x0003
ETH_P_IP = 0x0800


@dataclass(frozen=True)
class Packet:
    ts: float
    src_ip: str
    dst_ip: str
    src_port: int
    dst_port: int
    proto: str          # "tcp", "udp", "icmp"
    flags: int = 0      # TCP flags (0x02 = SYN)
    payload: bytes = b""


def _parse_ipv4(data: bytes):
    if len(data) < 20:
        return None
    ihl = (data[0] & 0x0F) * 4
    if ihl < 20 or len(data) < ihl:
        return None
    proto = data[9]
    src = socket.inet_ntoa(data[12:16])
    dst = socket.inet_ntoa(data[16:20])
    payload = data[ihl:]
    if proto == 6 and len(payload) >= 20:
        sport, dport = struct.unpack("!HH", payload[:4])
        return src, dst, sport, dport, "tcp", payload[13], payload[20:]
    if proto == 17 and len(payload) >= 8:
        sport, dport = struct.unpack("!HH", payload[:4])
        return src, dst, sport, dport, "udp", 0, payload[8:]
    if proto == 1 and len(payload) >= 4:
        return src, dst, 0, 0, "icmp", 0, payload[4:]
    return None


def capture(interface: str = "any") -> Iterator[Packet]:
    """Yield packets from a raw AF_PACKET socket.

    ``interface="any"`` leaves the socket unbound, which on Linux means
    "receive from every interface". Any other value is treated as a real
    device name and bound explicitly.
    """
    sock = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(ETH_P_ALL))
    if interface and interface != "any":
        try:
            sock.bind((interface, 0))
        except OSError as exc:
            sock.close()
            log.error("cannot bind to interface",
                      extra={"interface": interface, "error": str(exc)})
            raise
    else:
        log.info("capturing on all interfaces (unbound AF_PACKET socket)")
    sock.settimeout(0.5)
    try:
        while True:
            try:
                raw, _ = sock.recvfrom(65535)
            except socket.timeout:
                continue
            except OSError as exc:
                # EINTR and friends — keep going, but note the error once.
                log.debug("recvfrom error", extra={"error": str(exc)})
                continue
            if len(raw) < 14:
                continue
            if struct.unpack("!H", raw[12:14])[0] != ETH_P_IP:
                continue
            parsed = _parse_ipv4(raw[14:])
            if not parsed:
                continue
            src, dst, sport, dport, proto, flags, payload = parsed
            yield Packet(
                ts=time.time(),
                src_ip=src, dst_ip=dst,
                src_port=sport, dst_port=dport,
                proto=proto, flags=flags, payload=payload,
            )
    finally:
        sock.close()

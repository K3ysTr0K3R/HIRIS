#!/usr/bin/env python3
import socket

from collections import deque
from dataclasses import dataclass, field
from .packet import Packet, tcp_ack, tcp_fin, tcp_psh, tcp_rst, tcp_syn, tcp_urg

udp_noise_sports = {53, 67, 68, 123, 137, 138, 443, 1900, 5353, 5355}

detector_defaults = {"port_scan": {"enabled": True, "ports": 15, "window": 10, "action": "drop", "severity": "high"}, "host_sweep": {"enabled": True, "hosts": 10, "window": 10, "action": "alert", "severity": "medium"}, "stealth_scan": {"enabled": True, "action": "drop", "severity": "high"}, "syn_flood": {"enabled": True, "rate": 300, "window": 5, "action": "drop", "severity": "high"}, "icmp_flood": {"enabled": True, "rate": 100, "window": 5, "action": "alert", "severity": "medium"}, "arp_spoof": {"enabled": True, "action": "alert", "severity": "high"}, "rogue_dhcp": {"enabled": True, "servers": [], "action": "alert", "severity": "high"}}


@dataclass(slots=True)
class Hit:
    kind: str
    title: str
    detail: str
    remote: str
    evidence: dict = field(default_factory=dict)


class Window:
    __slots__ = ("events", "seconds")

    def __init__(self, seconds: float) -> None:
        self.seconds = seconds
        self.events: deque = deque()

    def add(self, ts: float, key=None) -> None:
        self.events.append((ts, key))
        self.trim(ts)

    def trim(self, ts: float) -> None:
        while self.events and ts - self.events[0][0] > self.seconds:
            self.events.popleft()

    def count(self) -> int:
        return len(self.events)

    def distinct(self) -> int:
        return len({k for _, k in self.events})


def stealth_kind(flags: int) -> str | None:
    core = flags & 0x3F
    if core == 0:
        return "NULL"
    if core == tcp_fin:
        return "FIN"
    if core == tcp_fin | tcp_psh | tcp_urg:
        return "XMAS"
    if core & (tcp_syn | tcp_fin) == tcp_syn | tcp_fin:
        return "SYN/FIN"
    if core & (tcp_syn | tcp_rst) == tcp_syn | tcp_rst:
        return "SYN/RST"
    return None


def dhcp_info(payload: bytes) -> tuple[int, str] | None:
    if len(payload) < 240 or payload[236:240] != b"\x63\x82\x53\x63":
        return None
    msg_type, server = 0, ""
    i = 240
    while i < len(payload):
        code = payload[i]
        if code == 0xFF:
            break
        if code == 0:
            i += 1
            continue
        if i + 1 >= len(payload):
            break
        length = payload[i + 1]
        value = payload[i + 2 : i + 2 + length]
        if code == 53 and value:
            msg_type = value[0]
        elif code == 54 and len(value) == 4:
            server = socket.inet_ntoa(value)
        i += 2 + length
    return msg_type, server


class Detectors:
    def __init__(self, options: dict[str, dict], gateways: set[str] | None = None) -> None:
        self.opts = {name: {**defaults, **(options.get(name) or {})} for name, defaults in detector_defaults.items()}
        self.gateways = gateways or set()
        self.ports: dict[str, Window] = {}
        self.hosts: dict[str, Window] = {}
        self.syns: dict[str, Window] = {}
        self.pings: dict[str, Window] = {}
        self.arp: dict[str, tuple[str, float]] = {}
        self.dhcp_servers: set[str] = {str(s) for s in self.opts["rogue_dhcp"].get("servers") or []}
        self.last_gc = 0.0

    def on(self, name: str) -> bool:
        return bool(self.opts[name].get("enabled", True))

    def _window(self, table: dict[str, Window], key: str, seconds: float) -> Window:
        win = table.get(key)
        if win is None:
            win = table[key] = Window(seconds)
        return win

    def _gc(self, ts: float) -> None:
        if ts - self.last_gc < 30:
            return
        self.last_gc = ts
        for table in (self.ports, self.hosts, self.syns, self.pings):
            for win in table.values():
                win.trim(ts)
            for key in [k for k, w in table.items() if not w.events]:
                del table[key]

    def process(self, pkt: Packet) -> list[Hit]:
        hits: list[Hit] = []
        self._gc(pkt.ts)
        if pkt.proto == "arp":
            if self.on("arp_spoof"):
                hits += self._arp(pkt)
            return hits
        if pkt.proto == "udp" and pkt.sport == 67 and pkt.dport == 68 and self.on("rogue_dhcp"):
            hits += self._dhcp(pkt)
        if not pkt.inbound:
            return hits
        if pkt.proto == "tcp":
            hits += self._tcp(pkt)
        elif pkt.proto == "udp" and pkt.sport not in udp_noise_sports and pkt.dport < 32768:
            hits += self._scan(pkt, f"{pkt.dport}/udp")
        elif pkt.proto == "icmp" and pkt.icmp_type in (8, 128):
            hits += self._icmp(pkt)
        return hits

    def _tcp(self, pkt: Packet) -> list[Hit]:
        hits: list[Hit] = []
        kind = stealth_kind(pkt.flags)
        if kind and self.on("stealth_scan"):
            hits.append(Hit("stealth_scan", f"TCP {kind} scan", f"{pkt.src} sent a {kind} probe to {pkt.dst}:{pkt.dport}; normal TCP stacks never send this flag combination", pkt.src, {"scan": kind, "flags": f"0x{pkt.flags:02x}", "dst_port": pkt.dport}))
        if pkt.flags & (tcp_syn | tcp_ack | tcp_rst | tcp_fin) == tcp_syn:
            hits += self._scan(pkt, f"{pkt.dport}/tcp")
            if self.on("syn_flood"):
                o = self.opts["syn_flood"]
                win = self._window(self.syns, pkt.src, float(o["window"]))
                win.add(pkt.ts)
                if win.count() >= int(o["rate"]):
                    hits.append(Hit("syn_flood", "SYN flood", f"{pkt.src} sent {win.count()} SYNs in {o['window']}s", pkt.src, {"syns": win.count(), "window": o["window"]}))
                    win.events.clear()
        return hits

    def _scan(self, pkt: Packet, port_key: str) -> list[Hit]:
        hits: list[Hit] = []
        if self.on("port_scan"):
            o = self.opts["port_scan"]
            win = self._window(self.ports, pkt.src, float(o["window"]))
            win.add(pkt.ts, (pkt.dst, port_key))
            if win.distinct() >= int(o["ports"]):
                ports = sorted({k[1] for _, k in win.events}, key=lambda p: int(p.split("/")[0]))
                hits.append(Hit("port_scan", "Port scan", f"{pkt.src} probed {len(ports)} ports in {o['window']}s", pkt.src, {"ports": len(ports), "sample": ", ".join(ports[:12]), "window": o["window"]}))
                win.events.clear()
        if self.on("host_sweep") and pkt.direction != "in":
            hits += self._scan_hosts(pkt, "Host sweep")
        return hits

    def _icmp(self, pkt: Packet) -> list[Hit]:
        hits: list[Hit] = []
        if self.on("host_sweep") and pkt.direction != "in":
            hits += self._scan_hosts(pkt, "Ping sweep")
        if self.on("icmp_flood"):
            o = self.opts["icmp_flood"]
            win = self._window(self.pings, pkt.src, float(o["window"]))
            win.add(pkt.ts)
            if win.count() >= int(o["rate"]):
                hits.append(Hit("icmp_flood", "ICMP flood", f"{pkt.src} sent {win.count()} echo requests in {o['window']}s", pkt.src, {"pings": win.count(), "window": o["window"]}))
                win.events.clear()
        return hits

    def _scan_hosts(self, pkt: Packet, title: str) -> list[Hit]:
        o = self.opts["host_sweep"]
        win = self._window(self.hosts, pkt.src, float(o["window"]))
        win.add(pkt.ts, pkt.dst)
        hosts = win.distinct()
        if hosts < int(o["hosts"]):
            return []
        win.events.clear()
        return [Hit("host_sweep", title, f"{pkt.src} probed {hosts} hosts in {o['window']}s", pkt.src, {"hosts": hosts, "window": o["window"]})]

    def _arp(self, pkt: Packet) -> list[Hit]:
        ip, mac = pkt.arp_spa, pkt.arp_sha
        if ip == "0.0.0.0" or mac in ("00:00:00:00:00:00", "ff:ff:ff:ff:ff:ff"):
            return []
        hits: list[Hit] = []
        known = self.arp.get(ip)
        if pkt.eth_src and pkt.eth_src != mac and pkt.arp_op == 2:
            hits.append(Hit("arp_spoof", "ARP reply with forged sender", f"ARP reply claims {ip} is at {mac} but the frame came from {pkt.eth_src}", ip, {"ip": ip, "claimed_mac": mac, "frame_mac": pkt.eth_src}))
        if known and known[0] != mac:
            gateway = ip in self.gateways
            title = "ARP spoofing of the gateway" if gateway else "ARP spoofing"
            hits.append(Hit("arp_spoof", title, f"{ip} moved from {known[0]} to {mac}; someone may be poisoning ARP caches to intercept traffic", ip, {"ip": ip, "old_mac": known[0], "new_mac": mac, "gateway": gateway, "attacker_mac": mac}))
        self.arp[ip] = (mac, pkt.ts)
        return hits

    def _dhcp(self, pkt: Packet) -> list[Hit]:
        info = dhcp_info(pkt.payload)
        if not info or info[0] not in (2, 5):
            return []
        server = info[1] or pkt.src
        if server in self.dhcp_servers or server in self.gateways:
            return []
        configured = bool(self.opts["rogue_dhcp"].get("servers"))
        if not configured and not self.dhcp_servers:
            self.dhcp_servers.add(server)
            return []
        kind = "OFFER" if info[0] == 2 else "ACK"
        return [Hit("rogue_dhcp", "Rogue DHCP server", f"DHCP {kind} from {server} ({pkt.eth_src}); the known DHCP server is {', '.join(sorted(self.dhcp_servers - {server})) or 'unset'}", server, {"server": server, "mac": pkt.eth_src, "message": kind})]


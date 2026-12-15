#!/usr/bin/env python3
import time
import logging

from .packet import Packet
from ..models import Finding, Severity
from .detect import Detectors, Hit, Window
from .rules import Content, Rule, RuleSet, flags_match, numeric_match, severity_names

log = logging.getLogger(__name__)

scanner_quiet_sec = 300
printable = bytes(range(32, 127))


def dns_name(pkt: Packet) -> bytes:
    data = pkt.payload
    if pkt.proto == "tcp":
        data = data[2:]
    if len(data) < 13:
        return b""
    labels, i = [], 12
    while i < len(data) and len(labels) < 64:
        n = data[i]
        if n == 0 or n & 0xC0:
            break
        labels.append(data[i + 1 : i + 1 + n])
        i += 1 + n
    return b".".join(labels)


def preview(payload: bytes, limit: int = 48) -> str:
    text = "".join(chr(b) if b in printable else "." for b in payload[:limit])
    return text + ("…" if len(payload) > limit else "")


class Engine:
    def __init__(self, ruleset: RuleSet, *, ignore_loopback: bool = True, never_drop: set[str] | None = None, gateways: set[str] | None = None) -> None:
        self.ruleset = ruleset
        self.ignore_loopback = bool(ruleset.settings.get("ignore_loopback", ignore_loopback))
        self.gateways = gateways or set()
        self.never_drop = {str(ip) for ip in ruleset.settings.get("never_drop") or []} | (never_drop or set()) | self.gateways
        self.detectors = Detectors(ruleset.detectors, self.gateways)
        self.buckets: dict[str, dict[int, list[Rule]]] = {}
        self.wild: dict[str, list[Rule]] = {}
        self.grams: dict[str, dict[bytes, list[Rule]]] = {}
        self.fired: dict[tuple, float] = {}
        self.counters: dict[tuple, Window] = {}
        self.scanners: dict[str, float] = {}
        self.packets = 0
        self.matches = 0
        self.last_gc = time.monotonic()
        for rule in ruleset.rules:
            if rule.anchor is not None and len(rule.anchor[0]) >= 3:
                self.grams.setdefault(rule.proto, {}).setdefault(rule.anchor[0][:3].lower(), []).append(rule)
                continue
            ports = None if rule.bidirectional or rule.proto in ("ip", "icmp", "arp") else rule.dport.explicit()
            if ports is None:
                self.wild.setdefault(rule.proto, []).append(rule)
                continue
            table = self.buckets.setdefault(rule.proto, {})
            for port in ports:
                table.setdefault(port, []).append(rule)

    def candidates(self, pkt: Packet) -> list[Rule]:
        protos = (pkt.proto, "ip") if pkt.proto in ("tcp", "udp", "icmp") else (pkt.proto,)
        out = []
        for proto in protos:
            out += self.wild.get(proto, ())
        if pkt.proto in ("tcp", "udp"):
            out += self.buckets.get(pkt.proto, {}).get(pkt.dport, ())
        if not pkt.payload:
            return out
        tables = [self.grams[p] for p in protos if p in self.grams]
        if not tables:
            return out
        low = pkt.payload.lower()
        present = {low[i : i + 3] for i in range(len(low) - 2)}
        for table in tables:
            for gram in present & table.keys():
                out += table[gram]
        return out

    def _buffer(self, name: str, pkt: Packet, cache: dict) -> bytes:
        if name != "dns":
            return pkt.payload
        if "dns" not in cache:
            cache["dns"] = dns_name(pkt) if 53 in (pkt.sport, pkt.dport) else b""
        return cache["dns"]

    def _contents(self, rule: Rule, pkt: Packet, cache: dict) -> bool:
        cursor = 0
        for c in rule.contents:
            hay = self._buffer(c.buffer, pkt, cache)
            if c.nocase:
                key = ("low", c.buffer)
                if key not in cache:
                    cache[key] = hay.lower()
                hay = cache[key]
            found = self._find(c, hay, cursor)
            if c.negated:
                if found >= 0:
                    return False
                continue
            if found < 0:
                return False
            cursor = found + len(c.pattern)
        for p in rule.pcres:
            hit = p.regex.search(self._buffer(p.buffer, pkt, cache)) is not None
            if hit == p.negated:
                return False
        return True

    @staticmethod
    def _find(c: Content, hay: bytes, cursor: int) -> int:
        pattern = c.pattern.lower() if c.nocase else c.pattern
        if c.relative:
            start = cursor + (c.distance or 0)
            end = start + c.within if c.within is not None else len(hay)
        else:
            start = c.offset or 0
            end = start + c.depth if c.depth is not None else len(hay)
        return hay.find(pattern, max(0, start), max(0, end))

    def match(self, rule: Rule, pkt: Packet, cache: dict) -> bool:
        if rule.direction == "inbound" and not pkt.inbound:
            return False
        if rule.direction == "outbound" and pkt.direction != "out":
            return False
        if rule.flags is not None and (pkt.proto != "tcp" or not flags_match(rule.flags, pkt.flags)):
            return False
        if rule.established and pkt.proto == "tcp" and pkt.flags & 0x12 == 0x02:
            return False
        if rule.dsize is not None and not numeric_match(rule.dsize, len(pkt.payload)):
            return False
        if rule.itype is not None and (pkt.icmp_type < 0 or not numeric_match(rule.itype, pkt.icmp_type)):
            return False
        if rule.icode is not None and (pkt.icmp_code < 0 or not numeric_match(rule.icode, pkt.icmp_code)):
            return False
        forward = rule.sport.match(pkt.sport) and rule.dport.match(pkt.dport) and rule.src.match(pkt.src) and rule.dst.match(pkt.dst)
        if not forward and not (rule.bidirectional and rule.sport.match(pkt.dport) and rule.dport.match(pkt.sport) and rule.src.match(pkt.dst) and rule.dst.match(pkt.src)):
            return False
        if rule.contents or rule.pcres:
            if not pkt.payload:
                return False
            if rule.anchor is not None:
                pattern, nocase, buffer = rule.anchor
                hay = self._buffer(buffer, pkt, cache)
                if nocase:
                    key = ("low", buffer)
                    if key not in cache:
                        cache[key] = hay.lower()
                    hay = cache[key]
                if pattern not in hay:
                    return False
            return self._contents(rule, pkt, cache)
        return True

    def _gate(self, key: tuple, ts: float, cooldown: float) -> bool:
        last = self.fired.get(key)
        if last is not None and ts - last < cooldown:
            return False
        self.fired[key] = ts
        return True

    def _threshold(self, rule: Rule, pkt: Packet) -> bool:
        if rule.threshold is None:
            return True
        track, count, seconds = rule.threshold
        key = (rule.sid, pkt.dst if track == "dst" else pkt.src)
        win = self.counters.get(key)
        if win is None:
            win = self.counters[key] = Window(seconds)
        win.add(pkt.ts)
        if win.count() < count:
            return False
        win.events.clear()
        return True

    def _gc(self) -> None:
        now = time.monotonic()
        if now - self.last_gc < 60:
            return
        self.last_gc = now
        wall = time.time()
        self.fired = {k: v for k, v in self.fired.items() if wall - v < 3600}
        self.scanners = {k: v for k, v in self.scanners.items() if wall - v < scanner_quiet_sec}
        for win in self.counters.values():
            win.trim(wall)
        self.counters = {k: w for k, w in self.counters.items() if w.events}

    def _action(self, action: str, remote: str) -> tuple[str, str]:
        if action == "drop" and remote in self.never_drop:
            return "alert", "protected address, not blocked"
        return action, ""

    def process(self, pkt: Packet) -> list[Finding]:
        self.packets += 1
        if pkt.loopback and self.ignore_loopback:
            return []
        self._gc()
        findings: list[Finding] = []
        for hit in self.detectors.process(pkt):
            f = self._hit_finding(hit, pkt)
            if f is not None:
                findings.append(f)
        if pkt.proto == "arp":
            return findings
        cache: dict = {}
        for rule in self.candidates(pkt):
            try:
                if not self.match(rule, pkt, cache):
                    continue
            except Exception:
                log.debug("rule evaluation failed", extra={"sid": rule.sid}, exc_info=True)
                continue
            if rule.is_connection and pkt.src in self.scanners:
                continue
            if not self._threshold(rule, pkt):
                continue
            remote = pkt.remote
            if not self._gate(("rule", rule.sid, remote), pkt.ts, rule.cooldown):
                continue
            findings.append(self._rule_finding(rule, pkt, remote))
        self.matches += len(findings)
        return findings

    def _hit_finding(self, hit: Hit, pkt: Packet) -> Finding | None:
        opts = self.detectors.opts[hit.kind]
        if not self._gate((hit.kind, hit.remote), pkt.ts, float(opts.get("cooldown", 60))):
            return None
        if hit.kind in ("port_scan", "host_sweep", "stealth_scan"):
            self.scanners[hit.remote] = pkt.ts
        action, note = self._action(str(opts.get("action", "alert")), hit.remote)
        remotes = () if hit.kind == "arp_spoof" else (hit.remote,)
        evidence = {"action": action, **({"note": note} if note else {}), **hit.evidence, "iface": pkt.iface}
        sev = severity_names.get(str(opts.get("severity", "medium")).lower(), Severity.MEDIUM)
        return Finding(id=f"ids_{hit.kind}", severity=sev, title=hit.title, detail=hit.detail, remotes=remotes, evidence=evidence)

    def _rule_finding(self, rule: Rule, pkt: Packet, remote: str) -> Finding:
        action, note = self._action(rule.action, remote)
        ports = pkt.proto in ("tcp", "udp")
        src = f"{pkt.src}:{pkt.sport}" if ports else pkt.src
        dst = f"{pkt.dst}:{pkt.dport}" if ports else pkt.dst
        evidence = {"action": action, "sid": rule.sid, "flow": f"{src} → {dst} {pkt.proto}"}
        if note:
            evidence["note"] = note
        if pkt.payload and (rule.contents or rule.pcres):
            evidence["payload"] = preview(pkt.payload)
        if rule.classtype:
            evidence["class"] = rule.classtype
        evidence.update({"rules": rule.origin, "direction": pkt.direction, "iface": pkt.iface})
        if rule.freeze:
            evidence["freeze"] = True
            evidence["local"] = [pkt.dst, pkt.dport] if pkt.direction != "out" else [pkt.src, pkt.sport]
            evidence["peer"] = [pkt.src, pkt.sport] if pkt.direction != "out" else [pkt.dst, pkt.dport]
        return Finding(id="ids_rule", severity=rule.severity, title=rule.msg, detail=f"{src} → {dst} ({pkt.proto}) matched sid {rule.sid}", remotes=(remote,), evidence=evidence)

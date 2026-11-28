"""Minimal Suricata-compatible rule engine: header + content + threshold."""
from __future__ import annotations

import logging
import re
import time
from dataclasses import dataclass, field

from .source import Packet

log = logging.getLogger(__name__)

_RULE_RE = re.compile(
    r'^(?P<action>alert|drop|reject|pass)\s+'
    r'(?P<proto>\w+)\s+'
    r'(?P<src>[\w.$]+)\s+(?P<sport>[\w]+)\s+'
    r'(?P<dir>->|<>)\s+'
    r'(?P<dst>[\w.$]+)\s+(?P<dport>[\w]+)\s+'
    r'\((?P<opts>.*)\)\s*$'
)

_QUOTED_CONTENT = re.compile(r'\bcontent:\s*"((?:[^"\\]|\\.)*)"')


def _decode_content(s: str) -> bytes:
    """Decode a Suricata content string: literals, |XX XX| hex, \\ escapes."""
    out = bytearray()
    i = 0
    while i < len(s):
        c = s[i]
        if c == "|":
            end = s.find("|", i + 1)
            if end < 0:
                out.extend(c.encode())
                i += 1
                continue
            for tok in s[i + 1:end].split():
                try:
                    out.append(int(tok, 16))
                except ValueError:
                    pass
            i = end + 1
        elif c == "\\" and i + 1 < len(s):
            out.extend(s[i + 1].encode())
            i += 2
        else:
            out.extend(c.encode())
            i += 1
    return bytes(out)


@dataclass
class Rule:
    sid: int
    action: str
    proto: str
    src: str
    sport: str
    dst: str
    dport: str
    msg: str
    content: bytes | None = None
    flags: int | None = None
    classtype: str = ""
    threshold_type: str | None = None
    threshold_count: int = 0
    threshold_seconds: int = 0
    track: str = "by_src"

    counters: dict[str, list[float]] = field(default_factory=dict)

    def matches_header(self, pkt: Packet) -> bool:
        if self.proto != "ip" and pkt.proto != self.proto:
            return False
        if self.flags is not None and pkt.flags != self.flags:
            return False
        if self.sport != "any" and str(pkt.src_port) != self.sport:
            return False
        if self.dport != "any" and str(pkt.dst_port) != self.dport:
            return False
        return True

    def matches_payload(self, pkt: Packet) -> bool:
        if self.content is None:
            return True
        return self.content in pkt.payload

    def threshold_hit(self, pkt: Packet) -> bool:
        if not self.threshold_type or self.threshold_count <= 0:
            return True
        key = pkt.src_ip if self.track == "by_src" else pkt.dst_ip
        now = time.time()
        window_start = now - self.threshold_seconds
        stamps = [t for t in self.counters.get(key, []) if t >= window_start]
        stamps.append(now)
        self.counters[key] = stamps
        n = len(stamps)
        if self.threshold_type == "both":
            return n == self.threshold_count
        if self.threshold_type == "threshold":
            return n % self.threshold_count == 0
        if self.threshold_type == "limit":
            return n <= self.threshold_count
        return False


def _parse_opts(raw: str) -> dict[str, str]:
    """Split `key:value; key:value; ...` while preserving quoted values."""
    out: dict[str, str] = {}
    for m in re.finditer(r'(\w+)\s*:\s*("[^"]*"|[^;]+)', raw):
        out[m.group(1)] = m.group(2).strip().strip('"')
    return out


def parse_rule(line: str) -> Rule | None:
    line = line.strip()
    if not line or line.startswith("#"):
        return None
    m = _RULE_RE.match(line)
    if not m:
        return None
    opts = _parse_opts(m.group("opts"))

    content = None
    cm = _QUOTED_CONTENT.search(m.group("opts"))
    if cm:
        content = _decode_content(cm.group(1))

    flags = None
    if "flags" in opts and "S" in opts["flags"]:
        flags = 0x02  # SYN

    th = None
    th_count = th_secs = 0
    track = "by_src"
    if "threshold" in opts:
        for part in opts["threshold"].split(","):
            toks = part.strip().split()
            if len(toks) < 2:
                continue
            if toks[0] == "type":
                th = toks[1]
            elif toks[0] == "count":
                try:
                    th_count = int(toks[1])
                except ValueError:
                    pass
            elif toks[0] == "seconds":
                try:
                    th_secs = int(toks[1])
                except ValueError:
                    pass
            elif toks[0] == "track":
                track = toks[1]

    sid_raw = opts.get("sid", "")
    sid = int(sid_raw) if sid_raw.isdigit() else 0

    return Rule(
        sid=sid,
        action=m.group("action"),
        proto=m.group("proto"),
        src=m.group("src"), sport=m.group("sport"),
        dst=m.group("dst"), dport=m.group("dport"),
        msg=opts.get("msg", ""),
        content=content, flags=flags,
        classtype=opts.get("classtype", ""),
        threshold_type=th, threshold_count=th_count,
        threshold_seconds=th_secs, track=track,
    )


def load_rules(path: str) -> list[Rule]:
    rules: list[Rule] = []
    with open(path) as f:
        for line in f:
            r = parse_rule(line)
            if r:
                rules.append(r)
    log.info("rules loaded", extra={"count": len(rules), "path": path})
    return rules

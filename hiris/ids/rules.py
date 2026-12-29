#!/usr/bin/env python3
import re
import logging
import ipaddress

from typing import Any
from pathlib import Path
from ..models import Severity
from dataclasses import dataclass, field

log = logging.getLogger(__name__)

default_vars = {"HOME_NET": "any", "EXTERNAL_NET": "any", "HTTP_SERVERS": "$HOME_NET", "SMTP_SERVERS": "$HOME_NET", "SQL_SERVERS": "$HOME_NET", "DNS_SERVERS": "$HOME_NET", "TELNET_SERVERS": "$HOME_NET", "AIM_SERVERS": "any", "DC_SERVERS": "$HOME_NET", "DNP3_SERVER": "$HOME_NET", "DNP3_CLIENT": "$HOME_NET", "MODBUS_CLIENT": "$HOME_NET", "MODBUS_SERVER": "$HOME_NET", "ENIP_CLIENT": "$HOME_NET", "ENIP_SERVER": "$HOME_NET"}
default_port_vars = {"HTTP_PORTS": "[80,81,311,383,591,593,901,1220,1414,1741,1830,2301,2381,2809,3037,3128,3702,4343,4848,5250,6988,7000,7001,7144,7145,7510,7777,7779,8000,8008,8014,8028,8080,8085,8088,8090,8118,8123,8180,8181,8243,8280,8300,8800,8888,8899,9000,9060,9080,9090,9091,9443,9999,11371,34443,34444,41080,50002,55555]", "SHELLCODE_PORTS": "!80", "ORACLE_PORTS": "1521", "SSH_PORTS": "22", "DNP3_PORTS": "20000", "MODBUS_PORTS": "502", "FILE_DATA_PORTS": "[$HTTP_PORTS,110,143]", "FTP_PORTS": "21", "GENEVE_PORTS": "6081", "VXLAN_PORTS": "4789", "TEREDO_PORTS": "3544", "SIP_PORTS": "[5060,5061,5600]"}

strict_keywords = {"byte_test", "byte_jump", "byte_extract", "byte_math", "lua", "luajit", "xbits", "hostbits", "base64_decode", "base64_data", "asn1", "ssl_state", "ssl_version", "app-layer-event", "decode-event", "stream-event", "iprep", "datarep", "dataset", "ja3.hash", "ja3s.hash", "ja3.string", "ja4.hash", "ttl", "ip_proto", "id", "seq", "ack", "window", "fragbits", "fragoffset", "icmp_id", "icmp_seq", "sameip", "stream_size", "urilen", "bsize", "ipopts", "tls.cert_subject", "tls.cert_issuer", "tls.cert_serial", "tls.cert_fingerprint", "filemd5", "filesha1", "filesha256", "filemagic", "filestore", "transform", "pcrexform", "to_lowercase", "dotprefix", "strip_whitespace", "compress_whitespace", "url_decode", "xor", "entropy", "flowint", "replace"}
dns_buffers = {"dns.query", "dns_query", "dns.queries.rrname", "dns.answers.rrname"}
loose_buffers = {"http_uri", "http.uri", "http_raw_uri", "http.uri.raw", "http_header", "http.header", "http_raw_header", "http.header.raw", "http_cookie", "http.cookie", "http_method", "http.method", "http_client_body", "http.request_body", "http_server_body", "http.response_body", "http_stat_code", "http.stat_code", "http_stat_msg", "http.stat_msg", "http_user_agent", "http.user_agent", "http_host", "http.host", "http_raw_host", "http.host.raw", "http.request_line", "http.response_line", "http.accept", "http.accept_lang", "http.accept_enc", "http.referer", "http.connection", "http.content_type", "http.content_len", "http.start", "http.protocol", "http.location", "http.server", "http_header_names", "http.header_names", "file_data", "file.data", "pkt_data", "tls.sni", "tls_sni", "tls.certs", "ssh.proto", "ssh_proto", "ssh.software", "ssh_software", "ftpdata_command", "smb.named_pipe", "smb.share", "krb5_cname", "krb5_sname", "sip.method", "sip.uri"}
proto_map = {"tcp": "tcp", "tcp-pkt": "tcp", "tcp-stream": "tcp", "udp": "udp", "icmp": "icmp", "ip": "ip", "any": "ip", "pkthdr": "ip", "http": "tcp", "http1": "tcp", "http2": "tcp", "tls": "tcp", "ssh": "tcp", "ftp": "tcp", "ftp-data": "tcp", "smtp": "tcp", "imap": "tcp", "pop3": "tcp", "smb": "tcp", "dcerpc": "tcp", "krb5": "ip", "dns": "ip", "ntp": "udp", "dhcp": "udp", "snmp": "udp", "sip": "ip", "rdp": "tcp", "mqtt": "tcp", "nfs": "ip", "tftp": "udp", "ikev2": "udp", "modbus": "tcp", "dnp3": "tcp", "enip": "ip", "rfb": "tcp", "quic": "udp", "ldap": "tcp", "arp": "arp"}
priority_sev = {1: Severity.HIGH, 2: Severity.MEDIUM, 3: Severity.LOW, 4: Severity.INFO}
severity_names = {s.value: s for s in Severity}
tcp_flag_bits = {"F": 0x01, "S": 0x02, "R": 0x04, "P": 0x08, "A": 0x10, "U": 0x20, "E": 0x40, "C": 0x80, "1": 0x80, "2": 0x40}

_header = re.compile(r"^\s*(alert|drop|reject|rejectsrc|rejectdst|rejectboth|pass|log|sdrop)\s+(\S+)\s+(\S+|\[[^\]]*\])\s+(\S+|\[[^\]]*\])\s+(->|<>)\s+(\S+|\[[^\]]*\])\s+(\S+|\[[^\]]*\])\s*\((.*)\)\s*$")


class RuleError(ValueError):
    pass


@dataclass(slots=True)
class AddrSet:
    include: list = field(default_factory=list)
    exclude: list = field(default_factory=list)
    any: bool = True
    memo: dict = field(default_factory=dict, compare=False, repr=False)

    def match(self, ip: str) -> bool:
        if self.any and not self.exclude:
            return True
        hit = self.memo.get(ip)
        if hit is None:
            if len(self.memo) > 4096:
                self.memo.clear()
            hit = self.memo[ip] = self._match(ip)
        return hit

    def _match(self, ip: str) -> bool:
        try:
            addr = ipaddress.ip_address(ip)
        except ValueError:
            return False
        if any(addr.version == n.version and addr in n for n in self.exclude):
            return False
        return self.any or any(addr.version == n.version and addr in n for n in self.include)


@dataclass(slots=True)
class PortSet:
    include: list = field(default_factory=list)
    exclude: list = field(default_factory=list)
    any: bool = True
    memo: dict = field(default_factory=dict, compare=False, repr=False)

    def match(self, port: int) -> bool:
        if self.any and not self.exclude:
            return True
        hit = self.memo.get(port)
        if hit is None:
            if len(self.memo) > 8192:
                self.memo.clear()
            hit = self.memo[port] = self._match(port)
        return hit

    def _match(self, port: int) -> bool:
        if any(lo <= port <= hi for lo, hi in self.exclude):
            return False
        return self.any or any(lo <= port <= hi for lo, hi in self.include)

    def explicit(self) -> set[int] | None:
        if self.any or self.exclude:
            return None
        ports: set[int] = set()
        for lo, hi in self.include:
            if hi - lo > 64:
                return None
            ports.update(range(lo, hi + 1))
        return ports if len(ports) <= 256 else None


@dataclass(slots=True)
class Content:
    pattern: bytes
    nocase: bool = False
    negated: bool = False
    offset: int | None = None
    depth: int | None = None
    distance: int | None = None
    within: int | None = None
    buffer: str = "raw"

    @property
    def relative(self) -> bool:
        return self.distance is not None or self.within is not None


@dataclass(slots=True)
class Pcre:
    regex: re.Pattern
    negated: bool = False
    buffer: str = "raw"


@dataclass(slots=True)
class Rule:
    sid: int
    msg: str
    action: str = "alert"
    severity: Severity = Severity.MEDIUM
    proto: str = "ip"
    src: AddrSet = field(default_factory=AddrSet)
    sport: PortSet = field(default_factory=PortSet)
    dst: AddrSet = field(default_factory=AddrSet)
    dport: PortSet = field(default_factory=PortSet)
    bidirectional: bool = False
    direction: str = "any"
    contents: list[Content] = field(default_factory=list)
    pcres: list[Pcre] = field(default_factory=list)
    flags: tuple[int, int, str] | None = None
    established: bool = False
    dsize: tuple[str, int, int] | None = None
    itype: tuple[str, int, int] | None = None
    icode: tuple[str, int, int] | None = None
    threshold: tuple[str, int, float] | None = None
    cooldown: float = 60.0
    freeze: bool = False
    rev: int = 1
    classtype: str = ""
    techniques: tuple[str, ...] = ()
    origin: str = ""
    anchor: tuple[bytes, bool, str] | None = None

    @property
    def is_connection(self) -> bool:
        return not self.contents and not self.pcres

    def finalize(self) -> "Rule":
        best = None
        for c in self.contents:
            if c.negated or c.buffer == "dns":
                continue
            if best is None or len(c.pattern) > len(best.pattern):
                best = c
        self.anchor = (best.pattern.lower() if best.nocase else best.pattern, best.nocase, best.buffer) if best else None
        return self


def _split_list(text: str) -> list[str]:
    text = text.strip()
    if text.startswith("[") and text.endswith("]"):
        text = text[1:-1]
    out, depth, cur = [], 0, ""
    for ch in text:
        if ch == "[":
            depth += 1
        elif ch == "]":
            depth -= 1
        if ch == "," and depth == 0:
            out.append(cur.strip())
            cur = ""
            continue
        cur += ch
    if cur.strip():
        out.append(cur.strip())
    return out


def _negate(sub, cls):
    if sub.any and not sub.exclude:
        raise RuleError("!any")
    if sub.any:
        return cls(include=list(sub.exclude), any=False)
    return cls(exclude=list(sub.include), any=True)


def _parse_set(spec: Any, variables: dict[str, str], leaf, cls, depth: int):
    if depth > 8:
        raise RuleError("variable recursion")
    if isinstance(spec, list):
        spec = "[" + ",".join(str(s) for s in spec) + "]"
    spec = str(spec).strip()
    neg_all = spec.startswith("!")
    spec = spec[1:].strip() if neg_all else spec
    out = cls(any=False)
    positive = False
    for item in _split_list(spec) if spec.startswith("[") else [spec]:
        neg = item.startswith("!")
        item = item[1:].strip() if neg else item
        if item.lower() == "any":
            sub = cls(any=True)
        elif item.startswith("$"):
            name = item[1:]
            if name not in variables and name.upper() not in variables:
                raise RuleError(f"unknown variable {item}")
            sub = _parse_set(variables.get(name, variables.get(name.upper())), variables, leaf, cls, depth + 1)
        elif item.startswith("["):
            sub = _parse_set(item, variables, leaf, cls, depth + 1)
        else:
            sub = cls(include=[leaf(item)], any=False)
        if neg:
            if sub.any and not sub.exclude:
                raise RuleError("!any")
            out.exclude += sub.include
            continue
        positive = True
        out.include += sub.include
        out.exclude += sub.exclude
        out.any = out.any or sub.any
    if not positive:
        out.any = True
    return _negate(out, cls) if neg_all else out


def _net(item: str):
    try:
        return ipaddress.ip_network(item, strict=False)
    except ValueError as exc:
        raise RuleError(f"bad address {item}") from exc


def _port_range(item: str) -> tuple[int, int]:
    item = item.replace("-", ":")
    try:
        if ":" in item:
            lo, hi = item.split(":", 1)
            rng = int(lo or 0), int(hi or 65535)
        else:
            rng = int(item), int(item)
    except ValueError as exc:
        raise RuleError(f"bad port {item}") from exc
    if not (0 <= rng[0] <= rng[1] <= 65535):
        raise RuleError(f"bad port range {item}")
    return rng


def parse_addrs(spec: Any, variables: dict[str, str]) -> AddrSet:
    return _parse_set(spec, variables, _net, AddrSet, 0)


def parse_ports(spec: Any, variables: dict[str, str]) -> PortSet:
    if spec is None:
        return PortSet()
    if isinstance(spec, int):
        return PortSet(include=[(spec, spec)], any=False)
    return _parse_set(spec, variables, _port_range, PortSet, 0)


def decode_content(raw: str) -> bytes:
    out = bytearray()
    i, hex_mode = 0, False
    while i < len(raw):
        ch = raw[i]
        if ch == "|":
            hex_mode = not hex_mode
            i += 1
            continue
        if hex_mode:
            chunk = ""
            while i < len(raw) and raw[i] != "|":
                chunk += raw[i]
                i += 1
            try:
                out += bytes.fromhex(chunk.replace(" ", ""))
            except ValueError as exc:
                raise RuleError(f"bad hex {chunk!r}") from exc
            continue
        if ch == "\\" and i + 1 < len(raw):
            out += raw[i + 1].encode("latin-1", "replace")
            i += 2
            continue
        out += ch.encode("utf-8")
        i += 1
    if hex_mode:
        raise RuleError("unterminated hex block")
    return bytes(out)


def compile_pcre(spec: str) -> tuple[re.Pattern, bool]:
    neg = spec.startswith("!")
    spec = spec[1:] if neg else spec
    spec = spec.strip().strip('"')
    if not spec.startswith("/"):
        raise RuleError("pcre must start with /")
    end = spec.rfind("/")
    if end <= 0:
        raise RuleError("unterminated pcre")
    body, mods = spec[1:end], spec[end + 1 :]
    flags = 0
    flags |= re.IGNORECASE if "i" in mods else 0
    flags |= re.DOTALL if "s" in mods else 0
    flags |= re.MULTILINE if "m" in mods else 0
    flags |= re.VERBOSE if "x" in mods else 0
    body = re.sub(r"\(\?<([A-Za-z_]\w*)>", r"(?P<\1>", body)
    try:
        return re.compile(body.encode("latin-1", "replace"), flags), neg
    except (re.error, OverflowError) as exc:
        raise RuleError(f"pcre: {exc}") from exc


def _numeric(spec: str) -> tuple[str, int, int]:
    spec = spec.strip().replace(" ", "")
    if "<>" in spec:
        lo, hi = spec.split("<>", 1)
        return ("range", int(lo), int(hi))
    for op in ("<=", ">=", "!=", "<", ">", "="):
        if spec.startswith(op):
            return (op, int(spec[len(op) :]), 0)
    return ("=", int(spec), 0)


def numeric_match(cond: tuple[str, int, int], value: int) -> bool:
    op, a, b = cond
    if op == "range":
        return a < value < b
    return {"<": value < a, ">": value > a, "<=": value <= a, ">=": value >= a, "!=": value != a, "=": value == a}[op]


def parse_flags(spec: str) -> tuple[int, int, str]:
    spec = spec.strip()
    ignore = 0
    if "," in spec:
        spec, ign = spec.split(",", 1)
        for ch in ign.strip():
            ignore |= tcp_flag_bits.get(ch.upper(), 0)
    mode = "exact"
    if spec and spec[0] in "+*!":
        mode, spec = {"+": "all", "*": "any", "!": "not"}[spec[0]], spec[1:]
    if spec and spec[-1] in "+*!":
        mode, spec = {"+": "all", "*": "any", "!": "not"}[spec[-1]], spec[:-1]
    mask = 0
    for ch in spec:
        if ch == "0":
            continue
        if ch.upper() not in tcp_flag_bits:
            raise RuleError(f"bad tcp flag {ch}")
        mask |= tcp_flag_bits[ch.upper()]
    if mode == "exact" and not mask & 0xC0:
        ignore |= 0xC0
    return mask, ignore, mode


def flags_match(cond: tuple[int, int, str], flags: int) -> bool:
    mask, ignore, mode = cond
    flags &= ~ignore & 0xFF
    if mode == "all":
        return flags & mask == mask
    if mode == "any":
        return bool(flags & mask)
    if mode == "not":
        return not flags & mask
    return flags == mask


def _split_options(body: str) -> list[tuple[str, str]]:
    out, cur, quoted, i = [], "", False, 0
    while i < len(body):
        ch = body[i]
        if ch == "\\" and i + 1 < len(body):
            cur += ch + body[i + 1]
            i += 2
            continue
        if ch == '"':
            quoted = not quoted
        if ch == ";" and not quoted:
            if cur.strip():
                out.append(cur.strip())
            cur = ""
        else:
            cur += ch
        i += 1
    if cur.strip():
        out.append(cur.strip())
    pairs = []
    for opt in out:
        key, _, val = opt.partition(":")
        pairs.append((key.strip().lower(), val.strip()))
    return pairs


def _unquote(val: str) -> str:
    val = val.strip()
    if len(val) >= 2 and val[0] == '"' and val[-1] == '"':
        return val[1:-1]
    return val


def _threshold(val: str) -> tuple[str, int, float] | None:
    parts = {}
    for item in val.split(","):
        k, _, v = item.strip().partition(" ")
        parts[k.strip()] = v.strip()
    kind = parts.get("type", "threshold")
    track = "dst" if parts.get("track", "by_src").endswith("dst") else "src"
    count = int(parts.get("count", "1"))
    seconds = float(parts.get("seconds", "60"))
    if kind == "limit":
        return None
    return (track, count, seconds)


def parse_snort(line: str, variables: dict[str, str], origin: str = "") -> Rule | None:
    m = _header.match(line)
    if not m:
        raise RuleError("unparseable rule header")
    action, proto, src, sport, arrow, dst, dport, body = m.groups()
    if action == "pass":
        return None
    proto_l = proto.lower()
    if proto_l not in proto_map:
        raise RuleError(f"unsupported protocol {proto}")
    rule = Rule(sid=0, msg="", action="drop" if action in ("drop", "sdrop") or action.startswith("reject") else "alert", proto=proto_map[proto_l], src=parse_addrs(src, variables), sport=parse_ports(sport, variables), dst=parse_addrs(dst, variables), dport=parse_ports(dport, variables), bidirectional=arrow == "<>", origin=origin)
    if proto_l == "dns":
        rule.dport = rule.dport if not rule.dport.any else PortSet(include=[(53, 53)], any=False)
    sticky = "raw"
    last: Content | Pcre | None = None
    priority = None
    for key, val in _split_options(body):
        if key in strict_keywords:
            raise RuleError(f"unsupported keyword {key}")
        if key == "isdataat" and val.startswith("!"):
            continue
        if key == "flowbits":
            low = val.lower()
            if low.startswith(("isset", "isnotset", "noalert")):
                raise RuleError("flowbits dependency")
            continue
        if key == "msg":
            rule.msg = _unquote(val)
        elif key == "sid":
            rule.sid = int(val)
        elif key == "rev":
            rule.rev = int(val)
        elif key == "classtype":
            rule.classtype = val
        elif key == "priority":
            priority = int(val)
        elif key == "content":
            neg = val.startswith("!")
            raw = _unquote(val[1:] if neg else val)
            pattern = decode_content(raw)
            if not pattern:
                raise RuleError("empty content")
            last = Content(pattern=pattern, negated=neg, buffer="dns" if sticky in dns_buffers else ("loose" if sticky in loose_buffers else "raw"))
            rule.contents.append(last)
        elif key == "pcre":
            regex, neg = compile_pcre(val)
            last = Pcre(regex=regex, negated=neg, buffer="dns" if sticky in dns_buffers else "raw")
            rule.pcres.append(last)
        elif key == "nocase" and isinstance(last, Content):
            last.nocase = True
        elif key in ("offset", "depth", "distance", "within") and isinstance(last, Content):
            try:
                setattr(last, key, int(val))
            except ValueError as exc:
                raise RuleError(f"{key} uses a variable") from exc
        elif key == "fast_pattern" or key == "rawbytes":
            continue
        elif key in loose_buffers or key in dns_buffers:
            if val == "" and isinstance(last, Content) and key.startswith(("http_", "dns_", "tls_", "ssh_")) and key not in ("http.uri",):
                last.buffer = "dns" if key in dns_buffers else "loose"
                last.offset = last.depth = last.distance = last.within = None
            else:
                sticky = key
        elif key == "flags":
            rule.flags = parse_flags(val)
        elif key == "flow":
            rule.established = "established" in val
        elif key == "dsize":
            rule.dsize = _numeric(val)
        elif key == "itype":
            rule.itype = _numeric(val)
        elif key == "icode":
            rule.icode = _numeric(val)
        elif key == "threshold":
            rule.threshold = _threshold(val)
        elif key == "detection_filter":
            rule.threshold = _threshold("type threshold, " + val)
    if not rule.sid:
        raise RuleError("missing sid")
    for c in rule.contents:
        if c.buffer != "raw":
            c.offset = c.depth = c.distance = c.within = None
    rule.severity = priority_sev.get(priority or 0, Severity.HIGH if rule.classtype in ("trojan-activity", "attempted-admin", "successful-admin", "shellcode-detect", "command-and-control", "exploit-kit", "web-application-attack") else Severity.MEDIUM)
    return rule.finalize()


def parse_native(entry: dict, variables: dict[str, str], origin: str = "") -> Rule:
    if not isinstance(entry, dict):
        raise RuleError("rule must be a mapping")
    try:
        sid = int(entry["id"])
    except (KeyError, TypeError, ValueError) as exc:
        raise RuleError("rule needs a numeric id") from exc
    name = str(entry.get("name") or entry.get("msg") or f"rule {sid}")
    action = str(entry.get("action", "alert")).lower()
    if action not in ("alert", "drop"):
        raise RuleError(f"action must be alert or drop, got {action}")
    sev = severity_names.get(str(entry.get("severity", "medium")).lower())
    if sev is None:
        raise RuleError(f"bad severity {entry.get('severity')}")
    proto = str(entry.get("proto", "ip")).lower()
    if proto not in proto_map:
        raise RuleError(f"bad proto {proto}")
    direction = str(entry.get("direction", "inbound")).lower()
    if direction not in ("inbound", "outbound", "any"):
        raise RuleError(f"bad direction {direction}")
    rule = Rule(sid=sid, msg=name, action=action, severity=sev, proto=proto_map[proto], src=parse_addrs(entry.get("src", "any"), variables), sport=parse_ports(entry.get("src_port"), variables), dst=parse_addrs(entry.get("dst", "any"), variables), dport=parse_ports(entry.get("dst_port"), variables), direction=direction, cooldown=float(entry.get("cooldown", 60)), freeze=bool(entry.get("freeze", False)), classtype=str(entry.get("class", "")), techniques=tuple(str(t) for t in (entry.get("techniques") or [])), origin=origin)
    nocase = bool(entry.get("nocase", False))
    contents = entry.get("content", [])
    for item in [contents] if isinstance(contents, str) else contents:
        neg = isinstance(item, str) and item.startswith("!")
        text = item[1:] if neg else item
        rule.contents.append(Content(pattern=decode_content(str(text)), nocase=nocase, negated=neg))
    regexes = entry.get("regex", [])
    for item in [regexes] if isinstance(regexes, str) else regexes:
        try:
            rule.pcres.append(Pcre(regex=re.compile(str(item).encode(), re.IGNORECASE if nocase else 0)))
        except re.error as exc:
            raise RuleError(f"regex: {exc}") from exc
    if entry.get("flags") is not None:
        rule.flags = parse_flags(str(entry["flags"]))
    if entry.get("dsize") is not None:
        rule.dsize = _numeric(str(entry["dsize"]))
    if entry.get("icmp_type") is not None:
        rule.itype = _numeric(str(entry["icmp_type"]))
    if entry.get("icmp_code") is not None:
        rule.icode = _numeric(str(entry["icmp_code"]))
    th = entry.get("threshold")
    if isinstance(th, dict):
        rule.threshold = ("dst" if str(th.get("track", "src")) == "dst" else "src", int(th.get("count", 1)), float(th.get("seconds", 60)))
    return rule.finalize()


@dataclass(slots=True)
class RuleSet:
    rules: list[Rule] = field(default_factory=list)
    detectors: dict[str, dict] = field(default_factory=dict)
    settings: dict[str, Any] = field(default_factory=dict)
    variables: dict[str, str] = field(default_factory=dict)
    skipped: int = 0
    errors: list[str] = field(default_factory=list)
    files: list[str] = field(default_factory=list)


def bundled_rules() -> Path:
    return Path(__file__).resolve().parent.parent / "rules" / "hiris.yml"


def _merge_vars(ruleset: RuleSet, raw: dict) -> None:
    for k, v in (raw or {}).items():
        val = "[" + ",".join(str(x) for x in v) + "]" if isinstance(v, list) else str(v)
        ruleset.variables[str(k)] = val
        ruleset.variables[str(k).upper()] = val


def _load_yaml(path: Path, ruleset: RuleSet) -> None:
    import yaml

    data = yaml.safe_load(path.read_text()) or {}
    if not isinstance(data, dict):
        raise RuleError(f"{path}: top level must be a mapping")
    _merge_vars(ruleset, data.get("vars", {}))
    ruleset.settings.update(data.get("settings") or {})
    for name, opts in (data.get("detectors") or {}).items():
        ruleset.detectors[str(name)] = dict(opts or {})
    for i, entry in enumerate(data.get("rules") or []):
        try:
            ruleset.rules.append(parse_native(entry, ruleset.variables, origin=path.name))
        except (RuleError, ValueError) as exc:
            ruleset.skipped += 1
            ruleset.errors.append(f"{path.name} rule #{i + 1}: {exc}")


def _load_snort(path: Path, ruleset: RuleSet) -> None:
    pending = ""
    for lineno, line in enumerate(path.read_text(errors="replace").splitlines(), 1):
        line = line.strip()
        if line.endswith("\\"):
            pending += line[:-1] + " "
            continue
        line, pending = pending + line, ""
        if not line or line.startswith("#"):
            continue
        if line.lower().startswith(("var ", "ipvar ", "portvar ")):
            _, name, value = line.split(None, 2)
            ruleset.variables[name] = value
            continue
        try:
            rule = parse_snort(line, ruleset.variables, origin=path.name)
        except (RuleError, ValueError, IndexError) as exc:
            ruleset.skipped += 1
            if len(ruleset.errors) < 200:
                ruleset.errors.append(f"{path.name}:{lineno}: {exc}")
            continue
        if rule is not None:
            ruleset.rules.append(rule)


def load(paths: list[str | Path] | None = None, *, include_bundled: bool = True, home_net: list[str] | None = None) -> RuleSet:
    ruleset = RuleSet(variables={**default_vars, **default_port_vars})
    if home_net:
        _merge_vars(ruleset, {"HOME_NET": home_net})
    files = [bundled_rules()] if include_bundled else []
    files += [Path(p) for p in paths or []]
    seen = set()
    for path in files:
        if path.is_dir():
            children = sorted(p for p in path.iterdir() if p.suffix in (".rules", ".yml", ".yaml"))
        else:
            children = [path]
        for child in children:
            if child.resolve() in seen:
                continue
            seen.add(child.resolve())
            if not child.is_file():
                raise FileNotFoundError(str(child))
            if child.suffix in (".yml", ".yaml"):
                _load_yaml(child, ruleset)
            else:
                _load_snort(child, ruleset)
            ruleset.files.append(str(child))
    unique: dict[int, Rule] = {}
    shared: dict[str, Any] = {}
    for rule in ruleset.rules:
        rule.sport = shared.setdefault("p" + repr(rule.sport), rule.sport)
        rule.dport = shared.setdefault("p" + repr(rule.dport), rule.dport)
        rule.src = shared.setdefault(repr(rule.src), rule.src)
        rule.dst = shared.setdefault(repr(rule.dst), rule.dst)
        unique[rule.sid] = rule
    ruleset.rules = list(unique.values())
    return ruleset

"""Network detector: run Suricata-style rules against packets, emit Findings."""
from __future__ import annotations

import logging
from typing import Iterable

from ..config import Config
from ..models import Finding, Severity
from ..network.rules import Rule
from ..network.source import Packet

log = logging.getLogger(__name__)

_SEV = {
    "attempted-admin": Severity.HIGH,
    "attempted-user": Severity.MEDIUM,
    "attempted-recon": Severity.LOW,
    "web-application-attack": Severity.CRITICAL,
    "bad-unknown": Severity.MEDIUM,
    "misc-attack": Severity.HIGH,
    "not-suspicious": Severity.LOW,
    "protocol-command-decode": Severity.HIGH,
}


def detect_packets(packets: Iterable[Packet], rules: list[Rule]) -> list[Finding]:
    findings: list[Finding] = []
    for pkt in packets:
        for rule in rules:
            if not rule.matches_header(pkt):
                continue
            if not rule.matches_payload(pkt):
                continue
            if not rule.threshold_hit(pkt):
                continue
            findings.append(Finding(
                id=f"network_{rule.sid}",
                severity=_SEV.get(rule.classtype, Severity.MEDIUM),
                title=rule.msg or f"Network rule {rule.sid}",
                detail=(
                    f"{pkt.src_ip}:{pkt.src_port} -> "
                    f"{pkt.dst_ip}:{pkt.dst_port}"
                ),
                remotes=(pkt.src_ip,),
                evidence={
                    "sid": rule.sid,
                    "msg": rule.msg,
                    "classtype": rule.classtype,
                    "src": [pkt.src_ip, pkt.src_port],
                    "dst": [pkt.dst_ip, pkt.dst_port],
                },
            ))
    return findings

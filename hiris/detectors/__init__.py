"""Detector registry and aggregation."""
from __future__ import annotations

import logging
import time
from typing import Callable, Mapping

from ..config import Config
from ..models import Finding, Process

log = logging.getLogger(__name__)

Detector = Callable[[Mapping[int, Process], Config], list[Finding]]


def _registry() -> list[tuple[str, Detector]]:
    from . import artifacts, network, persistence, rootkit
    return [
        ("rootkit", rootkit.detect),
        ("network", network.detect),
        ("artifacts", artifacts.detect),
        ("persistence", persistence.detect),
    ]


def run_all(procs: Mapping[int, Process], cfg: Config) -> list[Finding]:
    findings: list[Finding] = []
    for name, fn in _registry():
        start = time.perf_counter()
        try:
            result = fn(procs, cfg)
        except Exception:  # noqa: BLE001 - one broken detector must not stop the scan
            log.exception("detector failed", extra={"detector": name})
            continue
        elapsed = time.perf_counter() - start
        log.info("detector finished", extra={"detector": name,
                                             "findings": len(result),
                                             "seconds": round(elapsed, 3)})
        findings.extend(result)
    return findings

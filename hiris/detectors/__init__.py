#!/usr/bin/env python3
import time
import logging

from ..config import Config
from ..mitre import tag
from ..models import Finding, Process
from collections.abc import Callable, Mapping

log = logging.getLogger(__name__)

detector_fn = Callable[[Mapping[int, Process], Config], list[Finding]]


def _registry() -> list[tuple[str, detector_fn]]:
    from . import artifacts, memory, network, persistence, rootkit, shells

    return [
        ("rootkit", rootkit.detect),
        ("network", network.detect),
        ("artifacts", artifacts.detect),
        ("persistence", persistence.detect),
        ("shells", shells.detect),
        ("memory", memory.detect),
    ]


def run_all(procs: Mapping[int, Process], cfg: Config) -> list[Finding]:
    findings: list[Finding] = []
    for name, fn in _registry():
        start = time.perf_counter()
        try:
            result = fn(procs, cfg)
        except Exception:
            log.exception("detector failed", extra={"detector": name})
            continue
        elapsed = time.perf_counter() - start
        log.info("detector finished", extra={"detector": name, "findings": len(result), "seconds": round(elapsed, 3)})
        findings.extend(tag(f) for f in result)
    return findings

#!/usr/bin/env python3
import json
import time
import logging

from pathlib import Path

log = logging.getLogger(__name__)


class Journal:
    def __init__(self, path: Path) -> None:
        self.path = path

    @classmethod
    def create(cls, report_dir: Path) -> "Journal":
        report_dir.mkdir(parents=True, exist_ok=True)
        path = report_dir / f"journal-{int(time.time())}.jsonl"
        path.touch(mode=0o600)
        return cls(path)

    @classmethod
    def open(cls, path: Path) -> "Journal":
        if not path.is_file():
            raise FileNotFoundError(f"journal not found: {path}")
        return cls(path)

    def append(self, action: dict) -> None:
        action = {"ts": time.time(), **action}
        with self.path.open("a") as f:
            f.write(json.dumps(action, default=str) + "\n")
            f.flush()

    def read_all(self) -> list[dict]:
        actions: list[dict] = []
        with self.path.open() as f:
            for line in f:
                line = line.strip()
                if not line:
                    continue
                try:
                    actions.append(json.loads(line))
                except json.JSONDecodeError:
                    log.warning("skipping malformed journal line", extra={"line": line[:80]})
        return actions

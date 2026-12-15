#!/usr/bin/env python3
from pathlib import Path
from typing import Final
from dataclasses import dataclass, field

default_config_path: Final = Path("/etc/hiris/config.yaml")

valid_freeze_methods = ("sigstop", "cgroup", "both")


@dataclass(slots=True)
class Config:
    quarantine_dir: Path = Path("/var/lib/hiris/quarantine")
    report_dir: Path = Path("/var/lib/hiris/reports")
    persistence_window_days: int = 7
    yara_rules: Path | None = None
    protected_uids: frozenset[int] = field(default_factory=frozenset)
    protected_ttys: frozenset[str] = field(default_factory=frozenset)
    ignore_loopback: bool = True
    dry_run: bool = True
    freeze_method: str = "sigstop"
    freeze_timeout: int = 3600
    watch_auto_respond: bool = False
    watch_break_glass: bool = False
    watch_kill: bool = False
    network_auto_respond_sids: frozenset[int] = field(default_factory=frozenset)
    auth_log_path: str = "/var/log/auth.log"

    auth_log_paths: dict[int, str] = field(default_factory=dict)
    ssh_brute_threshold: int = 5
    ssh_brute_window_sec: int = 300

    db_auto_respond: bool = False

    correlation_window_sec: int = 3600

    memory_allow_comms: frozenset[str] = field(default_factory=frozenset)

    brute_ignore_sources: frozenset[str] = frozenset({"127.0.0.1", "::1", "[local]", "localhost"})

    @classmethod
    def load(cls, path: Path | None = None) -> "Config":
        import yaml

        cfg_path = path or default_config_path
        if not cfg_path.is_file():
            return cls()

        raw = yaml.safe_load(cfg_path.read_text()) or {}
        defaults = cls()

        def _path_or_default(key: str, fallback: Path) -> Path:
            v = raw.get(key)
            return Path(v) if v else fallback

        raw_paths = raw.get("auth_log_paths") or {}
        if not isinstance(raw_paths, dict):
            raw_paths = {}
        auth_log_paths: dict[int, str] = {}
        for k, v in raw_paths.items():
            try:
                auth_log_paths[int(k)] = str(v)
            except (TypeError, ValueError):
                pass

        return cls(quarantine_dir=_path_or_default("quarantine_dir", defaults.quarantine_dir), report_dir=_path_or_default("report_dir", defaults.report_dir), persistence_window_days=int(raw.get("persistence_window_days", defaults.persistence_window_days)), yara_rules=Path(raw["yara_rules"]) if raw.get("yara_rules") else None, protected_uids=frozenset(raw.get("protected_uids", [])), protected_ttys=frozenset(raw.get("protected_ttys", [])), ignore_loopback=bool(raw.get("ignore_loopback", defaults.ignore_loopback)), dry_run=bool(raw.get("dry_run", defaults.dry_run)), freeze_method=str(raw.get("freeze_method", defaults.freeze_method)), freeze_timeout=int(raw.get("freeze_timeout", defaults.freeze_timeout)), watch_auto_respond=bool(raw.get("watch_auto_respond", defaults.watch_auto_respond)), watch_break_glass=bool(raw.get("watch_break_glass", defaults.watch_break_glass)), watch_kill=bool(raw.get("watch_kill", defaults.watch_kill)), network_auto_respond_sids=frozenset(raw.get("network_auto_respond_sids", [])), auth_log_path=str(raw.get("auth_log_path", defaults.auth_log_path)), auth_log_paths=auth_log_paths, ssh_brute_threshold=int(raw.get("ssh_brute_threshold", defaults.ssh_brute_threshold)), ssh_brute_window_sec=int(raw.get("ssh_brute_window_sec", defaults.ssh_brute_window_sec)), db_auto_respond=bool(raw.get("db_auto_respond", defaults.db_auto_respond)), correlation_window_sec=int(raw.get("correlation_window_sec", defaults.correlation_window_sec)), memory_allow_comms=frozenset(str(c) for c in (raw.get("memory_allow_comms") or [])), brute_ignore_sources=frozenset(str(ip) for ip in raw.get("brute_ignore_sources", defaults.brute_ignore_sources) or []))

    def validate(self) -> None:
        if self.persistence_window_days < 0:
            raise ValueError("persistence_window_days must be >= 0")
        if self.quarantine_dir.exists() and not self.quarantine_dir.is_dir():
            raise ValueError(f"quarantine_dir is not a directory: {self.quarantine_dir}")
        if self.freeze_method not in valid_freeze_methods:
            raise ValueError(f"freeze_method must be one of {valid_freeze_methods}, got {self.freeze_method!r}")
        if self.freeze_timeout < 0:
            raise ValueError("freeze_timeout must be >= 0")
        if self.ssh_brute_threshold < 1:
            raise ValueError("ssh_brute_threshold must be >= 1")
        if self.correlation_window_sec < 1:
            raise ValueError("correlation_window_sec must be >= 1")
        if self.ssh_brute_window_sec < 1:
            raise ValueError("ssh_brute_window_sec must be >= 1")
        for port, _path in self.auth_log_paths.items():
            if not (1 <= int(port) <= 65535):
                raise ValueError(f"auth_log_paths: invalid port {port}")

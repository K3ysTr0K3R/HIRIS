#!/usr/bin/env python3
import os
import sys
import json
import time
import logging
import argparse

from pathlib import Path
from .config import Config
from .models import Severity
from . import __version__, ui
from .detectors import run_all
from .collector import snapshot
from dataclasses import replace
from .responder import execute, thaw
from .logging import configure_logging
from .session import Protector, build_plan

log = logging.getLogger(__name__)


def _ids_args(sp: argparse.ArgumentParser, capture: bool = True) -> None:
    sp.add_argument("--rules", metavar="PATH", action="append", default=[], help="extra rules: a HIRIS .yml file, a Snort/Suricata .rules file, or a folder of them (repeatable)")
    sp.add_argument("--no-default-rules", action="store_true", help="do not load the bundled hiris.yml ruleset")
    if capture:
        sp.add_argument("--interface", "-i", default="any", help="capture interface (default: any)")


def _build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="hiris", description="Host Incident Response & Isolation System")
    p.add_argument("--version", action="version", version=f"hiris {__version__}")
    p.add_argument("-v", "--verbose", action="count", default=0, help="-v for INFO logs, -vv for DEBUG")
    sub = p.add_subparsers(dest="cmd", required=True)

    for name in ("scan", "respond"):
        sp = sub.add_parser(name)
        sp.add_argument("--config", type=str, default=None)
        sp.add_argument("--json", metavar="FILE")
        sp.add_argument("--yara", metavar="RULES")
        sp.add_argument("--since-days", type=int, default=None)
        sp.add_argument("--fail-on", choices=[s.value for s in Severity], default=None, help="exit non-zero if any finding has this severity or higher")
        if name == "respond":
            sp.add_argument("--force", action="store_true", help="apply the response plan (freeze + quarantine)")
            sp.add_argument("--kill", action="store_true", help="after freezing and quarantining, SIGKILL the process (irreversible)")
            sp.add_argument("--break-glass", action="store_true", help="execute even if preflight finds issues; unsafe actions are stripped, not refused")

    sp = sub.add_parser("watch", help="continuously monitor for intrusions")
    sp.add_argument("--config", type=str, default=None)
    sp.add_argument("--interval", type=float, default=2.0, help="seconds between /proc polls (default 2.0)")
    sp.add_argument("--max-runtime", type=float, default=None, help="exit after N seconds (useful for tests)")
    sp.add_argument("--auto-respond", action="store_true", help="execute the response plan automatically (default: alert only)")
    sp.add_argument("--kill", action="store_true", help="after freezing, SIGKILL the process (irreversible)")
    sp.add_argument("--break-glass", action="store_true", help="with --auto-respond: strip unsafe actions instead of refusing the plan")
    sp.add_argument("--i-understand-the-risk", action="store_true", help="required when enabling --auto-respond via CLI; a real-time auto-killer can kill legitimate processes if a heuristic misfires")
    sp.add_argument("--sweep-interval", type=float, default=60.0, help="seconds between full-system sweeps that check every running process, not just new ones (default 60; 0 = sweep once at startup only)")
    sp.add_argument("--json", metavar="FILE")
    sp.add_argument("--network", action="store_true", help="also run the HIRIS network IDS (packet capture + rules)")
    _ids_args(sp)

    sp = sub.add_parser("net", help="network IDS only: scans, connection attempts, attack payloads, LAN attacks")
    sp.add_argument("--config", type=str, default=None)
    sp.add_argument("--auto-respond", action="store_true", help="enforce drop rules by blocking the source IP (default: alert only)")
    sp.add_argument("--i-understand-the-risk", action="store_true", help="required with --auto-respond; a false positive blocks a legitimate host")
    sp.add_argument("--break-glass", action="store_true", help="strip unsafe actions instead of refusing the plan")
    sp.add_argument("--max-runtime", type=float, default=None, help="exit after N seconds (useful for tests)")
    _ids_args(sp)

    sp = sub.add_parser("rules", help="load and check IDS rule files")
    sp.add_argument("--list", action="store_true", help="print every loaded rule")
    sp.add_argument("--errors", action="store_true", help="show why rules were skipped")
    _ids_args(sp, capture=False)

    sp = sub.add_parser("ips", help="inline IPS on the auditd execve stream")
    sp.add_argument("--config", type=str, default=None)
    sp.add_argument("--auto-respond", action="store_true", help="freeze the just-exec'd process (default: alert only)")
    sp.add_argument("--kill", action="store_true", help="after freezing, SIGKILL (irreversible)")
    sp.add_argument("--break-glass", action="store_true", help="strip unsafe actions instead of refusing the plan")
    sp.add_argument("--max-runtime", type=float, default=None, help="exit after N seconds (useful for tests)")
    sp.add_argument("--i-understand-the-risk", action="store_true", help="required with --auto-respond; freezes processes on the execve event, before they can run")

    sp = sub.add_parser("thaw", help="reverse a response journal")
    sp.add_argument("journal", help="path to journal-*.jsonl")
    sp.add_argument("--force", action="store_true", help="actually execute the reversal")

    return p


def _load_cfg(args: argparse.Namespace) -> Config:
    cfg = Config.load(Path(args.config)) if args.config else Config.load()
    if getattr(args, "since_days", None) is not None:
        cfg = replace(cfg, persistence_window_days=args.since_days)
    if getattr(args, "yara", None):
        cfg = replace(cfg, yara_rules=Path(args.yara))
    cfg.validate()
    return cfg


def _scan(args: argparse.Namespace):
    cfg = _load_cfg(args)
    procs = snapshot()
    findings = run_all(procs, cfg)
    protector = Protector(procs)
    plan = build_plan(findings, procs, protector, cfg=cfg)

    report = {"generated_at": time.strftime("%Y-%m-%dT%H:%M:%S"), "host": os.uname().nodename, "is_root": os.geteuid() == 0, "hiris_version": __version__, "process_count": len(procs), "findings": [f.to_dict() for f in findings], "response_plan": plan.to_dict()}
    return cfg, procs, findings, plan, report


def _print_findings(findings: list) -> None:
    for f in sorted(findings, key=lambda x: x.severity.rank):
        ui.print_finding(f)
    ui.print_summary(findings)


def _fail_on_hit(findings: list, fail_on: str | None) -> bool:
    if not fail_on:
        return False
    threshold = Severity(fail_on).rank
    return any(f.severity.rank <= threshold for f in findings)


def _run_watch(args: argparse.Namespace) -> int:
    from .watch import WatchDaemon

    configure_logging(args.verbose)

    cfg = _load_cfg(args)

    auto_cli = args.auto_respond
    auto_cfg = cfg.watch_auto_respond
    if auto_cli and not args.i_understand_the_risk:
        ui.print_error("--auto-respond requires --i-understand-the-risk\n  A real-time auto-killer can terminate legitimate processes\n  if a heuristic misfires. Add the flag if you accept that,\n  or set watch_auto_respond: true in /etc/hiris/config.yaml.")
        return 1

    if args.sweep_interval < 0:
        ui.print_error("--sweep-interval must be >= 0")
        return 1

    auto = auto_cli or auto_cfg
    bg = args.break_glass or cfg.watch_break_glass
    kill = args.kill or cfg.watch_kill

    daemon = WatchDaemon(cfg, interval=args.interval, auto_respond=auto, break_glass=bg, kill=kill, max_runtime=args.max_runtime, network=args.network, rules_paths=args.rules, interface=args.interface, sweep_interval=args.sweep_interval, default_rules=not args.no_default_rules)
    return daemon.run()


def _run_net(args: argparse.Namespace) -> int:
    from .watch import WatchDaemon

    cfg = _load_cfg(args)
    if args.auto_respond and not args.i_understand_the_risk:
        ui.print_error("--auto-respond requires --i-understand-the-risk\n  Drop rules block the source IP with iptables. A false\n  positive cuts off a legitimate host. Add the flag if you accept that.")
        return 1
    daemon = WatchDaemon(cfg, auto_respond=args.auto_respond, break_glass=args.break_glass, max_runtime=args.max_runtime, network=True, rules_paths=args.rules, interface=args.interface, proc_watch=False, default_rules=not args.no_default_rules)
    return daemon.run()


def _run_rules(args: argparse.Namespace) -> int:
    from .ids import host, rules

    try:
        ruleset = rules.load(args.rules, include_bundled=not args.no_default_rules, home_net=host.home_net())
    except (OSError, ValueError) as exc:
        ui.print_error(f"could not load rules: {exc}")
        return 1
    ui.print_rules(ruleset, listing=args.list, errors=args.errors)
    return 0


def _run_ips(args: argparse.Namespace) -> int:
    from .audit_ips import AuditIPS

    configure_logging(args.verbose)

    cfg = _load_cfg(args)

    if args.auto_respond and not args.i_understand_the_risk:
        ui.print_error("--auto-respond requires --i-understand-the-risk\n  IPS freezes processes on the execve event, before they can\n  run. A false positive stops a legitimate process at startup.\n  Add the flag if you accept that.")
        return 1

    ips = AuditIPS(cfg, auto_respond=args.auto_respond, break_glass=args.break_glass, kill=args.kill, max_runtime=args.max_runtime)
    return ips.run()


def main(argv: list[str] | None = None) -> int:
    parser = _build_parser()
    args = parser.parse_args(argv)
    configure_logging(args.verbose)

    if args.cmd == "watch":
        return _run_watch(args)

    if args.cmd == "ips":
        return _run_ips(args)

    if args.cmd == "net":
        return _run_net(args)

    if args.cmd == "rules":
        return _run_rules(args)

    if args.cmd == "thaw":
        try:
            result = thaw(args.journal, force=args.force)
        except FileNotFoundError as exc:
            ui.print_error(str(exc))
            return 1
        print(json.dumps(result, indent=2, default=str))
        return 0

    if os.geteuid() != 0:
        log.warning("not running as root; visibility and response capability are limited")

    cfg, procs, findings, plan, report = _scan(args)

    ui.print_banner(os.uname().nodename, args.cmd, version=__version__, is_root=(os.geteuid() == 0), processes=len(procs), findings=len(findings))
    _print_findings(findings)
    ui.print_plan(plan, dry_run=not (args.cmd == "respond" and args.force))

    exit_code = 0

    if args.cmd == "respond":
        result = execute(plan, cfg, procs, force=args.force, break_glass=args.break_glass, kill=args.kill)
        report["response"] = result
        if result.get("refused"):
            ui.print_refused(result["reasons"])
            exit_code = 1
        elif args.force:
            ui.print_auto_respond(plan, result)

    if _fail_on_hit(findings, getattr(args, "fail_on", None)):
        if exit_code == 0:
            exit_code = 3

    if args.json:
        with open(args.json, "w") as fh:
            json.dump(report, fh, indent=2, default=str)
        log.info("report written", extra={"path": args.json})

    return exit_code

if __name__ == "__main__":
    sys.exit(main())

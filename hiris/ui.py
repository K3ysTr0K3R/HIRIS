#!/usr/bin/env python3
import os
import re
import sys
import json
import time
import shutil
import textwrap
import threading

from .models import Finding, ResponsePlan, Severity


class Palette:
    reset = "\033[0m"
    bold = "\033[1m"
    dim = "\033[2m"
    italic = "\033[3m"
    underline = "\033[4m"
    fg_red = "\033[38;5;196m"
    fg_orange = "\033[38;5;208m"
    fg_yellow = "\033[38;5;220m"
    fg_blue = "\033[38;5;39m"
    fg_grey = "\033[38;5;245m"
    fg_cyan = "\033[38;5;51m"
    fg_magenta = "\033[38;5;201m"
    fg_green = "\033[38;5;46m"
    fg_white = "\033[38;5;255m"
    fg_dark = "\033[38;5;238m"
    accent = "\033[38;5;196m"

_sev_style = {Severity.CRITICAL: (Palette.fg_red, "◆", "CRITICAL"), Severity.HIGH: (Palette.fg_orange, "▲", "HIGH"), Severity.MEDIUM: (Palette.fg_yellow, "●", "MEDIUM"), Severity.LOW: (Palette.fg_blue, "●", "LOW"), Severity.INFO: (Palette.fg_grey, "·", "INFO")}

_ansi = re.compile(r"\033\[[0-9;]*m")

_logo = ("██╗  ██╗██╗██████╗ ██╗███████╗", "██║  ██║██║██╔══██╗██║██╔════╝", "███████║██║██████╔╝██║███████╗", "██╔══██║██║██╔══██╗██║╚════██║", "██║  ██║██║██║  ██║██║███████║", "╚═╝  ╚═╝╚═╝╚═╝  ╚═╝╚═╝╚══════╝")


def _color() -> bool:
    if os.environ.get("NO_COLOR") or os.environ.get("HIRIS_NO_COLOR"):
        return False
    return sys.stdout.isatty() or sys.stderr.isatty()


def _c(s: str, *codes: str) -> str:
    if not _color() or not codes:
        return s
    return "".join(codes) + s + Palette.reset


def _vlen(s: str) -> int:
    return len(_ansi.sub("", s))


def _width() -> int:
    return max(72, min(shutil.get_terminal_size((100, 24)).columns, 110))


def _pad(s: str, width: int, align: str = "left") -> str:
    n = width - _vlen(s)
    if n <= 0:
        return s
    if align == "right":
        return " " * n + s
    if align == "center":
        left = n // 2
        return " " * left + s + " " * (n - left)
    return s + " " * n


def _fit(s: str, width: int) -> str:
    if _vlen(s) <= width:
        return s
    plain = _ansi.sub("", s)
    return plain[: max(0, width - 1)] + "…"


def _trunc(s: str, width: int) -> str:
    return s if len(s) <= width else s[: max(0, width - 1)] + "…"


class Box:
    def __init__(self, width: int | None = None, color: str = Palette.fg_dark):
        self.w = width or _width()
        self.color = color
        self._lines: list[str] = []
        self._title = ""
        self._right = ""

    def title(self, title: str, right: str = "") -> "Box":
        self._title = title
        self._right = right
        return self

    def add(self, content: str = "") -> "Box":
        self._lines.append(content)
        return self

    def add_blank(self) -> "Box":
        self._lines.append("")
        return self

    def _top(self) -> str:
        w = self.w
        if not self._title and not self._right:
            return _c("╭" + "─" * (w - 2) + "╮", self.color)
        t = f" {self._title} " if self._title else ""
        r = f" {self._right} " if self._right else ""
        fill = max(0, w - 4 - _vlen(t) - _vlen(r))
        return _c("╭─", self.color) + t + _c("─" * fill, self.color) + r + _c("─╮", self.color)

    def _bot(self) -> str:
        return _c("╰" + "─" * (self.w - 2) + "╯", self.color)

    def _row(self, content: str) -> str:
        inner = self.w - 4
        return _c("│", self.color) + " " + _pad(_fit(content, inner), inner) + " " + _c("│", self.color)

    def render(self) -> str:
        return "\n".join([self._top()] + [self._row(l) for l in self._lines] + [self._bot()])


def _meta_rows(host, mode, version, is_root, processes, findings):
    meta = [("host", host), ("mode", mode)]
    if is_root is not None:
        meta.append(("root", "yes" if is_root else "no"))
    if processes is not None:
        meta.append(("procs", str(processes)))
    if version:
        meta.append(("ver", version))
    if findings is not None:
        meta.append(("found", str(findings)))
    return meta


def _byline() -> str:
    return _c("By ", Palette.fg_grey) + _c("K3ysTr0K3R", Palette.accent, Palette.bold)


def print_banner(host: str, mode: str, *, version: str = "", is_root: bool | None = None, processes: int | None = None, findings: int | None = None) -> None:
    w = _width()
    meta = _meta_rows(host, mode, version, is_root, processes, findings)

    if w < 84:
        box = Box(w)
        box.title(_c("HIRIS", Palette.accent, Palette.bold), _c(_trunc(f"{mode} · {host}", w - 15), Palette.fg_grey))
        box.add(_c("Host Incident Response & Isolation System", Palette.accent, Palette.italic))
        box.add(_byline())
        line = "  ·  ".join(f"{k} {v}" for k, v in meta)
        box.add(_c(line, Palette.fg_grey))
        print(box.render())
        print()
        return

    logo_w = max(_vlen(l) for l in _logo)
    left_w = logo_w + 4
    right_w = w - 4 - left_w

    box = Box(w)
    box.add_blank()
    for i, line in enumerate(_logo):
        left = _c(line, Palette.accent, Palette.bold)
        if i < len(meta) and right_w >= 20:
            k, v = meta[i]
            val = _trunc(v, max(4, right_w - 9))
            right = _c(_pad(k, 6, "right"), Palette.fg_grey) + "   " + _c(val, Palette.fg_white, Palette.bold)
        else:
            right = ""
        box.add(_pad(left, left_w) + right)
    box.add_blank()
    box.add("   " + _c("Host Incident Response & Isolation System", Palette.accent, Palette.italic))
    box.add("   " + _byline())
    box.add_blank()
    print(box.render())
    print()


def print_finding(f: Finding, timestamp: str | None = None) -> None:
    color, glyph, label = _sev_style[f.severity]
    w = _width()
    inner = w - 4

    left = _c(f"{glyph} {label}", color, Palette.bold)
    right = _c(f.id, Palette.fg_grey)
    if timestamp:
        right += _c(f"  {timestamp}", Palette.fg_dark)

    box = Box(w).title(left, right)
    box.add(_c(_trunc(f.title, inner - 4), Palette.fg_white, Palette.bold))
    box.add_blank()
    for line in textwrap.wrap(f.detail, width=inner - 6) or [""]:
        box.add(_c("  " + line, Palette.fg_grey))

    extras: list[str] = []
    if f.remotes:
        extras.append(_c("→", Palette.fg_cyan) + "  " + _c(", ".join(f.remotes), Palette.fg_cyan))
    if f.pids:
        extras.append(_c("⊘", Palette.fg_cyan) + "  " + _c("pid " + ", ".join(map(str, f.pids)), Palette.fg_cyan))
    if f.ttys:
        extras.append(_c("⌨", Palette.fg_cyan) + "  " + _c(", ".join(f.ttys), Palette.fg_cyan))
    if extras:
        box.add_blank()
        for e in extras:
            box.add("  " + e)

    if f.evidence:
        box.add_blank()
        box.add(_c("  evidence", Palette.fg_dark, Palette.bold))
        items = list(f.evidence.items())
        shown = items[:6]
        key_w = min(18, max((len(str(k)) for k, _ in shown), default=8))
        for k, v in shown:
            val = v if isinstance(v, str) else json.dumps(v, default=str)
            box.add(_c("    " + _pad(str(k), key_w), Palette.fg_grey) + "  " + _c(_trunc(val, inner - key_w - 8), Palette.fg_dark))
        if len(items) > len(shown):
            box.add(_c(f"    … (+{len(items) - len(shown)} more)", Palette.fg_dark))
    print(box.render())
    print()


def print_summary(findings: list[Finding]) -> None:
    counts: dict[Severity, int] = {s: 0 for s in Severity}
    for f in findings:
        counts[f.severity] += 1
    total = sum(counts.values())
    w = _width()
    box = Box(w).title(_c("SUMMARY", Palette.fg_grey, Palette.bold), "")

    if total == 0:
        box.add_blank()
        box.add("   " + _c("✓", Palette.fg_green, Palette.bold) + "  " + _c("clean — no findings", Palette.fg_green, Palette.bold))
        box.add_blank()
        print(box.render())
        print()
        return

    order = (Severity.CRITICAL, Severity.HIGH, Severity.MEDIUM, Severity.LOW, Severity.INFO)
    box.add_blank()
    if w >= 92:
        cells = []
        for sev in order:
            color, glyph, label = _sev_style[sev]
            cells.append(_c(f"{glyph} {counts[sev]}", color, Palette.bold) + " " + _c(label.lower(), Palette.fg_grey))
        box.add("   " + "    ".join(cells))
        box.add("   " + _c(f"{total} findings total", Palette.fg_dark).rjust(w - 8))
    else:
        for sev in order:
            color, glyph, label = _sev_style[sev]
            box.add("   " + _c(f"{glyph} {counts[sev]:>3}", color, Palette.bold) + "  " + _c(label.lower(), Palette.fg_grey))
        box.add("   " + _c(f"{total} findings total", Palette.fg_dark))
    box.add_blank()
    print(box.render())
    print()


def print_plan(plan: ResponsePlan, dry_run: bool) -> None:
    w = _width()
    if dry_run:
        right = _c("DRY-RUN", Palette.fg_yellow, Palette.bold)
    else:
        right = _c("EXECUTE", Palette.fg_red, Palette.bold)

    box = Box(w, Palette.fg_dark).title(_c("RESPONSE PLAN", Palette.fg_grey, Palette.bold), right)

    rows = [("⊘", "isolate", ", ".join(plan.isolate_ips), Palette.fg_red), ("⏸", "freeze", ", ".join(map(str, plan.freeze_pids)), Palette.fg_yellow), ("✂", "kill tty", ", ".join(plan.kill_ttys), Palette.fg_orange), ("⧉", "quarantine", ", ".join(map(str, plan.quarantine_pids)), Palette.fg_blue)]
    box.add_blank()
    for icon, name, val, color in rows:
        if val:
            val = _trunc(val, w - 24)
            box.add("   " + _c(icon, color) + "  " + _c(_pad(name, 12), Palette.fg_grey) + _c(val, color, Palette.bold))
        else:
            box.add("   " + _c(icon, Palette.fg_dark) + "  " + _c(_pad(name, 12), Palette.fg_dark) + _c("—", Palette.fg_dark))
    box.add_blank()
    print(box.render())
    print()


def print_auto_respond(plan: ResponsePlan, result: dict) -> None:
    parts = []
    if plan.freeze_pids:
        parts.append(_c(f"froze {', '.join(map(str, plan.freeze_pids))}", Palette.fg_yellow, Palette.bold))
    if plan.isolate_ips:
        parts.append(_c(f"isolated {', '.join(plan.isolate_ips)}", Palette.fg_red, Palette.bold))
    if result.get("kill"):
        parts.append(_c("killed", Palette.fg_red, Palette.bold))
    journal = result.get("journal", "")
    if journal:
        parts.append(_c(os.path.basename(journal), Palette.fg_dark))
    if not parts:
        return
    print("   " + _c("⚡", Palette.accent, Palette.bold) + "  " + _c(" · ", Palette.fg_dark).join(parts))
    print()


def _human(n: int) -> str:
    for unit, size in (("M", 1_000_000), ("k", 1_000)):
        if n >= size:
            return f"{n / size:.1f}{unit}"
    return str(n)


def print_ids_armed(ruleset, interface: str) -> None:
    files = {}
    for rule in ruleset.rules:
        files[rule.origin] = files.get(rule.origin, 0) + 1
    detectors = [name.replace("_", " ") for name, opts in ruleset.detectors.items() if (opts or {}).get("enabled", True)]
    head = _c("[", Palette.fg_dark) + _c("+", Palette.fg_green, Palette.bold) + _c("]", Palette.fg_dark) + " " + _c("IDS armed", Palette.fg_white, Palette.bold) + _c(" on ", Palette.fg_grey) + _c(interface, Palette.accent, Palette.bold)
    print("   " + head + _c(" · ", Palette.fg_dark) + _c(f"{len(ruleset.rules)} rules", Palette.fg_white) + _c(" (" + ", ".join(f"{n} {name}" for name, n in files.items()) + ")", Palette.fg_grey) + (_c(f" · {ruleset.skipped} skipped", Palette.fg_yellow) if ruleset.skipped else ""))
    if detectors:
        print("   " + " " * 4 + _c(" · ".join(detectors), Palette.fg_dark))
    print()


def print_rules(ruleset, listing: bool = False, errors: bool = False) -> None:
    w = _width()
    box = Box(w).title(_c("RULES", Palette.fg_grey, Palette.bold), _c(f"{len(ruleset.rules)} loaded · {ruleset.skipped} skipped", Palette.fg_grey))
    box.add_blank()
    for path in ruleset.files:
        name = os.path.basename(path)
        n = sum(1 for r in ruleset.rules if r.origin == name)
        box.add("   " + _c(_pad(name, 36), Palette.fg_white) + _c(f"{n:>6} rules", Palette.fg_cyan))
    active = [name for name, opts in ruleset.detectors.items() if (opts or {}).get("enabled", True)]
    if active:
        box.add_blank()
        box.add("   " + _c("detectors  ", Palette.fg_grey) + _c(", ".join(active), Palette.fg_white))
    if listing:
        box.add_blank()
        for r in sorted(ruleset.rules, key=lambda r: r.sid):
            color = _sev_style[r.severity][0]
            act = _c(_pad(r.action, 6), Palette.fg_red if r.action == "drop" else Palette.fg_grey, Palette.bold)
            box.add("   " + _c(_pad(str(r.sid), 10), Palette.fg_dark) + act + _c(_pad(r.severity.value, 9), color) + _c(_trunc(r.msg, w - 36), Palette.fg_white))
    if errors and ruleset.errors:
        box.add_blank()
        for e in ruleset.errors[:50]:
            box.add(_c("   ! " + _trunc(e, w - 12), Palette.fg_yellow))
    elif ruleset.errors:
        box.add_blank()
        box.add(_c(f"   {ruleset.skipped} rules skipped (unsupported keywords or syntax); use --errors to see why", Palette.fg_dark))
    box.add_blank()
    print(box.render())
    print()


class Spinner:
    frames = "⠋⠙⠹⠸⠼⠴⠦⠧⠇⠏"

    def __init__(self, label: str = "Monitoring system") -> None:
        self.label = label
        self.enabled = sys.stdout.isatty()
        self.lock = threading.RLock()
        self.started = time.monotonic()
        self.i = 0
        self.shown = False

    def start(self) -> None:
        if self.enabled:
            sys.stdout.write("\033[?25l")
            sys.stdout.flush()

    def tick(self, procs: int | None, findings: int, frozen: int, sweep_in: float | None, packets: int | None = None) -> None:
        if not self.enabled:
            return
        with self.lock:
            self.i = (self.i + 1) % len(self.frames)
            up = int(time.monotonic() - self.started)
            uptime = f"{up // 3600:02d}:{up % 3600 // 60:02d}:{up % 60:02d}"
            parts = [_c(f"{procs} procs", Palette.fg_white)] if procs is not None else []
            if packets is not None:
                parts.append(_c(f"{_human(packets)} pkts", Palette.fg_white))
            parts += [_c(f"{findings} findings", Palette.fg_orange if findings else Palette.fg_grey), _c(f"{frozen} frozen", Palette.fg_red if frozen else Palette.fg_grey)]
            if sweep_in is not None:
                parts.append(_c(f"sweep in {int(sweep_in)}s", Palette.fg_grey))
            parts.append(_c(f"up {uptime}", Palette.fg_dark))
            line = _c("[", Palette.fg_dark) + _c("*", Palette.accent, Palette.bold) + _c("]", Palette.fg_dark) + " " + _c(self.label, Palette.fg_white, Palette.bold) + "  " + _c(self.frames[self.i], Palette.accent, Palette.bold) + "  " + _c(" · ", Palette.fg_dark).join(parts)
            sys.stdout.write("\r\033[K   " + line)
            sys.stdout.flush()
            self.shown = True

    def clear(self) -> None:
        if not self.enabled:
            return
        with self.lock:
            if self.shown:
                sys.stdout.write("\r\033[K")
                sys.stdout.flush()
                self.shown = False

    def stop(self) -> None:
        if self.enabled:
            self.clear()
            sys.stdout.write("\033[?25h")
            sys.stdout.flush()


def print_error(msg: str) -> None:
    w = _width()
    box = Box(w, Palette.fg_red).title(_c("ERROR", Palette.fg_red, Palette.bold), "")
    for line in msg.splitlines() or [""]:
        for wrapped in textwrap.wrap(line, width=w - 8) or [""]:
            box.add(_c("  " + wrapped, Palette.fg_red))
    sys.stderr.write(box.render() + "\n")
    sys.stderr.flush()


def print_refused(reasons: list[str]) -> None:
    w = _width()
    box = Box(w, Palette.fg_red).title(_c("REFUSED", Palette.fg_red, Palette.bold), _c("plan was unsafe to execute", Palette.fg_grey))
    box.add_blank()
    for r in reasons:
        for i, wrapped in enumerate(textwrap.wrap(r, width=w - 10) or [""]):
            prefix = "  •  " if i == 0 else "     "
            box.add(_c(prefix + wrapped, Palette.fg_red))
    sys.stderr.write(box.render() + "\n")
    sys.stderr.flush()

import pytest

from hiris import responder
from hiris.config import Config
from hiris.models import Process, ResponsePlan


def make_proc(pid, comm="nc", ppid=1, uid=1000, session=100, tty="/dev/pts/3"):
    return Process(pid=pid, comm=comm, ppid=ppid, uid=uid, session=session, tty=tty, exe="/usr/bin/nc", cmdline="nc")


@pytest.fixture
def cfg(tmp_path):
    return Config(report_dir=tmp_path / "reports", quarantine_dir=tmp_path / "quarantine", freeze_timeout=0)


class TestExecuteDryRun:
    def test_dry_run_applies_nothing(self, cfg):
        plan = ResponsePlan(isolate_ips=("203.0.113.10",), freeze_pids=(500,))
        result = responder.execute(plan, cfg, {500: make_proc(500)}, force=False)
        assert result["dry_run"] is True
        assert result["plan"] == plan.to_dict()


class TestExecuteRefusal:
    def test_preflight_violation_refuses_execution(self, cfg):
        procs = {600: make_proc(600, comm="sshd")}
        plan = ResponsePlan(freeze_pids=(600,))
        result = responder.execute(plan, cfg, procs, force=True)
        assert result["refused"] is True
        assert any("sshd" in r for r in result["reasons"])

    def test_break_glass_strips_unsafe_and_proceeds(self, cfg, monkeypatch):
        monkeypatch.setattr(responder, "freeze_pid", lambda pid, method="sigstop": {"type": "freeze", "pid": pid, "method": "sigstop", "starttime": 1})
        procs = {500: make_proc(500), 600: make_proc(600, comm="sshd")}
        plan = ResponsePlan(freeze_pids=(500, 600))
        result = responder.execute(plan, cfg, procs, force=True, break_glass=True)
        assert result["dry_run"] is False
        frozen = [a["pid"] for a in result["actions"] if a["type"] == "freeze"]
        assert frozen == [500]


class TestKillTty:
    def test_invalid_tty_path_is_skipped(self, cfg):
        from hiris.journal import Journal

        journal = Journal.create(cfg.report_dir)
        actions = []
        responder._kill_tty("/etc/passwd", {}, actions, journal)
        assert actions[0]["skipped"] is True
        assert actions[0]["reason"] == "invalid tty path"

    def test_tty_with_no_processes_is_skipped(self, cfg):
        from hiris.journal import Journal

        journal = Journal.create(cfg.report_dir)
        actions = []
        responder._kill_tty("/dev/pts/9", {500: make_proc(500)}, actions, journal)
        assert actions[0]["skipped"] is True
        assert actions[0]["reason"] == "no processes on tty"

    def test_kills_only_processes_on_the_tty(self, cfg, monkeypatch):
        from hiris.journal import Journal

        killed = []
        monkeypatch.setattr(responder.os, "kill", lambda pid, sig: killed.append(pid))
        journal = Journal.create(cfg.report_dir)
        procs = {500: make_proc(500, tty="/dev/pts/3"), 501: make_proc(501, tty="/dev/pts/4")}
        actions = []
        responder._kill_tty("/dev/pts/3", procs, actions, journal)
        assert killed == [500]


class TestThaw:
    def test_thaw_reverses_recorded_commands(self, cfg, monkeypatch):
        from hiris.journal import Journal

        journal = Journal.create(cfg.report_dir)
        journal.append({"type": "cmd", "cmd": ["iptables", "-A", "HIRIS", "-s", "203.0.113.10", "-j", "DROP"], "executed": True, "reversible": ["iptables", "-D", "HIRIS", "-s", "203.0.113.10", "-j", "DROP"]})
        ran = []
        def fake_run(cmd, **kw):
            ran.append(cmd)
            return responder.subprocess.CompletedProcess(cmd, 0, "", "")
        monkeypatch.setattr(responder.subprocess, "run", fake_run)
        result = responder.thaw(journal.path, force=True)
        assert ["iptables", "-D", "HIRIS", "-s", "203.0.113.10", "-j", "DROP"] in ran
        assert result

    def test_thaw_reports_kill_as_unthawable(self, cfg):
        from hiris.journal import Journal

        journal = Journal.create(cfg.report_dir)
        journal.append({"type": "kill", "pid": 500, "signal": "SIGKILL", "executed": True})
        result = responder.thaw(journal.path, force=True)
        assert result[0]["type"] == "unthawable"
        assert result[0]["pid"] == 500


class TestKillTtyGuard:
    def test_skips_protected_comm_on_tty(self, cfg, monkeypatch):
        from hiris.journal import Journal

        killed = []
        monkeypatch.setattr(responder.os, "kill", lambda pid, sig: killed.append(pid))
        journal = Journal.create(cfg.report_dir)
        procs = {500: make_proc(500), 600: make_proc(600, comm="sshd")}
        actions = []
        responder._kill_tty("/dev/pts/3", procs, actions, journal)
        assert killed == [500]
        skipped = [a for a in actions if a.get("skipped")]
        assert len(skipped) == 1
        assert skipped[0]["pid"] == 600
        assert skipped[0]["reason"] == "protected process"

    def test_skips_own_pid_chain_member(self, cfg, monkeypatch):
        import os

        from hiris.journal import Journal

        killed = []
        monkeypatch.setattr(responder.os, "kill", lambda pid, sig: killed.append(pid))
        journal = Journal.create(cfg.report_dir)
        me = os.getpid()
        procs = {500: make_proc(500), me: make_proc(me, comm="python3")}
        actions = []
        responder._kill_tty("/dev/pts/3", procs, actions, journal)
        assert killed == [500]
        assert any(a.get("pid") == me and a.get("skipped") for a in actions)


class TestEnsureChainReversibles:
    def test_chain_and_jumps_record_reversibles(self, cfg, monkeypatch):
        from hiris.journal import Journal

        monkeypatch.setattr(responder, "_chain_exists", lambda chain: False)
        monkeypatch.setattr(responder, "_iptables_present", lambda spec: False)
        monkeypatch.setattr(
            responder.subprocess, "run",
            lambda cmd, **kw: responder.subprocess.CompletedProcess(cmd, 0, "", ""),
        )
        journal = Journal.create(cfg.report_dir)
        actions = []
        responder._ensure_chain(actions, journal)
        reversibles = [a["reversible"] for a in actions if a.get("reversible")]
        assert ["iptables", "-X", responder.hiris_chain] in reversibles
        assert ["iptables", "-D", "INPUT", "-j", responder.hiris_chain] in reversibles
        assert ["iptables", "-D", "OUTPUT", "-j", responder.hiris_chain] in reversibles

    def test_thaw_replays_deletes_in_reverse_order(self, cfg, monkeypatch):
        from hiris.journal import Journal

        journal = Journal.create(cfg.report_dir)
        journal.append({"type": "cmd", "cmd": ["iptables", "-N", "HIRIS"], "executed": True, "reversible": ["iptables", "-X", "HIRIS"]})
        journal.append({"type": "cmd", "cmd": ["iptables", "-I", "INPUT", "1", "-j", "HIRIS"], "executed": True, "reversible": ["iptables", "-D", "INPUT", "-j", "HIRIS"]})
        journal.append({"type": "cmd", "cmd": ["iptables", "-A", "HIRIS", "-s", "203.0.113.10", "-j", "DROP"], "executed": True, "reversible": ["iptables", "-D", "HIRIS", "-s", "203.0.113.10", "-j", "DROP"]})
        ran = []

        def fake_run(cmd, **kw):
            ran.append(cmd)
            return responder.subprocess.CompletedProcess(cmd, 0, "", "")

        monkeypatch.setattr(responder.subprocess, "run", fake_run)
        responder.thaw(journal.path, force=True)
        assert ran == [
            ["iptables", "-D", "HIRIS", "-s", "203.0.113.10", "-j", "DROP"],
            ["iptables", "-D", "INPUT", "-j", "HIRIS"],
            ["iptables", "-X", "HIRIS"],
        ]

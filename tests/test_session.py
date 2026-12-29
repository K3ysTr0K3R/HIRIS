import os

import pytest

from hiris.config import Config
from hiris.models import Finding, Process, Severity
from hiris.session import Protector, build_plan


def make_proc(pid, comm="nc", ppid=1, uid=1000, session=100, tty="/dev/pts/3"):
    return Process(pid=pid, comm=comm, ppid=ppid, uid=uid, session=session, tty=tty, exe="/usr/bin/nc", cmdline="nc")


def make_finding(**kw):
    base = {"id": "test_finding", "severity": Severity.HIGH, "title": "t", "detail": "d"}
    base.update(kw)
    return Finding(**base)


@pytest.fixture
def procs():
    me = os.getpid()
    return {
        me: make_proc(me, comm="hiris", session=900, tty="/dev/pts/0"),
        500: make_proc(500, session=100, tty="/dev/pts/3"),
        501: make_proc(501, comm="sshd", session=100, tty="/dev/pts/3"),
        100: make_proc(100, comm="sshd", session=100, tty=""),
    }


@pytest.fixture
def cfg(tmp_path):
    return Config(report_dir=tmp_path / "reports", quarantine_dir=tmp_path / "quarantine")


class TestProtector:
    def test_own_pid_and_pid1_are_protected(self, procs):
        protector = Protector(procs)
        assert protector.is_protected(os.getpid(), procs[os.getpid()]) is True
        assert protector.is_protected(1, make_proc(1)) is True

    def test_own_session_and_tty_are_protected(self, procs):
        protector = Protector(procs)
        assert protector.is_protected(700, make_proc(700, session=900, tty="/dev/pts/9")) is True
        assert protector.is_protected(701, make_proc(701, session=555, tty="/dev/pts/0")) is True

    def test_foreign_process_is_not_protected(self, procs):
        protector = Protector(procs)
        assert protector.is_protected(500, procs[500]) is False


class TestBuildPlan:
    def test_low_severity_findings_are_ignored(self, procs, cfg):
        plan = build_plan([make_finding(severity=Severity.LOW, pids=(500,))], procs, Protector(procs), cfg)
        assert plan.freeze_pids == ()

    def test_high_severity_pid_is_frozen_and_quarantined(self, procs, cfg):
        plan = build_plan([make_finding(pids=(500,))], procs, Protector(procs), cfg)
        assert 500 in plan.freeze_pids
        assert 500 in plan.quarantine_pids
        assert "/dev/pts/3" in plan.kill_ttys

    def test_blockable_remote_is_isolated(self, procs, cfg):
        plan = build_plan([make_finding(remotes=("203.0.113.10",))], procs, Protector(procs), cfg)
        assert plan.isolate_ips == ("203.0.113.10",)

    def test_non_blockable_remote_is_not_isolated(self, procs, cfg):
        plan = build_plan([make_finding(remotes=("127.0.0.1",))], procs, Protector(procs), cfg)
        assert plan.isolate_ips == ()

    def test_network_session_leader_is_frozen_with_member(self, procs, cfg):
        plan = build_plan([make_finding(pids=(500,))], procs, Protector(procs), cfg)
        assert 100 in plan.freeze_pids

    def test_protected_uid_is_skipped(self, procs, cfg):
        cfg2 = Config(report_dir=cfg.report_dir, quarantine_dir=cfg.quarantine_dir, protected_uids=frozenset({1000}))
        plan = build_plan([make_finding(pids=(500,))], procs, Protector(procs), cfg2)
        assert 500 not in plan.freeze_pids

    def test_unknown_pid_is_skipped(self, procs, cfg):
        plan = build_plan([make_finding(pids=(987654,))], procs, Protector(procs), cfg)
        assert plan.freeze_pids == ()

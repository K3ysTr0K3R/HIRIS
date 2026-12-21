import os

import pytest

from hiris.guard import is_blockable, is_protected_comm, own_pid_chain, preflight, safe_plan_filter
from hiris.models import Process, ResponsePlan


def make_proc(pid, comm="bash", ppid=1, uid=1000, session=100, tty="/dev/pts/3"):
    return Process(pid=pid, comm=comm, ppid=ppid, uid=uid, session=session, tty=tty, exe="/bin/bash", cmdline="bash")


class TestIsBlockable:
    @pytest.mark.parametrize("ip", ["203.0.113.10", "198.51.100.7", "2001:db8::1"])
    def test_external_addresses_are_blockable(self, ip):
        assert is_blockable(ip) is True

    @pytest.mark.parametrize("ip", ["127.0.0.1", "::1", "0.0.0.0", "169.254.1.1", "fe80::1", "224.0.0.1", "ff02::1"])
    def test_local_and_special_addresses_are_not_blockable(self, ip):
        assert is_blockable(ip) is False

    @pytest.mark.parametrize("ip", ["", "not-an-ip", "999.1.1.1", "203.0.113.0/24"])
    def test_invalid_input_is_not_blockable(self, ip):
        assert is_blockable(ip) is False


class TestIsProtectedComm:
    @pytest.mark.parametrize("comm", ["systemd", "sshd", "sshd-session", "auditd", "dbus-daemon"])
    def test_protected_comms(self, comm):
        assert is_protected_comm(comm) is True

    @pytest.mark.parametrize("comm", ["bash", "python3", "curl", "nc"])
    def test_unprotected_comms(self, comm):
        assert is_protected_comm(comm) is False


class TestOwnPidChain:
    def test_chain_includes_self_and_pid1(self):
        me = os.getpid()
        procs = {me: make_proc(me, ppid=4242), 4242: make_proc(4242, ppid=1)}
        chain = own_pid_chain(procs)
        assert me in chain
        assert 4242 in chain
        assert 1 in chain

    def test_chain_stops_at_missing_parent(self):
        me = os.getpid()
        chain = own_pid_chain({me: make_proc(me, ppid=999999)})
        assert me in chain
        assert 1 in chain


class TestPreflight:
    def test_clean_plan_has_no_problems(self):
        procs = {500: make_proc(500, comm="nc")}
        plan = ResponsePlan(isolate_ips=("203.0.113.10",), freeze_pids=(500,), kill_ttys=("/dev/pts/3",))
        assert preflight(plan, procs) == []

    def test_loopback_isolate_ip_is_flagged(self):
        plan = ResponsePlan(isolate_ips=("127.0.0.1",))
        problems = preflight(plan, {})
        assert any("127.0.0.1" in p for p in problems)

    def test_freezing_protected_service_is_flagged(self):
        procs = {600: make_proc(600, comm="sshd")}
        plan = ResponsePlan(freeze_pids=(600,))
        problems = preflight(plan, procs)
        assert any("600" in p and "sshd" in p for p in problems)

    def test_freezing_own_pid_is_flagged(self):
        me = os.getpid()
        plan = ResponsePlan(freeze_pids=(me,))
        problems = preflight(plan, {})
        assert any(str(me) in p for p in problems)

    def test_invalid_tty_path_is_flagged(self):
        plan = ResponsePlan(kill_ttys=("/etc/passwd",))
        problems = preflight(plan, {})
        assert any("/etc/passwd" in p for p in problems)

    def test_missing_proc_is_not_flagged_for_freeze(self):
        plan = ResponsePlan(freeze_pids=(987654,))
        assert preflight(plan, {}) == []


class TestSafePlanFilter:
    def test_strips_unsafe_actions_and_keeps_safe_ones(self):
        procs = {500: make_proc(500, comm="nc"), 600: make_proc(600, comm="sshd")}
        plan = ResponsePlan(
            isolate_ips=("203.0.113.10", "127.0.0.1"),
            freeze_pids=(500, 600),
            kill_ttys=("/dev/pts/3", "/etc/passwd"),
            quarantine_pids=(600, 500),
        )
        filtered = safe_plan_filter(plan, procs)
        assert filtered.isolate_ips == ("203.0.113.10",)
        assert filtered.freeze_pids == (500,)
        assert filtered.kill_ttys == ("/dev/pts/3",)
        assert filtered.quarantine_pids == (500,)

    def test_unknown_pid_is_kept(self):
        plan = ResponsePlan(freeze_pids=(987654,))
        assert safe_plan_filter(plan, {}).freeze_pids == (987654,)

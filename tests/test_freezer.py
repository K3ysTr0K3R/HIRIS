import signal

import pytest

from hiris import freezer


@pytest.fixture
def fake_starttime(monkeypatch):
    state = {"value": 111111}

    def _fake(pid):
        return state["value"]

    monkeypatch.setattr(freezer, "_starttime", _fake)
    return state


class TestFreezePid:
    def test_sigstop_success_records_starttime(self, monkeypatch, fake_starttime):
        calls = []
        monkeypatch.setattr(freezer.os, "kill", lambda pid, sig: calls.append((pid, sig)))
        entry = freezer.freeze_pid(500)
        assert entry == {"type": "freeze", "pid": 500, "method": "sigstop", "starttime": 111111}
        assert calls == [(500, signal.SIGSTOP)]

    def test_missing_process_reports_failure(self, monkeypatch, fake_starttime):
        def _raise(pid, sig):
            raise ProcessLookupError

        monkeypatch.setattr(freezer.os, "kill", _raise)
        entry = freezer.freeze_pid(500)
        assert entry["method"] == "failed"
        assert entry["error"] == "no such process"

    def test_permission_error_reports_failure(self, monkeypatch, fake_starttime):
        def _raise(pid, sig):
            raise PermissionError

        monkeypatch.setattr(freezer.os, "kill", _raise)
        entry = freezer.freeze_pid(500)
        assert entry["method"] == "failed"
        assert entry["error"] == "permission denied"

    def test_cgroup_unavailable_fails_cleanly(self, monkeypatch, fake_starttime):
        monkeypatch.setattr(freezer, "_find_pid_cgroup", lambda pid: None)
        entry = freezer.freeze_pid(500, method="cgroup")
        assert entry["method"] == "failed"
        assert entry["error"] == "cgroup freeze unavailable"

    def test_both_falls_back_to_sigstop(self, monkeypatch, fake_starttime):
        monkeypatch.setattr(freezer, "_find_pid_cgroup", lambda pid: None)
        monkeypatch.setattr(freezer.os, "kill", lambda pid, sig: None)
        entry = freezer.freeze_pid(500, method="both")
        assert entry["method"] == "sigstop"


class TestThawEntry:
    def test_sigstop_thaw_sends_sigcont(self, monkeypatch, fake_starttime):
        calls = []
        monkeypatch.setattr(freezer.os, "kill", lambda pid, sig: calls.append((pid, sig)))
        result = freezer.thaw_entry({"pid": 500, "method": "sigstop", "starttime": 111111})
        assert result["ok"] is True
        assert calls == [(500, signal.SIGCONT)]

    def test_pid_reuse_refuses_sigcont(self, monkeypatch, fake_starttime):
        fake_starttime["value"] = 222222
        calls = []
        monkeypatch.setattr(freezer.os, "kill", lambda pid, sig: calls.append((pid, sig)))
        result = freezer.thaw_entry({"pid": 500, "method": "sigstop", "starttime": 111111})
        assert result["ok"] is False
        assert "reused" in result["error"]
        assert calls == []

    def test_thaw_already_gone_process_is_ok(self, monkeypatch, fake_starttime):
        def _raise(pid, sig):
            raise ProcessLookupError

        monkeypatch.setattr(freezer.os, "kill", _raise)
        result = freezer.thaw_entry({"pid": 500, "method": "sigstop", "starttime": 111111})
        assert result["ok"] is True
        assert result["note"] == "already gone"

    def test_thaw_without_starttime_skips_reuse_check(self, monkeypatch, fake_starttime):
        fake_starttime["value"] = 222222
        monkeypatch.setattr(freezer.os, "kill", lambda pid, sig: None)
        result = freezer.thaw_entry({"pid": 500, "method": "sigstop"})
        assert result["ok"] is True

    def test_unknown_method_fails(self, fake_starttime):
        result = freezer.thaw_entry({"pid": 500, "method": "magic", "starttime": 111111})
        assert result["ok"] is False
        assert "unknown method" in result["error"]

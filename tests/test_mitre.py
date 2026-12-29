"""Tests for MITRE ATT&CK mapping and Sigma export."""

from hiris.mitre import family_techniques, finding_techniques, tag, techniques_for, to_sigma
from hiris.models import Finding, Severity


def make(fid, techniques=()):
    return Finding(id=fid, severity=Severity.HIGH, title=f"t-{fid}", detail="d", techniques=techniques)


class TestTechniquesFor:
    def test_explicit_wins(self):
        f = make("reverse_shell", techniques=("T9999",))
        assert techniques_for(f) == ("T9999",)

    def test_exact_id(self):
        assert techniques_for(make("ssh_bruteforce")) == ("T1110.001",)
        assert techniques_for(make("memfd_exec")) == ("T1620",)

    def test_family_fallback(self):
        assert techniques_for(make("shell_future_variant")) == family_techniques["shell_"]

    def test_signature_and_error_map_to_none(self):
        assert techniques_for(make("yara_match")) == ()
        assert techniques_for(make("yara_error")) == ()

    def test_unknown_id(self):
        assert techniques_for(make("totally_new_id")) == ()

    def test_mapping_keys_are_emitted_ids(self):
        # Every exact key must be an id the detectors actually emit;
        # guarded here against typos drifting from the detector set.
        emitted = {
            "anon_exec_socket", "auth_bruteforce", "bruteforce_then_session",
            "db_superuser_session", "deleted_exe", "execve_shell_from_parent",
            "execve_suspicious_path", "execve_web_spawn", "hidden_module",
            "hidden_parent", "hidden_process", "implant_socket",
            "interactive_socket", "ld_preload", "memfd_exec",
            "memfd_mapped_exec", "recent_persistence", "reverse_shell",
            "shell_db_parent", "shell_implant_parent", "shell_parent_socket",
            "shell_socket_stdio", "shell_ssh_no_pty", "shell_web_parent",
            "ssh_bruteforce", "suspicious_exec_path",
        }
        assert set(finding_techniques) <= emitted


class TestTag:
    def test_populates_empty(self):
        assert tag(make("hidden_process")).techniques == ("T1564.001", "T1014")

    def test_preserves_explicit(self):
        f = make("hidden_process", techniques=("T0001",))
        assert tag(f).techniques == ("T0001",)

    def test_to_dict_includes_techniques(self):
        d = tag(make("ssh_bruteforce")).to_dict()
        assert d["techniques"] == ["T1110.001"]


class TestToSigma:
    def test_one_rule_per_id_with_attack_tags(self):
        out = to_sigma([make("reverse_shell"), make("reverse_shell"), make("ssh_bruteforce")])
        assert out.count("id: hiris-reverse_shell") == 1
        assert "attack.t1071.001" in out
        assert "attack.t1110.001" in out
        assert "level: high" in out

    def test_untagged_finding_has_no_tags_block(self):
        out = to_sigma([make("yara_match")])
        assert "tags:" not in out


class TestRunAllTagging:
    def test_run_all_tags_findings(self, monkeypatch):
        from hiris import detectors
        from hiris.config import Config

        def fake_detect(procs, cfg):
            return [make("reverse_shell")]

        monkeypatch.setattr(detectors, "_registry", lambda: [("fake", fake_detect)])
        out = detectors.run_all({}, Config())
        assert out[0].techniques == ("T1071.001", "T1059.004")

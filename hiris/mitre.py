#!/usr/bin/env python3
"""MITRE ATT&CK technique mapping for HIRIS findings.

Findings carry MITRE technique IDs so JSON reports can be consumed by
SOC tooling without a translation layer. Resolution order: techniques
set explicitly on the finding win, then the exact finding-id mapping,
then a finding-id prefix fallback. Signature matches (yara_match) and
detector errors (yara_error) intentionally map to no technique: a
signature hit alone does not identify a technique.
"""

from dataclasses import replace

from .models import Finding

# Finding-id level mapping (exact match wins). Keys are the ids the
# bundled detectors and log rules actually emit.
finding_techniques: dict[str, tuple[str, ...]] = {
    # rootkit / hiding
    "hidden_process": ("T1564.001", "T1014"),
    "hidden_parent": ("T1564.001",),
    "hidden_module": ("T1014", "T1547.006"),
    "ld_preload": ("T1574.006",),
    # artifacts
    "deleted_exe": ("T1070.004",),
    "suspicious_exec_path": ("T1059.004",),
    # memory / fileless
    "memfd_exec": ("T1620",),
    "memfd_mapped_exec": ("T1620", "T1055"),
    "anon_exec_socket": ("T1055", "T1071.001"),
    # network / shells
    "reverse_shell": ("T1071.001", "T1059.004"),
    "interactive_socket": ("T1071.001", "T1059.004"),
    "implant_socket": ("T1071.001",),
    "shell_socket_stdio": ("T1059.004", "T1071.001"),
    "shell_parent_socket": ("T1059.004", "T1071.001"),
    "shell_implant_parent": ("T1059.004", "T1071.001"),
    "shell_db_parent": ("T1059.004",),
    "shell_web_parent": ("T1505.003", "T1059.004"),
    "shell_ssh_no_pty": ("T1059.004", "T1021.004"),
    "db_superuser_session": ("T1078",),
    # execve
    "execve_shell_from_parent": ("T1059.004",),
    "execve_suspicious_path": ("T1059.004",),
    "execve_web_spawn": ("T1505.003", "T1059.004"),
    # persistence
    "recent_persistence": ("T1547", "T1053.003"),
    # log rules / correlation
    "ssh_bruteforce": ("T1110.001",),
    "auth_bruteforce": ("T1110.001",),
    "bruteforce_then_session": ("T1110.001", "T1078"),
}

# Prefix fallback for ids without an exact entry.
family_techniques: dict[str, tuple[str, ...]] = {
    "shell_": ("T1059.004", "T1071.001"),
    "execve_": ("T1059.004",),
    "memfd": ("T1620",),
    "hidden": ("T1564.001",),
}


def techniques_for(finding: Finding) -> tuple[str, ...]:
    if finding.techniques:
        return finding.techniques
    exact = finding_techniques.get(finding.id)
    if exact:
        return exact
    for prefix, techniques in family_techniques.items():
        if finding.id.startswith(prefix):
            return techniques
    return ()


def tag(finding: Finding) -> Finding:
    """Return a copy of the finding with MITRE techniques populated."""
    techniques = techniques_for(finding)
    if techniques == finding.techniques:
        return finding
    return replace(finding, techniques=techniques)


def to_sigma(findings: list[Finding]) -> str:
    """Export findings as a Sigma rule collection (YAML text).

    One rule per finding id, carrying the MITRE technique tags in the
    standard ``attack.tXXXX`` form so the output loads in Sigma
    tooling and SIEM converters.
    """
    lines: list[str] = []
    seen: set[str] = set()
    for finding in findings:
        if finding.id in seen:
            continue
        seen.add(finding.id)
        techniques = techniques_for(finding)
        lines.append("---")
        lines.append(f"title: HIRIS {finding.title}")
        lines.append(f"id: hiris-{finding.id}")
        lines.append("status: experimental")
        lines.append(f"description: {finding.detail}")
        lines.append("logsource:")
        lines.append("  product: linux")
        lines.append("  service: hiris")
        lines.append("detection:")
        lines.append("  selection:")
        lines.append(f"    finding_id: {finding.id}")
        lines.append("  condition: selection")
        lines.append(f"level: {finding.severity.value}")
        if techniques:
            lines.append("tags:")
            for technique in techniques:
                lines.append(f"  - attack.{technique.lower()}")
    return "\n".join(lines) + "\n"

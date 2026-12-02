"""Domain-specific incident response playbook lookup and Markdown brief renderer for ioc-threat-correlator."""
from __future__ import annotations

from dataclasses import dataclass


@dataclass(frozen=True)
class PlaybookStep:
    technique_id: str
    title: str
    action: str


PLAYBOOKS: dict[str, PlaybookStep] = {
    'T1071': PlaybookStep('T1071', 'Quarantine C2 Endpoint', 'Isolate internal host communicating with matched C2 IP/domain and capture volatile memory.'),
    'T1105': PlaybookStep('T1105', 'Contain Malicious Artifact Hash', 'Search EDR telemetry enterprise-wide for matched SHA-256/MD5 hashes and block execution.'),
    'T1190': PlaybookStep('T1190', 'Patch Actively Exploited CVE', 'Verify patch level for matched CVE indicators and apply emergency virtual patches.'),
}


def lookup_playbook(technique_id: str) -> PlaybookStep:
    tid = technique_id.upper()
    if tid in PLAYBOOKS:
        return PLAYBOOKS[tid]
    return PlaybookStep(tid, "Standard SOC Triage", "Verify source context, collect logs, and escalate to incident response team.")


def render_markdown_brief(title: str, techniques: list[str]) -> str:
    lines = [f"# Incident Response Brief: {title}", "", "## Recommended Containment & Remediation", ""]
    for tid in sorted(set(techniques)):
        step = lookup_playbook(tid)
        lines.append(f"- **{step.technique_id} — {step.title}**: {step.action}")
    return "\n".join(lines) + "\n"

from __future__ import annotations

import json
import os
from enum import StrEnum
from pathlib import Path

from qshield.compliance.attestation import AuditAttestation, is_tier2_autofix_eligible
from qshield.compliance.mapper import ScanSummary
from qshield.models.cbom import QuantumReadinessStatus
from qshield.models.findings import RawFinding
from qshield.security.sanitizer import assert_payload_is_secret_free

_MAX_STEP_SUMMARY_BYTES = 900_000  # Safely under GitHub's 1 MiB step summary cap


class PolicyMode(StrEnum):
    ADVISORY = "advisory"
    LABEL_BYPASS = "label-bypass"
    STRICT = "strict"


def escape_workflow_data(value: str) -> str:
    """Percent-encode workflow command message data per actions/toolkit (CWE-77 guard)."""
    return value.replace("%", "%25").replace("\r", "%0D").replace("\n", "%0A")


def escape_workflow_property(value: str) -> str:
    """Percent-encode workflow command header properties (file, title) per actions/toolkit."""
    return (
        escape_workflow_data(value)
        .replace(":", "%3A")
        .replace(",", "%2C")
    )


def _clean_md_cell(value: str) -> str:
    return value.replace("|", "\\|").replace("\r", " ").replace("\n", " ").strip()


def extract_pr_labels_from_event(event_path: Path | None = None) -> set[str]:
    """Read PR labels offline from the runner's local GITHUB_EVENT_PATH JSON file."""
    target = event_path
    if target is None:
        env_val = os.environ.get("GITHUB_EVENT_PATH", "").strip()
        if not env_val:
            return set()
        target = Path(env_val)

    if not target.is_file():
        return set()

    try:
        payload = json.loads(target.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return set()

    pr_obj = payload.get("pull_request")
    if not isinstance(pr_obj, dict):
        return set()

    raw_labels = pr_obj.get("labels")
    if not isinstance(raw_labels, list):
        return set()

    names: set[str] = set()
    for entry in raw_labels:
        if isinstance(entry, dict):
            name = entry.get("name")
            if isinstance(name, str) and name.strip():
                names.add(name.strip().lower())
    return names


def evaluate_policy_exit_code(
    summary: ScanSummary,
    policy_mode: PolicyMode,
    active_pr_labels: set[str],
    bypass_label: str = "pqc-bypass-approved",
) -> tuple[int, bool]:
    """Return (exit_code, bypass_label_was_used) for the selected PR policy mode."""
    has_p1_blocker = summary.p1_count > 0 or summary.chrome_2027_blockers > 0
    if not has_p1_blocker or policy_mode == PolicyMode.ADVISORY:
        return 0, False

    if policy_mode == PolicyMode.LABEL_BYPASS:
        if bypass_label.strip().lower() in active_pr_labels:
            return 0, True
        return 2, False

    return 2, False


def format_inline_annotations(
    findings: list[RawFinding],
    max_annotations: int = 45,
) -> list[str]:
    """Format GitHub Actions ::warning:: inline PR diff annotations safely."""
    actionable = [
        item
        for item in findings
        if item.quantum_status
        not in {
            QuantumReadinessStatus.QUANTUM_SAFE,
            QuantumReadinessStatus.HYBRID_PQC_READY,
        }
    ]

    commands: list[str] = []
    for item in actionable[:max_annotations]:
        file_prop = escape_workflow_property(item.file_path)
        line_no = item.line_number or 1
        tier2_note = (
            " [Tier-2 Auto-Fix Eligible]"
            if is_tier2_autofix_eligible(item.rule_id)
            else ""
        )
        title_prop = escape_workflow_property(
            f"QShield {item.cert_in_priority.value}: {item.algorithm_name}{tier2_note}"
        )
        chrome_prefix = "[CHROME MAR 2027 CA DISTRUST] " if item.chrome_2027_impacted else ""
        msg_data = escape_workflow_data(
            f"{chrome_prefix}{item.algorithm_name} ({item.quantum_status.value}). "
            f"{item.remediation_guidance}"
        )
        commands.append(
            f"::warning file={file_prop},line={line_no},title={title_prop}::{msg_data}"
        )
    return commands


def render_step_summary_markdown(
    summary: ScanSummary,
    findings: list[RawFinding],
    attestation: AuditAttestation,
    waitlist_url: str,
    policy_mode: PolicyMode,
    bypass_used: bool = False,
    bypass_label: str = "pqc-bypass-approved",
) -> str:
    """Render an open-PR Markdown scorecard for $GITHUB_STEP_SUMMARY."""
    has_p1 = summary.p1_count > 0 or summary.chrome_2027_blockers > 0
    if bypass_used:
        status_line = f"BYPASSED VIA PR LABEL (`{bypass_label}`)"
    elif has_p1 and policy_mode != PolicyMode.ADVISORY:
        status_line = f"ACTION REQUIRED ({policy_mode.value.upper()} MODE)"
    elif has_p1:
        status_line = "ADVISORY WARNINGS (Non-Blocking)"
    else:
        status_line = "PASS (0 Priority-1 Blockers)"

    lines: list[str] = [
        f"## QShield Post-Quantum & CBOM Readiness: Grade **{summary.grade}** "
        f"({summary.readiness_score}/100)",
        "",
        f"**Status:** {status_line} | "
        f"**Target:** `{_clean_md_cell(attestation.target_name)}` | "
        f"**Commit:** `{attestation.git_commit_sha[:12]}` | "
        "**Network Policy:** `100% Offline / Zero-Exfiltration`",
        "",
        "| Metric | Count |",
        "| :--- | :--- |",
        f"| CERT-In Priority 1 (Immediate Public / Broken) | **{summary.p1_count}** |",
        f"| Chrome March 15, 2027 P-256 CA Blockers | **{summary.chrome_2027_blockers}** |",
        f"| CERT-In Priority 2 & 3 Migration Backlog | **{summary.p2_count + summary.p3_count}** |",
        f"| Quantum-Safe / Hybrid Assets Verified | **{summary.quantum_safe_count}** |",
        f"| Tier-2 Automated PR Fix Candidates | **{attestation.tier2_autofix_candidates}** |",
        "",
    ]

    if has_p1 and policy_mode == PolicyMode.LABEL_BYPASS and not bypass_used:
        lines.extend(
            [
                f"> **Reviewer Bypass Confirmation Required:** This PR contains Priority-1 "
                f"post-quantum or Chrome 2027 blockers. To explicitly acknowledge and bypass "
                f"this check, add the `{_clean_md_cell(bypass_label)}` label to this PR.",
                "",
            ]
        )

    actionable = [
        f
        for f in findings
        if f.quantum_status
        not in {QuantumReadinessStatus.QUANTUM_SAFE, QuantumReadinessStatus.HYBRID_PQC_READY}
    ]

    if actionable:
        lines.extend(
            [
                "### Top Actionable Cryptographic Findings",
                "",
                "| Priority | Asset | Location | Auto-Fix | Remediation |",
                "| :--- | :--- | :--- | :--- | :--- |",
            ]
        )
        for item in actionable[:25]:
            loc = f"{item.file_path}:{item.line_number}" if item.line_number else item.file_path
            fix_badge = "Tier-2 Ready" if is_tier2_autofix_eligible(item.rule_id) else "Manual"
            lines.append(
                f"| `{_clean_md_cell(item.cert_in_priority.value)}` "
                f"| **{_clean_md_cell(item.algorithm_name)}** "
                f"| `{_clean_md_cell(loc)}` "
                f"| `{fix_badge}` "
                f"| {_clean_md_cell(item.remediation_guidance)} |"
            )
        lines.append("")

    if attestation.tier2_autofix_candidates > 0 or not attestation.is_enterprise_attested:
        lines.extend(
            [
                "---",
                f"**Want Automated, Sandbox-Verified PQC Pull Requests (Tier 2)?** "
                f"QShield detected **{attestation.tier2_autofix_candidates}** finding(s) eligible "
                f"for automated hybrid PQC / P-384 refactoring with dual-client handshake proof. "
                f"[Join the Tier 2 Early-Access & Enterprise Waitlist]({waitlist_url})",
                "",
            ]
        )

    lines.append(
        "_Chain-of-Custody CBOM SHA-256:_ "
        f"`{attestation.cbom_sha256}` — _Automated technical readiness artifact (AS-IS); "
        "not a statutory CERT-In empanelled sign-off._"
    )

    markdown = "\n".join(lines) + "\n"
    encoded = markdown.encode("utf-8")
    if len(encoded) > _MAX_STEP_SUMMARY_BYTES:
        markdown = encoded[:_MAX_STEP_SUMMARY_BYTES].decode("utf-8", errors="ignore") + "\n"

    assert_payload_is_secret_free(markdown)
    return markdown


def append_step_summary(markdown: str, summary_path: Path | None = None) -> None:
    target = summary_path
    if target is None:
        env_val = os.environ.get("GITHUB_STEP_SUMMARY", "").strip()
        if not env_val:
            return
        target = Path(env_val)

    assert_payload_is_secret_free(markdown)
    target.parent.mkdir(parents=True, exist_ok=True)
    with target.open("a", encoding="utf-8") as handle:
        handle.write(markdown)


def write_github_outputs(
    values: dict[str, str],
    output_path: Path | None = None,
) -> None:
    target = output_path
    if target is None:
        env_val = os.environ.get("GITHUB_OUTPUT", "").strip()
        if not env_val:
            return
        target = Path(env_val)

    lines: list[str] = []
    for key, val in values.items():
        clean_key = key.replace("\r", "").replace("\n", "").replace("=", "").strip()
        clean_val = val.replace("\r", " ").replace("\n", " ").strip()
        lines.append(f"{clean_key}={clean_val}")

    payload = "\n".join(lines) + "\n"
    assert_payload_is_secret_free(payload)
    target.parent.mkdir(parents=True, exist_ok=True)
    with target.open("a", encoding="utf-8") as handle:
        handle.write(payload)

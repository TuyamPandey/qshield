from __future__ import annotations

import html
from pathlib import Path

from qshield.compliance.attestation import AuditAttestation, is_tier2_autofix_eligible
from qshield.compliance.mapper import ScanSummary
from qshield.models.cbom import CbomDocument, CertInPriority
from qshield.models.findings import RawFinding
from qshield.security.licensing import DEFAULT_WAITLIST_URL, sanitize_https_url
from qshield.security.sanitizer import assert_payload_is_secret_free

_PRIORITY_BADGE_CLASS: dict[CertInPriority, tuple[str, str]] = {
    CertInPriority.P1_IMMEDIATE_PUBLIC: ("badge-p1", "P1 - Immediate"),
    CertInPriority.P2_NEAR_TERM_TRUST_ANCHORS: ("badge-p2", "P2 - Near-Term"),
    CertInPriority.P3_MID_TERM_INTERNAL: ("badge-p3", "P3 - Mid-Term"),
    CertInPriority.P4_LONG_TERM_LOW_RISK: ("badge-p4", "P4 - Non-Prod / Low"),
    CertInPriority.NOT_APPLICABLE: ("badge-ok", "Compliant / Safe"),
}

_LEGAL_DISCLAIMER = (
    "LEGAL & REGULATORY NOTICE: This report is an automated technical readiness and "
    "CycloneDX 1.6 Cryptographic Bill of Materials (CBOM) inventory aligned with NIST IR 8547 "
    "and CERT-In Advisory CIAD-2026-0063. Provided 'AS-IS' as an engineering decision-support "
    "artifact without warranty of 100% defect detection. QShield software operates 100% offline "
    "with zero data exfiltration and is not a statutory CERT-In empanelled human auditing agency."
)

_CSS_STYLES = """
:root {
  --bg: #0f172a; --card: #1e293b; --text: #f8fafc; --muted: #94a3b8;
  --border: #334155; --p1: #ef4444; --p2: #f97316; --p3: #eab308;
  --p4: #64748b; --ok: #22c55e; --accent: #38bdf8;
}
* { box-sizing: border-box; }
body {
  font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif;
  background: var(--bg); color: var(--text); margin: 0; padding: 32px; line-height: 1.5;
}
.container { max-width: 1240px; margin: 0 auto; }
.cta-banner {
  background: rgba(56, 189, 248, 0.12); border: 1px solid var(--accent); color: #e0f2fe;
  padding: 12px 18px; border-radius: 8px; margin-bottom: 18px; font-size: 13px;
}
.cta-banner a { color: #7dd3fc; font-weight: 700; text-decoration: underline; }
.licensed-banner {
  background: rgba(34, 197, 94, 0.14); border: 1px solid var(--ok); color: #bbf7d0;
  padding: 10px 16px; border-radius: 8px; margin-bottom: 18px; font-size: 13px;
}
.attest-box {
  background: var(--card); border: 1px solid var(--border); border-radius: 8px;
  padding: 12px 16px; margin-bottom: 22px; font-size: 12px; color: var(--muted);
}
.header {
  display: flex; justify-content: space-between; align-items: center;
  border-bottom: 1px solid var(--border); padding-bottom: 20px; margin-bottom: 24px;
}
.title h1 { margin: 0 0 6px 0; font-size: 24px; }
.meta { color: var(--muted); font-size: 13px; }
.grade-box {
  background: var(--card); border: 1px solid var(--border); border-radius: 10px;
  padding: 14px 24px; text-align: center;
}
.grade-letter { font-size: 36px; font-weight: 800; }
.grid {
  display: grid; grid-template-columns: repeat(4, 1fr); gap: 16px; margin-bottom: 28px;
}
.card {
  background: var(--card); border: 1px solid var(--border); border-radius: 8px; padding: 16px;
}
.card-label { color: var(--muted); font-size: 12px; text-transform: uppercase; }
.card-val { font-size: 26px; font-weight: 700; margin-top: 6px; }
table { width: 100%; border-collapse: collapse; background: var(--card); border-radius: 8px; }
th, td {
  text-align: left; padding: 12px 14px; border-bottom: 1px solid var(--border);
  font-size: 13px; vertical-align: top;
}
th { color: var(--muted); font-weight: 600; text-transform: uppercase; font-size: 11px; }
code {
  font-family: ui-monospace, SFMono-Regular, Consolas, monospace;
  background: rgba(15, 23, 42, 0.7); padding: 2px 6px; border-radius: 4px; font-size: 12px;
}
.badge {
  display: inline-block; padding: 3px 8px; border-radius: 4px;
  font-size: 11px; font-weight: 700; white-space: nowrap; margin-top: 2px;
}
.badge-p1 { background: rgba(239, 68, 68, 0.2); color: #fca5a5; border: 1px solid var(--p1); }
.badge-p2 { background: rgba(249, 115, 22, 0.2); color: #fdba74; border: 1px solid var(--p2); }
.badge-p3 { background: rgba(234, 179, 8, 0.2); color: #fde047; border: 1px solid var(--p3); }
.badge-p4 { background: rgba(100, 116, 139, 0.2); color: #cbd5e1; border: 1px solid var(--p4); }
.badge-ok { background: rgba(34, 197, 94, 0.2); color: #86efac; border: 1px solid var(--ok); }
.badge-t2 {
  background: rgba(56, 189, 248, 0.16); color: #7dd3fc; border: 1px solid var(--accent);
}
.footer {
  margin-top: 28px; padding-top: 16px; border-top: 1px solid var(--border);
  color: var(--muted); font-size: 11px;
}
@media print {
  body { background: #ffffff; color: #0f172a; padding: 12px; }
  .card, .grade-box, .attest-box, table { background: #ffffff; border-color: #cbd5e1; }
  code { background: #f1f5f9; color: #0f172a; }
  .badge, .cta-banner, .licensed-banner { color: #0f172a !important; }
}
"""


def _esc(val: object) -> str:
    return html.escape(str(val), quote=True)


def _render_top_banners(
    attestation: AuditAttestation | None,
    safe_waitlist_url: str,
) -> str:
    if attestation is None:
        return ""
    if attestation.is_enterprise_attested:
        banner = (
            '<div class="licensed-banner">'
            "AUTHORIZED ENTERPRISE COMPLIANCE ARTIFACT &mdash; Licensed Organization: "
            f"<strong>{_esc(attestation.licensed_org)}</strong> "
            f"(Tier: <code>{_esc(attestation.license_tier.upper())}</code>)"
            "</div>"
        )
    else:
        banner = (
            '<div class="cta-banner">'
            f"<strong>QShield Community Edition (100% Offline)</strong> &mdash; Detected "
            f"<strong>{attestation.tier2_autofix_candidates}</strong> finding(s) eligible for "
            "automated, sandbox-verified PQC Pull Requests (Tier 2) &amp; multi-repo CERT-In/SEBI "
            f'audit packs. <a href="{_esc(safe_waitlist_url)}" target="_blank" '
            'rel="noopener noreferrer">Join Tier 2 Early-Access Waitlist &rarr;</a>'
            "</div>"
        )

    chain = (
        '<div class="attest-box">'
        "<strong>Chain-of-Custody Attestation (Zero-PII):</strong> "
        f"Target: <code>{_esc(attestation.target_name)}</code> | "
        f"Branch: <code>{_esc(attestation.git_branch)}</code> | "
        f"Commit SHA: <code>{_esc(attestation.git_commit_sha)}</code> | "
        f"CBOM SHA-256: <code>{_esc(attestation.cbom_sha256)}</code>"
        "</div>"
    )
    return banner + chain


def export_audit_report_html(
    target_label: str,
    summary: ScanSummary,
    findings: list[RawFinding],
    cbom_doc: CbomDocument,
    output_path: Path | None = None,
    attestation: AuditAttestation | None = None,
    waitlist_url: str = DEFAULT_WAITLIST_URL,
) -> str:
    """Render an offline, XSS-hardened Executive PQC & CERT-In Readiness HTML Report."""
    safe_url = sanitize_https_url(waitlist_url)
    rows: list[str] = []
    for item in findings:
        css_cls, label = _PRIORITY_BADGE_CLASS[item.cert_in_priority]
        loc = (
            f"{item.file_path}:{item.line_number}"
            if item.line_number is not None
            else item.file_path
        )
        chrome_tag = (
            '<br><span class="badge badge-p1">Chrome Mar 2027 Distrust</span>'
            if item.chrome_2027_impacted
            else ""
        )
        tier2_tag = (
            '<br><span class="badge badge-t2">Tier-2 Auto-Fix Ready</span>'
            if is_tier2_autofix_eligible(item.rule_id)
            else ""
        )
        rows.append(
            "<tr>"
            f'<td><span class="badge {css_cls}">{_esc(label)}</span>{chrome_tag}</td>'
            f"<td><strong>{_esc(item.algorithm_name)}</strong><br>"
            f'<span class="meta">{_esc(item.rule_id)} ({_esc(item.scope.value)})</span>'
            f"{tier2_tag}</td>"
            f"<td><code>{_esc(item.quantum_status.value)}</code></td>"
            f"<td><code>{_esc(loc)}</code></td>"
            f"<td><code>{_esc(item.sanitized_snippet)}</code></td>"
            f"<td>{_esc(item.remediation_guidance)}</td>"
            "</tr>"
        )

    table_body = (
        "\n".join(rows)
        if rows
        else '<tr><td colspan="6">No cryptographic assets detected in scan target.</td></tr>'
    )
    chrome_status = (
        f"{summary.chrome_2027_blockers} CA Blocker(s)"
        if summary.chrome_2027_blockers > 0
        else "PASS (0 Blockers)"
    )
    top_banners = _render_top_banners(attestation, safe_url)

    rendered = f"""<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta http-equiv="Content-Security-Policy"
        content="default-src 'none'; style-src 'unsafe-inline';">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>QShield PQC &amp; CERT-In Audit Report</title>
  <style>{_CSS_STYLES}</style>
</head>
<body>
  <div class="container">
    {top_banners}
    <div class="header">
      <div class="title">
        <h1>Post-Quantum Cryptography &amp; CBOM Compliance Report</h1>
        <div class="meta">
          Target: <code>{_esc(target_label)}</code> |
          Timestamp: <code>{_esc(cbom_doc.metadata.timestamp)}</code> |
          CycloneDX 1.6 Serial: <code>{_esc(cbom_doc.serial_number)}</code>
        </div>
      </div>
      <div class="grade-box">
        <div class="card-label">Readiness Grade</div>
        <div class="grade-letter">{_esc(summary.grade)} ({summary.readiness_score}/100)</div>
      </div>
    </div>

    <div class="grid">
      <div class="card">
        <div class="card-label">CERT-In Priority 1 (Immediate)</div>
        <div class="card-val">{summary.p1_count}</div>
      </div>
      <div class="card">
        <div class="card-label">CERT-In P2 / P3 Backlog</div>
        <div class="card-val">{summary.p2_count + summary.p3_count}</div>
      </div>
      <div class="card">
        <div class="card-label">Chrome Mar 2027 P-256 CA Check</div>
        <div class="card-val">{_esc(chrome_status)}</div>
      </div>
      <div class="card">
        <div class="card-label">Quantum-Safe / Hybrid Assets</div>
        <div class="card-val">{summary.quantum_safe_count}</div>
      </div>
    </div>

    <table>
      <thead>
        <tr>
          <th>CERT-In Priority</th>
          <th>Asset / Rule</th>
          <th>Quantum Status</th>
          <th>Location</th>
          <th>Sanitized Evidence</th>
          <th>Remediation Guidance (NIST / CERT-In CIAD-2026-0063)</th>
        </tr>
      </thead>
      <tbody>
        {table_body}
      </tbody>
    </table>

    <div class="footer">
      {_esc(_LEGAL_DISCLAIMER)}
    </div>
  </div>
</body>
</html>
"""
    assert_payload_is_secret_free(rendered)

    if output_path is not None:
        output_path.parent.mkdir(parents=True, exist_ok=True)
        output_path.write_text(rendered, encoding="utf-8")

    return rendered



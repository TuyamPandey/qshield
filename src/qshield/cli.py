from __future__ import annotations

import os
import sys
from pathlib import Path
from typing import Annotated, assert_never

import typer
from rich.console import Console
from rich.table import Table

from qshield import __version__
from qshield.compliance.attestation import (
    AuditAttestation,
    build_audit_attestation,
    is_tier2_autofix_eligible,
)
from qshield.compliance.mapper import (
    ScanSummary,
    build_cbom_document,
    compute_scan_summary,
    enrich_findings,
)
from qshield.config import FileCategory, ScanConfig
from qshield.exporters.audit_report import export_audit_report_html
from qshield.exporters.cyclonedx_json import export_cbom_json
from qshield.exporters.github_actions import (
    PolicyMode,
    append_step_summary,
    evaluate_policy_exit_code,
    extract_pr_labels_from_event,
    format_inline_annotations,
    render_step_summary_markdown,
    write_github_outputs,
)
from qshield.exporters.sarif import export_diagnostics_json, export_sarif_json
from qshield.models.cbom import QuantumReadinessStatus
from qshield.models.findings import AssetScope, RawFinding
from qshield.scanners.cert_chain import (
    scan_certificate_or_key_file,
    scan_encrypted_keystore_stub,
)
from qshield.scanners.lockfile import scan_dependency_lockfile
from qshield.scanners.nginx_config import scan_dockerfile, scan_nginx_config
from qshield.scanners.python_ast import scan_python_file
from qshield.scanners.walker import ScannableFile, walk_repository
from qshield.security.licensing import (
    DEFAULT_WAITLIST_URL,
    LicenseClaims,
    LicenseVerificationError,
    sanitize_https_url,
    verify_license_token,
)

app = typer.Typer(
    name="qshield",
    help="100% Offline Post-Quantum Cryptography (PQC) discovery & CycloneDX 1.6 CBOM CLI.",
    no_args_is_help=True,
    add_completion=False,
)
console = Console()


def _dispatch_file_scanner(item: ScannableFile) -> list[RawFinding]:
    if item.category == FileCategory.PYTHON_SOURCE:
        return scan_python_file(item.absolute_path, item.relative_posix_path, item.scope)
    if item.category == FileCategory.NGINX_CONFIG:
        return scan_nginx_config(item.absolute_path, item.relative_posix_path, item.scope)
    if item.category == FileCategory.DOCKERFILE:
        return scan_dockerfile(item.absolute_path, item.relative_posix_path, item.scope)
    if item.category == FileCategory.CERTIFICATE_OR_KEY:
        return scan_certificate_or_key_file(
            item.absolute_path, item.relative_posix_path, item.scope
        )
    if item.category == FileCategory.ENCRYPTED_KEYSTORE:
        return [scan_encrypted_keystore_stub(item.relative_posix_path, item.scope)]
    if item.category == FileCategory.DEPENDENCY_LOCKFILE:
        return scan_dependency_lockfile(item.absolute_path, item.relative_posix_path)
    assert_never(item.category)


def _count_tier2_candidates(findings: list[RawFinding]) -> int:
    return sum(
        1
        for f in findings
        if f.scope != AssetScope.NON_PRODUCTION
        and f.quantum_status
        not in {QuantumReadinessStatus.QUANTUM_SAFE, QuantumReadinessStatus.HYBRID_PQC_READY}
        and is_tier2_autofix_eligible(f.rule_id)
    )


def _print_summary_table(
    files_scanned: int,
    summary: ScanSummary,
    claims: LicenseClaims,
    attestation: AuditAttestation,
    cbom_path: Path,
    report_path: Path,
    sarif_path: Path | None,
    waitlist_url: str,
) -> None:
    table = Table(title=f"QShield PQC Readiness Summary ({attestation.target_name})")
    table.add_column("Metric", style="cyan")
    table.add_column("Value", style="bold")

    table.add_row("Edition / Mode", f"{claims.tier.value.upper()} ({claims.org})")
    table.add_row("Network Policy", "100% Offline (Zero Outbound Connections)")
    table.add_row("Files Scanned", str(files_scanned))
    table.add_row("Readiness Grade", f"{summary.grade} ({summary.readiness_score}/100)")
    table.add_row("CERT-In Priority 1 (Immediate)", str(summary.p1_count))
    table.add_row("CERT-In Priority 2 & 3 Backlog", str(summary.p2_count + summary.p3_count))
    table.add_row("CERT-In Priority 4 (Non-Prod/Test)", str(summary.p4_count))
    table.add_row("Chrome Mar 2027 P-256 CA Blockers", str(summary.chrome_2027_blockers))
    table.add_row("Tier-2 Auto-Fix Ready Candidates", str(attestation.tier2_autofix_candidates))
    table.add_row("CycloneDX 1.6 CBOM Output", str(cbom_path))
    table.add_row("Executive HTML Report", str(report_path))
    if sarif_path is not None:
        table.add_row("GitHub SARIF 2.1.0 Output", str(sarif_path))
    console.print(table)

    if not claims.is_paid_tier:
        console.print(
            f"[cyan]Tier 2 Automated PQC PR Fixes & Enterprise Waitlist:[/cyan] {waitlist_url}"
        )


@app.command()
def scan(
    target: Annotated[
        str,
        typer.Argument(help="Path to the repository directory to scan."),
    ] = ".",
    cbom_out: Annotated[
        str,
        typer.Option("--cbom-out", "-o", help="Output path for CycloneDX 1.6 CBOM JSON."),
    ] = "cbom.json",
    report_out: Annotated[
        str,
        typer.Option("--report-out", "-r", help="Output path for Executive HTML report."),
    ] = "qshield-audit-report.html",
    sarif_out: Annotated[
        str | None,
        typer.Option("--sarif-out", "-s", help="Optional path for OASIS SARIF 2.1.0 JSON."),
    ] = None,
    json_out: Annotated[
        str | None,
        typer.Option("--json-out", help="Optional path for IDE / VS Code diagnostics JSON."),
    ] = None,
    policy_mode: Annotated[
        PolicyMode,
        typer.Option(
            "--policy-mode",
            "-m",
            help="PR behavior: advisory (non-blocking), label-bypass, or strict.",
        ),
    ] = PolicyMode.ADVISORY,
    bypass_label: Annotated[
        str,
        typer.Option("--bypass-label", help="PR label that confirms bypass in label-bypass mode."),
    ] = "pqc-bypass-approved",
    github_actions: Annotated[
        bool,
        typer.Option(
            "--github-actions/--no-github-actions",
            help="Emit GitHub PR inline ::warning:: annotations and Step Summary.",
        ),
    ] = False,
    waitlist_url: Annotated[
        str,
        typer.Option("--waitlist-url", help="HTTPS link for Tier 2 Early-Access Waitlist CTA."),
    ] = DEFAULT_WAITLIST_URL,
    license_key: Annotated[
        str | None,
        typer.Option("--license-key", help="Optional offline QSL1 enterprise license key."),
    ] = None,
    exclude_non_prod: Annotated[
        bool,
        typer.Option("--exclude-non-prod", help="Ignore test, fixture, and example folders."),
    ] = False,
    fail_on_p1: Annotated[
        bool,
        typer.Option("--fail-on-p1", help="Shortcut for --policy-mode strict (exit 2 on P1)."),
    ] = False,
    fail_on_vulnerable: Annotated[
        bool,
        typer.Option(
            "--fail-on-vulnerable",
            help="Exit with code 2 if any production quantum-vulnerable assets exist.",
        ),
    ] = False,
) -> None:
    """Scan a codebase offline for quantum-vulnerable cryptography and emit CycloneDX 1.6 CBOM."""
    try:
        claims = verify_license_token(license_key)
    except LicenseVerificationError as exc:
        console.print(f"[red]License Error:[/red] {exc}")
        raise typer.Exit(code=1) from exc

    target_path = Path(target)
    if not target_path.exists():
        console.print(f"[red]Error:[/red] Target directory does not exist: {target_path}")
        raise typer.Exit(code=1)

    safe_waitlist = sanitize_https_url(waitlist_url)
    effective_mode = PolicyMode.STRICT if fail_on_p1 else policy_mode
    in_gha = github_actions or os.environ.get("GITHUB_ACTIONS", "").lower() == "true"

    cfg = ScanConfig(include_non_production=not exclude_non_prod)
    walk_res = walk_repository(target_path, config=cfg)

    raw_findings: list[RawFinding] = []
    for scannable in walk_res.files:
        raw_findings.extend(_dispatch_file_scanner(scannable))

    enriched = enrich_findings(raw_findings)
    summary = compute_scan_summary(enriched)
    cbom_doc = build_cbom_document(enriched)

    cbom_path = Path(cbom_out)
    report_path = Path(report_out)
    sarif_path = Path(sarif_out) if sarif_out is not None else None
    diag_path = Path(json_out) if json_out is not None else None

    serialized_cbom = export_cbom_json(cbom_doc, output_path=cbom_path)
    attestation = build_audit_attestation(
        repo_root=walk_res.root_path,
        serialized_cbom=serialized_cbom,
        licensed_org=claims.org,
        license_tier=claims.tier.value,
        is_paid_tier=claims.is_paid_tier,
        autofix_count=_count_tier2_candidates(enriched),
    )

    export_audit_report_html(
        target_label=attestation.target_name,
        summary=summary,
        findings=enriched,
        cbom_doc=cbom_doc,
        output_path=report_path,
        attestation=attestation,
        waitlist_url=safe_waitlist,
    )

    if sarif_path is not None:
        export_sarif_json(enriched, output_path=sarif_path)
    if diag_path is not None:
        export_diagnostics_json(summary, enriched, output_path=diag_path)

    pr_labels = extract_pr_labels_from_event()
    policy_exit, bypass_used = evaluate_policy_exit_code(
        summary=summary,
        policy_mode=effective_mode,
        active_pr_labels=pr_labels,
        bypass_label=bypass_label,
    )

    if in_gha:
        for cmd in format_inline_annotations(enriched):
            sys.stdout.write(cmd + "\n")
        sys.stdout.flush()

        md_card = render_step_summary_markdown(
            summary=summary,
            findings=enriched,
            attestation=attestation,
            waitlist_url=safe_waitlist,
            policy_mode=effective_mode,
            bypass_used=bypass_used,
            bypass_label=bypass_label,
        )
        append_step_summary(md_card)
        write_github_outputs(
            {
                "readiness-grade": summary.grade,
                "readiness-score": str(summary.readiness_score),
                "p1-count": str(summary.p1_count),
                "chrome-2027-blockers": str(summary.chrome_2027_blockers),
                "cbom-sha256": attestation.cbom_sha256,
            }
        )

    _print_summary_table(
        files_scanned=walk_res.stats.scannable_files_matched,
        summary=summary,
        claims=claims,
        attestation=attestation,
        cbom_path=cbom_path,
        report_path=report_path,
        sarif_path=sarif_path,
        waitlist_url=safe_waitlist,
    )

    if policy_exit != 0:
        raise typer.Exit(code=policy_exit)
    if fail_on_vulnerable and summary.vulnerable_prod_count > 0:
        raise typer.Exit(code=2)


@app.command()
def version() -> None:
    """Display the installed QShield CLI version."""
    console.print(f"qshield v{__version__}")


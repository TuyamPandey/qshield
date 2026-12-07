from __future__ import annotations

from pathlib import Path
from typing import Annotated, assert_never

import typer
from rich.console import Console
from rich.table import Table

from qshield import __version__
from qshield.compliance.mapper import (
    ScanSummary,
    build_cbom_document,
    compute_scan_summary,
    enrich_findings,
)
from qshield.config import FileCategory, ScanConfig
from qshield.exporters.audit_report import export_audit_report_html
from qshield.exporters.cyclonedx_json import export_cbom_json
from qshield.models.findings import RawFinding
from qshield.scanners.cert_chain import (
    inspect_live_tls_endpoint,
    scan_certificate_or_key_file,
    scan_encrypted_keystore_stub,
)
from qshield.scanners.lockfile import scan_dependency_lockfile
from qshield.scanners.nginx_config import scan_dockerfile, scan_nginx_config
from qshield.scanners.python_ast import scan_python_file
from qshield.scanners.walker import ScannableFile, walk_repository

app = typer.Typer(
    name="qshield",
    help="Zero-trust Post-Quantum Cryptography (PQC) discovery & CycloneDX 1.6 CBOM CLI.",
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


def _parse_host_port(endpoint: str) -> tuple[str, int]:
    cleaned = endpoint.strip()
    if ":" in cleaned:
        host_part, port_str = cleaned.rsplit(":", 1)
        return host_part, int(port_str)
    return cleaned, 443


def _print_summary_table(
    target_label: str,
    files_scanned: int,
    summary: ScanSummary,
    cbom_path: Path,
    report_path: Path,
) -> None:
    table = Table(title=f"QShield PQC Readiness Summary ({target_label})")
    table.add_column("Metric", style="cyan")
    table.add_column("Value", style="bold")

    table.add_row("Files Scanned", str(files_scanned))
    table.add_row("Readiness Grade", f"{summary.grade} ({summary.readiness_score}/100)")
    table.add_row("CERT-In Priority 1 (Immediate)", str(summary.p1_count))
    table.add_row("CERT-In Priority 2 (Near-Term)", str(summary.p2_count))
    table.add_row("CERT-In Priority 3 (Mid-Term)", str(summary.p3_count))
    table.add_row("CERT-In Priority 4 (Non-Prod/Test)", str(summary.p4_count))
    table.add_row("Chrome Mar 2027 P-256 CA Blockers", str(summary.chrome_2027_blockers))
    table.add_row("Quantum-Safe / Hybrid Assets", str(summary.quantum_safe_count))
    table.add_row("CycloneDX 1.6 CBOM Output", str(cbom_path))
    table.add_row("Executive HTML Report", str(report_path))
    console.print(table)


@app.command()
def scan(
    target: Annotated[
        str,
        typer.Argument(help="Path to the repository directory to scan."),
    ] = ".",
    cbom_out: Annotated[
        str,
        typer.Option("--cbom-out", "-o", help="Output file path for CycloneDX 1.6 CBOM JSON."),
    ] = "cbom.json",
    report_out: Annotated[
        str,
        typer.Option("--report-out", "-r", help="Output file path for Executive HTML report."),
    ] = "qshield-audit-report.html",
    tls_host: Annotated[
        str | None,
        typer.Option("--tls-host", "-t", help="Optional live host[:port] to probe over TLS."),
    ] = None,
    exclude_non_prod: Annotated[
        bool,
        typer.Option("--exclude-non-prod", help="Ignore test, fixture, and example folders."),
    ] = False,
    fail_on_p1: Annotated[
        bool,
        typer.Option("--fail-on-p1", help="Exit with code 2 if Priority-1 findings exist."),
    ] = False,
    fail_on_vulnerable: Annotated[
        bool,
        typer.Option(
            "--fail-on-vulnerable",
            help="Exit with code 2 if any production quantum-vulnerable assets exist.",
        ),
    ] = False,
) -> None:
    """Scan a codebase for quantum-vulnerable cryptography and emit a CycloneDX 1.6 CBOM."""
    target_path = Path(target)
    if not target_path.exists():
        console.print(f"[red]Error:[/red] Target directory does not exist: {target_path}")
        raise typer.Exit(code=1)

    cfg = ScanConfig(include_non_production=not exclude_non_prod)
    walk_res = walk_repository(target_path, config=cfg)

    raw_findings: list[RawFinding] = []
    for scannable in walk_res.files:
        raw_findings.extend(_dispatch_file_scanner(scannable))

    if tls_host:
        host, port = _parse_host_port(tls_host)
        raw_findings.extend(inspect_live_tls_endpoint(host=host, port=port))

    enriched = enrich_findings(raw_findings)
    summary = compute_scan_summary(enriched)
    cbom_doc = build_cbom_document(enriched)

    cbom_path = Path(cbom_out)
    report_path = Path(report_out)

    export_cbom_json(cbom_doc, output_path=cbom_path)
    export_audit_report_html(
        target_label=walk_res.root_path.name,
        summary=summary,
        findings=enriched,
        cbom_doc=cbom_doc,
        output_path=report_path,
    )

    _print_summary_table(
        target_label=walk_res.root_path.name,
        files_scanned=walk_res.stats.scannable_files_matched,
        summary=summary,
        cbom_path=cbom_path,
        report_path=report_path,
    )

    if fail_on_p1 and (summary.p1_count > 0 or summary.chrome_2027_blockers > 0):
        raise typer.Exit(code=2)
    if fail_on_vulnerable and summary.vulnerable_prod_count > 0:
        raise typer.Exit(code=2)


@app.command()
def version() -> None:
    """Display the installed QShield CLI version."""
    console.print(f"qshield v{__version__}")



from __future__ import annotations

import ast
import json
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from typer.testing import CliRunner

from qshield.cli import app
from qshield.exporters.github_actions import format_inline_annotations
from qshield.gha_entrypoint import build_cli_args
from qshield.models.cbom import (
    AlgorithmPrimitive,
    CertInPriority,
    CryptoAssetType,
    QuantumReadinessStatus,
)
from qshield.models.findings import FindingSeverity, RawFinding
from qshield.security.licensing import (
    DEFAULT_WAITLIST_URL,
    LicenseClaims,
    LicenseTier,
    LicenseVerificationError,
    mint_signed_license_token,
    sanitize_https_url,
    verify_license_token,
)

runner = CliRunner()

_FORBIDDEN_NETWORK_MODULES: frozenset[str] = frozenset(
    {"socket", "ssl", "urllib", "http", "requests", "httpx", "aiohttp", "ftplib"}
)


def test_zero_network_imports_across_entire_qshield_package() -> None:
    src_root = Path(__file__).resolve().parents[1] / "src" / "qshield"
    py_files = list(src_root.rglob("*.py"))
    assert len(py_files) >= 12

    for py_file in py_files:
        tree = ast.parse(py_file.read_text(encoding="utf-8"), filename=str(py_file))
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    top_mod = alias.name.split(".")[0]
                    assert top_mod not in _FORBIDDEN_NETWORK_MODULES, (
                        f"Zero-network policy violated by 'import {alias.name}' in {py_file}"
                    )
            elif isinstance(node, ast.ImportFrom) and node.module:
                top_mod = node.module.split(".")[0]
                assert top_mod not in _FORBIDDEN_NETWORK_MODULES, (
                    f"Zero-network policy violated by 'from {node.module}' in {py_file}"
                )


def test_github_workflow_command_prevents_cwe77_newline_injection() -> None:
    poisoned = RawFinding(
        rule_id="QS-ECC-P256",
        algorithm_name="ECDSA/ECDH-P256",
        asset_type=CryptoAssetType.ALGORITHM,
        primitive=AlgorithmPrimitive.KEY_AGREE,
        quantum_status=QuantumReadinessStatus.QUANTUM_VULNERABLE,
        severity=FindingSeverity.HIGH,
        cert_in_priority=CertInPriority.P1_IMMEDIATE_PUBLIC,
        file_path="app/evil.py\n::error title=FORGED::injected,col:1%",
        line_number=10,
        remediation_guidance="Line1\r\nLine2 100%",
    )
    cmds = format_inline_annotations([poisoned])
    assert len(cmds) == 1
    cmd = cmds[0]
    assert "\n" not in cmd
    assert "\r" not in cmd
    assert "%0A%3A%3Aerror" in cmd
    assert "%2Ccol%3A1%25" in cmd
    assert "[Tier-2 Auto-Fix Eligible]" in cmd


def test_advisory_and_label_bypass_pr_modes_plus_tier2_waitlist(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    repo = tmp_path / "payments_api"
    repo.mkdir()
    (repo / "nginx.conf").write_text(
        "ssl_protocols TLSv1.1;\nssl_ecdh_curve prime256v1;\n",
        encoding="utf-8",
    )

    summary_md = tmp_path / "step_summary.md"
    gh_out = tmp_path / "gh_output.txt"
    event_json = tmp_path / "event.json"
    sarif_out = tmp_path / "qshield.sarif"
    diag_out = tmp_path / "diag.json"
    cbom_out = tmp_path / "cbom.json"
    html_out = tmp_path / "report.html"

    event_json.write_text(json.dumps({"pull_request": {"labels": []}}), encoding="utf-8")
    monkeypatch.setenv("GITHUB_STEP_SUMMARY", str(summary_md))
    monkeypatch.setenv("GITHUB_OUTPUT", str(gh_out))
    monkeypatch.setenv("GITHUB_EVENT_PATH", str(event_json))

    # 1. Default advisory mode: emits inline ::warning:: + summary + SARIF and exits 0!
    res_advisory = runner.invoke(
        app,
        [
            "scan",
            str(repo),
            "--github-actions",
            "--cbom-out",
            str(cbom_out),
            "--report-out",
            str(html_out),
            "--sarif-out",
            str(sarif_out),
            "--json-out",
            str(diag_out),
            "--waitlist-url",
            "javascript:alert(1)",  # Must be sanitized back to safe HTTPS default
        ],
    )
    assert res_advisory.exit_code == 0
    assert "::warning file=nginx.conf" in res_advisory.stdout
    assert sarif_out.is_file()
    assert diag_out.is_file()

    md_text = summary_md.read_text(encoding="utf-8")
    assert "ADVISORY WARNINGS (Non-Blocking)" in md_text
    assert "Join the Tier 2 Early-Access & Enterprise Waitlist" in md_text
    assert "javascript:alert(1)" not in md_text

    html_text = html_out.read_text(encoding="utf-8")
    assert "Tier-2 Auto-Fix Ready" in html_text
    assert "javascript:alert(1)" not in html_text
    assert DEFAULT_WAITLIST_URL in html_text

    # 2. label-bypass mode WITHOUT label -> pauses PR with exit code 2
    res_paused = runner.invoke(
        app,
        [
            "scan",
            str(repo),
            "--policy-mode",
            "label-bypass",
            "--cbom-out",
            str(cbom_out),
            "--report-out",
            str(html_out),
        ],
    )
    assert res_paused.exit_code == 2

    # 3. Reviewer adds 'pqc-bypass-approved' label -> passes with exit code 0!
    event_json.write_text(
        json.dumps({"pull_request": {"labels": [{"name": "pqc-bypass-approved"}]}}),
        encoding="utf-8",
    )
    summary_md.write_text("", encoding="utf-8")
    res_bypassed = runner.invoke(
        app,
        [
            "scan",
            str(repo),
            "--github-actions",
            "--policy-mode",
            "label-bypass",
            "--cbom-out",
            str(cbom_out),
            "--report-out",
            str(html_out),
        ],
    )
    assert res_bypassed.exit_code == 0
    assert "BYPASSED VIA PR LABEL" in summary_md.read_text(encoding="utf-8")


def test_offline_ed25519_license_switch_and_url_guard(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch
) -> None:
    assert sanitize_https_url("javascript:evil()") == DEFAULT_WAITLIST_URL
    assert sanitize_https_url("https://qshield.dev/waitlist") == "https://qshield.dev/waitlist"

    priv = Ed25519PrivateKey.generate()
    pub_hex = (
        priv.public_key()
        .public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
        .hex()
    )
    monkeypatch.setenv("QSHIELD_PUBLIC_KEY_HEX", pub_hex)

    token = mint_signed_license_token(
        priv,
        LicenseClaims(
            org="Apex FinTech Corp",
            tier=LicenseTier.TIER1_ENTERPRISE,
            exp=datetime.now(UTC) + timedelta(days=60),
        ),
    )
    claims = verify_license_token(token)
    assert claims.is_paid_tier is True
    assert claims.org == "Apex FinTech Corp"

    with pytest.raises(LicenseVerificationError):
        verify_license_token(token[:-3] + "XYZ")


def test_gha_entrypoint_parses_hyphenated_inputs() -> None:
    args = build_cli_args(
        {
            "INPUT_TARGET": "services/payments",
            "INPUT_POLICY-MODE": "label-bypass",
            "INPUT_BYPASS-LABEL": "sec-approved",
            "INPUT_EXCLUDE-NON-PROD": "true",
            "INPUT_SARIF-OUT": "",
        }
    )
    assert args[:3] == ["scan", "services/payments", "--github-actions"]
    assert "--policy-mode" in args
    assert args[args.index("--policy-mode") + 1] == "label-bypass"
    assert args[args.index("--bypass-label") + 1] == "sec-approved"
    assert "--exclude-non-prod" in args
    assert "--sarif-out" not in args



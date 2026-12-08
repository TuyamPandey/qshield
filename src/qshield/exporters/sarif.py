from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from qshield import __version__
from qshield.compliance.mapper import ScanSummary
from qshield.models.cbom import QuantumReadinessStatus
from qshield.models.findings import FindingSeverity, RawFinding
from qshield.security.sanitizer import assert_payload_is_secret_free

_SARIF_LEVEL_MAP: dict[FindingSeverity, str] = {
    FindingSeverity.CRITICAL: "error",
    FindingSeverity.HIGH: "error",
    FindingSeverity.MEDIUM: "warning",
    FindingSeverity.LOW: "note",
    FindingSeverity.INFO: "note",
}

_SECURITY_SEVERITY_SCORE: dict[FindingSeverity, str] = {
    FindingSeverity.CRITICAL: "9.2",
    FindingSeverity.HIGH: "7.8",
    FindingSeverity.MEDIUM: "5.5",
    FindingSeverity.LOW: "3.0",
    FindingSeverity.INFO: "1.0",
}


def export_sarif_json(
    findings: list[RawFinding],
    output_path: Path | None = None,
) -> str:
    """Export actionable repository findings in OASIS SARIF v2.1.0 format."""
    rules_by_id: dict[str, dict[str, Any]] = {}
    results: list[dict[str, Any]] = []

    for item in findings:
        if item.quantum_status in {
            QuantumReadinessStatus.QUANTUM_SAFE,
            QuantumReadinessStatus.HYBRID_PQC_READY,
        }:
            continue

        if item.rule_id not in rules_by_id:
            short_text = (
                f"Post-Quantum Readiness: {item.algorithm_name} ({item.quantum_status})"
            )
            rules_by_id[item.rule_id] = {
                "id": item.rule_id,
                "name": item.algorithm_name,
                "shortDescription": {"text": short_text},
                "help": {
                    "text": item.remediation_guidance
                    or "Migrate to NIST FIPS 203/204 post-quantum or P-384 interim algorithms."
                },
                "properties": {
                    "tags": ["security", "cryptography", "pqc", "cert-in"],
                    "security-severity": _SECURITY_SEVERITY_SCORE[item.severity],
                },
            }

        msg = (
            f"[{item.cert_in_priority.value}] {item.algorithm_name} is "
            f"{item.quantum_status.value}. {item.remediation_guidance}"
        ).strip()

        results.append(
            {
                "ruleId": item.rule_id,
                "level": _SARIF_LEVEL_MAP[item.severity],
                "message": {"text": msg},
                "locations": [
                    {
                        "physicalLocation": {
                            "artifactLocation": {"uri": item.file_path},
                            "region": {"startLine": item.line_number or 1},
                        }
                    }
                ],
            }
        )

    sarif_doc: dict[str, Any] = {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "QShield-PQC",
                        "version": __version__,
                        "informationUri": "https://cyclonedx.org/capabilities/cbom/",
                        "rules": list(rules_by_id.values()),
                    }
                },
                "results": results,
            }
        ],
    }

    serialized = json.dumps(sarif_doc, indent=2, ensure_ascii=False)
    assert_payload_is_secret_free(serialized)

    if output_path is not None:
        output_path.parent.mkdir(parents=True, exist_ok=True)
        output_path.write_text(serialized + "\n", encoding="utf-8")

    return serialized


def export_diagnostics_json(
    summary: ScanSummary,
    findings: list[RawFinding],
    output_path: Path | None = None,
) -> str:
    """Export fast machine-readable diagnostics for IDE / VS Code integration."""
    payload = {
        "version": __version__,
        "grade": summary.grade,
        "readiness_score": summary.readiness_score,
        "p1_count": summary.p1_count,
        "chrome_2027_blockers": summary.chrome_2027_blockers,
        "findings": [item.model_dump(mode="json") for item in findings],
    }
    serialized = json.dumps(payload, indent=2, ensure_ascii=False)
    assert_payload_is_secret_free(serialized)

    if output_path is not None:
        output_path.parent.mkdir(parents=True, exist_ok=True)
        output_path.write_text(serialized + "\n", encoding="utf-8")

    return serialized

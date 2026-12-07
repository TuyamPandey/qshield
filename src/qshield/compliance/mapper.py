from __future__ import annotations

import hashlib
import re
from dataclasses import dataclass
from typing import Literal

from qshield.models.cbom import (
    AlgorithmProperties,
    CbomComponent,
    CbomDocument,
    CertificateProperties,
    CertInPriority,
    ComponentEvidence,
    CryptoAssetType,
    CryptoProperties,
    EvidenceOccurrence,
    PropertyItem,
    ProtocolProperties,
    QuantumReadinessStatus,
    RelatedCryptoMaterialProperties,
)
from qshield.models.findings import AssetScope, RawFinding

_SLUG_RE = re.compile(r"[^a-z0-9]+")

_ACTIONABLE_STATUSES: frozenset[QuantumReadinessStatus] = frozenset(
    {
        QuantumReadinessStatus.QUANTUM_VULNERABLE,
        QuantumReadinessStatus.DEPRECATED_PQC_DRAFT,
        QuantumReadinessStatus.LEGACY_BROKEN_CLASSICAL,
    }
)

_PRIORITY_RANK: dict[CertInPriority, int] = {
    CertInPriority.P1_IMMEDIATE_PUBLIC: 1,
    CertInPriority.P2_NEAR_TERM_TRUST_ANCHORS: 2,
    CertInPriority.P3_MID_TERM_INTERNAL: 3,
    CertInPriority.P4_LONG_TERM_LOW_RISK: 4,
    CertInPriority.NOT_APPLICABLE: 5,
}


@dataclass(frozen=True)
class ScanSummary:
    readiness_score: int
    grade: str
    total_findings: int
    production_findings: int
    p1_count: int
    p2_count: int
    p3_count: int
    p4_count: int
    chrome_2027_blockers: int
    vulnerable_prod_count: int
    quantum_safe_count: int


def _determine_priority(finding: RawFinding) -> CertInPriority:
    if finding.quantum_status in {
        QuantumReadinessStatus.QUANTUM_SAFE,
        QuantumReadinessStatus.HYBRID_PQC_READY,
    }:
        return CertInPriority.NOT_APPLICABLE

    if finding.scope == AssetScope.NON_PRODUCTION:
        return CertInPriority.P4_LONG_TERM_LOW_RISK

    if (
        finding.chrome_2027_impacted
        or finding.quantum_status == QuantumReadinessStatus.LEGACY_BROKEN_CLASSICAL
        or (finding.is_public_facing_hint and finding.quantum_status in _ACTIONABLE_STATUSES)
    ):
        return CertInPriority.P1_IMMEDIATE_PUBLIC

    if finding.quantum_status in _ACTIONABLE_STATUSES and (
        finding.asset_type
        in {CryptoAssetType.CERTIFICATE, CryptoAssetType.RELATED_CRYPTO_MATERIAL}
        or finding.scope == AssetScope.DEPENDENCY
    ):
        return CertInPriority.P2_NEAR_TERM_TRUST_ANCHORS

    return CertInPriority.P3_MID_TERM_INTERNAL


def enrich_findings(raw_findings: list[RawFinding]) -> list[RawFinding]:
    """Assign CERT-In CIAD-2026-0063 priorities and sort deterministically."""
    enriched = [
        item.model_copy(update={"cert_in_priority": _determine_priority(item)})
        for item in raw_findings
    ]
    enriched.sort(
        key=lambda f: (
            _PRIORITY_RANK[f.cert_in_priority],
            f.file_path,
            f.line_number or 0,
            f.rule_id,
        )
    )
    return enriched


def compute_scan_summary(findings: list[RawFinding]) -> ScanSummary:
    p1 = sum(1 for f in findings if f.cert_in_priority == CertInPriority.P1_IMMEDIATE_PUBLIC)
    p2 = sum(
        1 for f in findings if f.cert_in_priority == CertInPriority.P2_NEAR_TERM_TRUST_ANCHORS
    )
    p3 = sum(1 for f in findings if f.cert_in_priority == CertInPriority.P3_MID_TERM_INTERNAL)
    p4 = sum(1 for f in findings if f.cert_in_priority == CertInPriority.P4_LONG_TERM_LOW_RISK)

    prod_items = [f for f in findings if f.scope != AssetScope.NON_PRODUCTION]
    chrome_blockers = sum(1 for f in prod_items if f.chrome_2027_impacted)
    vuln_prod = sum(1 for f in prod_items if f.quantum_status in _ACTIONABLE_STATUSES)
    q_safe = sum(
        1
        for f in findings
        if f.quantum_status
        in {QuantumReadinessStatus.QUANTUM_SAFE, QuantumReadinessStatus.HYBRID_PQC_READY}
    )

    p3_actionable = sum(
        1
        for f in prod_items
        if f.cert_in_priority == CertInPriority.P3_MID_TERM_INTERNAL
        and f.quantum_status in _ACTIONABLE_STATUSES
    )
    p3_interim = sum(
        1
        for f in prod_items
        if f.cert_in_priority == CertInPriority.P3_MID_TERM_INTERNAL
        and f.quantum_status == QuantumReadinessStatus.INTERIM_CLASSICAL
    )

    penalty = (p1 * 20) + (p2 * 10) + (p3_actionable * 5) + (p3_interim * 1)
    score = max(0, min(100, 100 - penalty))

    if score >= 90 and p1 == 0:
        grade = "A"
    elif score >= 75 and p1 == 0:
        grade = "B"
    elif score >= 60:
        grade = "C"
    elif score >= 40:
        grade = "D"
    else:
        grade = "F"

    return ScanSummary(
        readiness_score=score,
        grade=grade,
        total_findings=len(findings),
        production_findings=len(prod_items),
        p1_count=p1,
        p2_count=p2,
        p3_count=p3,
        p4_count=p4,
        chrome_2027_blockers=chrome_blockers,
        vulnerable_prod_count=vuln_prod,
        quantum_safe_count=q_safe,
    )


def _make_bom_ref(asset_type: CryptoAssetType, key_text: str) -> str:
    slug = _SLUG_RE.sub("-", key_text.lower()).strip("-")[:40] or "asset"
    digest = hashlib.sha256(key_text.encode("utf-8")).hexdigest()[:8]
    return f"crypto/{asset_type.value}/{slug}-{digest}"


def _build_crypto_properties(first: RawFinding) -> CryptoProperties:
    if first.asset_type == CryptoAssetType.ALGORITHM:
        return CryptoProperties(
            asset_type=CryptoAssetType.ALGORITHM,
            algorithm_properties=AlgorithmProperties(
                primitive=first.primitive,
                parameter_set_identifier=first.parameter_set,
                curve=first.curve,
                mode=first.mode,
                classical_security_level=first.classical_security_level,
                nist_quantum_security_level=first.nist_quantum_level,
            ),
            oid=first.oid,
        )

    if first.asset_type == CryptoAssetType.CERTIFICATE:
        ext = first.file_path.rsplit(".", 1)[-1].lower() if "." in first.file_path else "pem"
        return CryptoProperties(
            asset_type=CryptoAssetType.CERTIFICATE,
            certificate_properties=CertificateProperties(
                subject_name=first.cert_subject,
                issuer_name=first.cert_issuer,
                not_valid_before=first.cert_not_before,
                not_valid_after=first.cert_not_after,
                certificate_format="X.509",
                certificate_extension=ext[:12],
            ),
            oid=first.oid,
        )

    if first.asset_type == CryptoAssetType.PROTOCOL:
        proto_type: Literal["tls", "other"] = (
            "tls" if "tls" in first.algorithm_name.lower() else "other"
        )
        version: str | None = None
        if "1.3" in first.algorithm_name:
            version = "1.3"
        elif "1.2" in first.algorithm_name:
            version = "1.2"
        elif "1.0" in first.algorithm_name or "1.1" in first.algorithm_name:
            version = "1.0-1.1"
        return CryptoProperties(
            asset_type=CryptoAssetType.PROTOCOL,
            protocol_properties=ProtocolProperties(type=proto_type, version=version),
        )

    mat_type: Literal["private-key", "other"] = (
        "private-key" if "PRIVKEY" in first.rule_id else "other"
    )
    return CryptoProperties(
        asset_type=CryptoAssetType.RELATED_CRYPTO_MATERIAL,
        related_crypto_material_properties=RelatedCryptoMaterialProperties(
            type=mat_type,
            size=first.key_size,
            format="PEM" if mat_type == "private-key" else "Archive",
        ),
    )


def build_cbom_document(findings: list[RawFinding]) -> CbomDocument:
    """Group enriched findings into deduplicated CycloneDX 1.6 CBOM components."""
    grouped: dict[str, list[RawFinding]] = {}
    for item in findings:
        if item.asset_type == CryptoAssetType.ALGORITHM:
            group_key = (
                f"{item.rule_id}:{item.algorithm_name}:{item.scope.value}"
                f":{item.cert_in_priority.value}"
            )
        else:
            group_key = (
                f"{item.rule_id}:{item.file_path}:{item.symbol or ''}:{item.algorithm_name}"
            )
        grouped.setdefault(group_key, []).append(item)

    components: list[CbomComponent] = []
    for group_key, items in grouped.items():
        first = items[0]
        occurrences = [
            EvidenceOccurrence(
                location=occ.file_path,
                line=occ.line_number,
                symbol=occ.symbol,
            )
            for occ in items
        ]
        props = [
            PropertyItem(name="qshield:ruleId", value=first.rule_id),
            PropertyItem(name="qshield:quantumStatus", value=first.quantum_status.value),
            PropertyItem(name="qshield:certInPriority", value=first.cert_in_priority.value),
            PropertyItem(name="qshield:severity", value=first.severity.value),
            PropertyItem(name="qshield:scope", value=first.scope.value),
            PropertyItem(
                name="qshield:chrome2027Impacted",
                value="true" if any(x.chrome_2027_impacted for x in items) else "false",
            ),
        ]
        if first.nist_deprecation_year is not None:
            props.append(
                PropertyItem(
                    name="qshield:nistDeprecationYear",
                    value=str(first.nist_deprecation_year),
                )
            )
        if first.remediation_guidance:
            props.append(
                PropertyItem(name="qshield:remediation", value=first.remediation_guidance)
            )

        comp_name = (
            first.cert_subject
            if first.asset_type == CryptoAssetType.CERTIFICATE and first.cert_subject
            else first.algorithm_name
        )
        components.append(
            CbomComponent(
                bom_ref=_make_bom_ref(first.asset_type, group_key),
                name=comp_name,
                crypto_properties=_build_crypto_properties(first),
                evidence=ComponentEvidence(occurrences=occurrences),
                properties=props,
            )
        )

    return CbomDocument(components=components)



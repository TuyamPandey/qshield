from __future__ import annotations

import re
from pathlib import Path

from qshield.models.cbom import (
    AlgorithmPrimitive,
    CryptoAssetType,
    QuantumReadinessStatus,
)
from qshield.models.findings import AssetScope, FindingSeverity, RawFinding

_COMMENT_RE = re.compile(r"#[^\r\n]*")
_NGINX_STATEMENT_RE = re.compile(r"[^;{}]+;")

_LEGACY_TLS_TOKENS: frozenset[str] = frozenset({"SSLV2", "SSLV3", "TLSV1", "TLSV1.1"})
_WEAK_ECDH_CURVES: frozenset[str] = frozenset(
    {
        "PRIME256V1",
        "SECP256R1",
        "SECP256K1",
        "SECP224R1",
        "SECP192R1",
        "X25519",
    }
)

_DOCKER_FROM_RE = re.compile(
    r"^\s*FROM\s+(?:--platform=\S+\s+)?(?P<image>[^\s#]+)",
    re.IGNORECASE,
)
_LEGACY_BASE_IMAGE_RE = re.compile(
    r"(?:ubuntu:(?:14|16|18|20)\.04"
    r"|debian:(?:jessie|stretch|buster|bullseye|[7-9]|10|11)\b"
    r"|alpine:3\.(?:[0-9]|1[0-8])\b"
    r"|centos:[678]\b"
    r"|python:3\.(?:[6-9]|10|11)-(?:slim-)?(?:stretch|buster|bullseye))",
    re.IGNORECASE,
)
_LEGACY_OPENSSL_PKG_RE = re.compile(
    r"(?:openssl\s*[=-]\s*1\.[01]|libssl1\.[01]|openssl11)",
    re.IGNORECASE,
)


def _strip_comments_preserve_lines(raw_text: str) -> str:
    return _COMMENT_RE.sub("", raw_text)


def scan_nginx_config(
    file_path: Path,
    relative_posix_path: str,
    scope: AssetScope = AssetScope.PRODUCTION,
) -> list[RawFinding]:
    """Scan Nginx configuration files for legacy TLS versions and quantum-vulnerable curves."""
    try:
        raw_text = file_path.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return []

    cleaned = _strip_comments_preserve_lines(raw_text)
    findings: list[RawFinding] = []

    for match in _NGINX_STATEMENT_RE.finditer(cleaned):
        raw_stmt = match.group(0)
        stripped_stmt = raw_stmt.lstrip()
        parts = stripped_stmt[:-1].split(None, 1)
        if len(parts) < 2:
            continue

        kw = parts[0].lower()
        if kw not in {"ssl_protocols", "ssl_ecdh_curve"}:
            continue

        val_raw = " ".join(parts[1].split())
        kw_offset = match.start() + (len(raw_stmt) - len(stripped_stmt))
        line_no = cleaned[:kw_offset].count("\n") + 1
        snippet = f"{kw} {val_raw};"[:120]

        if kw == "ssl_protocols":
            tokens = {tok.upper() for tok in val_raw.split() if tok.strip()}
            legacy_hits = sorted(tokens & _LEGACY_TLS_TOKENS)
            if legacy_hits:
                findings.append(
                    RawFinding(
                        rule_id="QS-NGINX-LEGACY-TLS",
                        algorithm_name=f"Legacy-TLS ({', '.join(legacy_hits)})",
                        asset_type=CryptoAssetType.ALGORITHM,
                        primitive=AlgorithmPrimitive.KEY_AGREE,
                        quantum_status=QuantumReadinessStatus.LEGACY_BROKEN_CLASSICAL,
                        severity=FindingSeverity.CRITICAL,
                        scope=scope,
                        file_path=relative_posix_path,
                        line_number=line_no,
                        symbol="ssl_protocols",
                        sanitized_snippet=snippet,
                        is_public_facing_hint=True,
                        nist_deprecation_year=2020,
                        remediation_guidance=(
                            "Disable SSLv2/SSLv3/TLSv1/TLSv1.1 immediately; enforce TLSv1.3 "
                            "with hybrid PQC key agreement (X25519MLKEM768)."
                        ),
                    )
                )
            elif "TLSV1.3" not in tokens:
                findings.append(
                    RawFinding(
                        rule_id="QS-NGINX-NO-TLS13",
                        algorithm_name="TLS-1.2-Classical-Only",
                        asset_type=CryptoAssetType.ALGORITHM,
                        primitive=AlgorithmPrimitive.KEY_AGREE,
                        quantum_status=QuantumReadinessStatus.QUANTUM_VULNERABLE,
                        severity=FindingSeverity.HIGH,
                        scope=scope,
                        file_path=relative_posix_path,
                        line_number=line_no,
                        symbol="ssl_protocols",
                        sanitized_snippet=snippet,
                        is_public_facing_hint=True,
                        nist_deprecation_year=2030,
                        remediation_guidance=(
                            "Enable TLSv1.3 in ssl_protocols (mandatory prerequisite for "
                            "ML-KEM / X25519MLKEM768 hybrid post-quantum key exchange)."
                        ),
                    )
                )

        elif kw == "ssl_ecdh_curve":
            curves = [c.strip().upper() for c in re.split(r"[:\s]+", val_raw) if c.strip()]
            has_hybrid_mlkem = any("MLKEM" in c or "ML-KEM" in c for c in curves)
            weak_hits = [c for c in curves if c in _WEAK_ECDH_CURVES]

            if has_hybrid_mlkem and not weak_hits:
                findings.append(
                    RawFinding(
                        rule_id="QS-NGINX-HYBRID-PQC",
                        algorithm_name="X25519MLKEM768-Hybrid-TLS",
                        asset_type=CryptoAssetType.ALGORITHM,
                        primitive=AlgorithmPrimitive.KEM,
                        quantum_status=QuantumReadinessStatus.HYBRID_PQC_READY,
                        severity=FindingSeverity.INFO,
                        scope=scope,
                        file_path=relative_posix_path,
                        line_number=line_no,
                        symbol="ssl_ecdh_curve",
                        sanitized_snippet=snippet,
                        is_public_facing_hint=True,
                        remediation_guidance="Hybrid post-quantum TLS key exchange verified.",
                    )
                )
            elif weak_hits:
                findings.append(
                    RawFinding(
                        rule_id="QS-NGINX-WEAK-CURVE",
                        algorithm_name=f"ECDH-{weak_hits[0]}",
                        asset_type=CryptoAssetType.ALGORITHM,
                        primitive=AlgorithmPrimitive.KEY_AGREE,
                        curve=weak_hits[0].lower(),
                        quantum_status=QuantumReadinessStatus.QUANTUM_VULNERABLE,
                        severity=FindingSeverity.HIGH,
                        scope=scope,
                        file_path=relative_posix_path,
                        line_number=line_no,
                        symbol="ssl_ecdh_curve",
                        sanitized_snippet=snippet,
                        is_public_facing_hint=True,
                        nist_deprecation_year=2030,
                        remediation_guidance=(
                            "Replace prime256v1/X25519 with hybrid post-quantum key exchange: "
                            "ssl_ecdh_curve X25519MLKEM768:secp384r1;"
                        ),
                    )
                )

    return findings


def scan_dockerfile(
    file_path: Path,
    relative_posix_path: str,
    scope: AssetScope = AssetScope.PRODUCTION,
) -> list[RawFinding]:
    """Inspect Dockerfiles for legacy OS/OpenSSL baselines incapable of hybrid PQC."""
    try:
        lines = file_path.read_text(encoding="utf-8", errors="replace").splitlines()
    except OSError:
        return []

    findings: list[RawFinding] = []
    for idx, raw_line in enumerate(lines, start=1):
        stripped = _COMMENT_RE.sub("", raw_line).strip()
        if not stripped:
            continue

        from_match = _DOCKER_FROM_RE.match(stripped)
        if from_match:
            image = from_match.group("image")
            if _LEGACY_BASE_IMAGE_RE.search(image):
                findings.append(
                    RawFinding(
                        rule_id="QS-DOCKER-LEGACY-BASE",
                        algorithm_name="Legacy-Container-Crypto-Baseline",
                        asset_type=CryptoAssetType.RELATED_CRYPTO_MATERIAL,
                        primitive=AlgorithmPrimitive.UNKNOWN,
                        quantum_status=QuantumReadinessStatus.QUANTUM_VULNERABLE,
                        severity=FindingSeverity.MEDIUM,
                        scope=scope,
                        file_path=relative_posix_path,
                        line_number=idx,
                        symbol=f"FROM {image[:60]}",
                        sanitized_snippet=stripped[:120],
                        nist_deprecation_year=2030,
                        remediation_guidance=(
                            "Upgrade base image to a modern distro shipping OpenSSL 3.5+ "
                            "(or OpenSSL 3.2+ with PQC provider support)."
                        ),
                    )
                )
            continue

        if _LEGACY_OPENSSL_PKG_RE.search(stripped):
            findings.append(
                RawFinding(
                    rule_id="QS-DOCKER-LEGACY-OPENSSL",
                    algorithm_name="OpenSSL-1.x-Legacy",
                    asset_type=CryptoAssetType.RELATED_CRYPTO_MATERIAL,
                    primitive=AlgorithmPrimitive.UNKNOWN,
                    quantum_status=QuantumReadinessStatus.LEGACY_BROKEN_CLASSICAL,
                    severity=FindingSeverity.HIGH,
                    scope=scope,
                    file_path=relative_posix_path,
                    line_number=idx,
                    symbol="openssl-1.x",
                    sanitized_snippet=stripped[:120],
                    nist_deprecation_year=2023,
                    remediation_guidance=(
                        "OpenSSL 1.0/1.1 is EOL and lacks ML-KEM/ML-DSA support; "
                        "upgrade to OpenSSL 3.5+."
                    ),
                )
            )

    return findings



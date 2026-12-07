from __future__ import annotations

import re
from pathlib import Path

from qshield.models.cbom import (
    AlgorithmPrimitive,
    CryptoAssetType,
    QuantumReadinessStatus,
)
from qshield.models.findings import AssetScope, FindingSeverity, RawFinding
from qshield.security.sanitizer import sanitize_snippet

_LEGACY_DISTRO_RE = re.compile(
    r"(?i)^FROM\s+(?:[\w./-]+/)?(?:"
    r"ubuntu:(?:18\.04|20\.04|22\.04|focal|jammy)"
    r"|debian:(?:stretch|buster|bullseye|10|11)"
    r"|alpine:(?:3\.1[0-9]|3\.20)"
    r"|python:3\.(?:8|9|10|11)(?:-[a-z0-9]+)*"
    r")\b"
)


def scan_nginx_config(
    file_path: Path,
    relative_posix_path: str,
    scope: AssetScope = AssetScope.PRODUCTION,
) -> list[RawFinding]:
    lines = file_path.read_text(encoding="utf-8", errors="replace").splitlines()
    findings: list[RawFinding] = []

    for idx, raw_line in enumerate(lines, start=1):
        code = raw_line.split("#", 1)[0].strip()
        if not code:
            continue
        lower = code.lower()

        if lower.startswith("ssl_protocols"):
            if any(tok in lower for tok in ("sslv2", "sslv3", "tlsv1 ", "tlsv1;", "tlsv1.1")):
                findings.append(
                    RawFinding(
                        rule_id="QS-NGINX-LEGACY-TLS",
                        algorithm_name="Nginx-Legacy-TLS-1.0/1.1",
                        asset_type=CryptoAssetType.PROTOCOL,
                        primitive=AlgorithmPrimitive.KEY_AGREE,
                        quantum_status=QuantumReadinessStatus.LEGACY_BROKEN_CLASSICAL,
                        severity=FindingSeverity.CRITICAL,
                        scope=scope,
                        file_path=relative_posix_path,
                        line_number=idx,
                        symbol="ssl_protocols",
                        sanitized_snippet=sanitize_snippet(code),
                        is_public_facing_hint=True,
                        nist_deprecation_year=2020,
                        remediation_guidance="Disable TLSv1/1.1; enforce `ssl_protocols TLSv1.3;`.",
                    )
                )
            elif "tlsv1.3" not in lower:
                findings.append(
                    RawFinding(
                        rule_id="QS-NGINX-NO-TLS13",
                        algorithm_name="Nginx-TLS-1.2-Only",
                        asset_type=CryptoAssetType.PROTOCOL,
                        primitive=AlgorithmPrimitive.KEY_AGREE,
                        quantum_status=QuantumReadinessStatus.QUANTUM_VULNERABLE,
                        severity=FindingSeverity.HIGH,
                        scope=scope,
                        file_path=relative_posix_path,
                        line_number=idx,
                        symbol="ssl_protocols",
                        sanitized_snippet=sanitize_snippet(code),
                        is_public_facing_hint=True,
                        nist_deprecation_year=2030,
                        remediation_guidance=(
                            "Enable TLSv1.3; hybrid X25519MLKEM768 requires TLS 1.3."
                        ),
                    )
                )

        elif lower.startswith("ssl_ecdh_curve"):
            has_hybrid = "mlkem" in lower
            has_p384 = "secp384r1" in lower
            if has_hybrid:
                findings.append(
                    RawFinding(
                        rule_id="QS-NGINX-HYBRID-KEM",
                        algorithm_name="X25519MLKEM768",
                        asset_type=CryptoAssetType.ALGORITHM,
                        primitive=AlgorithmPrimitive.KEM,
                        quantum_status=QuantumReadinessStatus.HYBRID_PQC_READY,
                        severity=FindingSeverity.INFO,
                        nist_quantum_level=3,
                        scope=scope,
                        file_path=relative_posix_path,
                        line_number=idx,
                        symbol="ssl_ecdh_curve",
                        sanitized_snippet=sanitize_snippet(code),
                        is_public_facing_hint=True,
                        remediation_guidance="Compliant hybrid post-quantum Nginx ECDH config.",
                    )
                )
            elif not has_p384 or "prime256v1" in lower or "secp256r1" in lower:
                findings.append(
                    RawFinding(
                        rule_id="QS-NGINX-WEAK-CURVE",
                        algorithm_name="Nginx-ECDH-P256/X25519",
                        asset_type=CryptoAssetType.ALGORITHM,
                        primitive=AlgorithmPrimitive.KEY_AGREE,
                        quantum_status=QuantumReadinessStatus.QUANTUM_VULNERABLE,
                        severity=FindingSeverity.HIGH,
                        scope=scope,
                        file_path=relative_posix_path,
                        line_number=idx,
                        symbol="ssl_ecdh_curve",
                        sanitized_snippet=sanitize_snippet(code),
                        is_public_facing_hint=True,
                        nist_deprecation_year=2030,
                        remediation_guidance=(
                            "Set `ssl_ecdh_curve X25519MLKEM768:secp384r1;` on OpenSSL 3.5+."
                        ),
                    )
                )

        elif lower.startswith("ssl_ciphers") and any(
            bad in lower for bad in ("rc4", "3des", "md5", "null", "export", "des-cbc")
        ):
            findings.append(
                RawFinding(
                    rule_id="QS-NGINX-BROKEN-CIPHER",
                    algorithm_name="Nginx-Weak-Cipher-Suite",
                    asset_type=CryptoAssetType.ALGORITHM,
                    primitive=AlgorithmPrimitive.BLOCK_CIPHER,
                    quantum_status=QuantumReadinessStatus.LEGACY_BROKEN_CLASSICAL,
                    severity=FindingSeverity.CRITICAL,
                    scope=scope,
                    file_path=relative_posix_path,
                    line_number=idx,
                    symbol="ssl_ciphers",
                    sanitized_snippet=sanitize_snippet(code),
                    is_public_facing_hint=True,
                    remediation_guidance="Restrict ciphers to AES-256-GCM and ChaCha20-Poly1305.",
                )
            )

    return findings


def scan_dockerfile(
    file_path: Path,
    relative_posix_path: str,
    scope: AssetScope = AssetScope.PRODUCTION,
) -> list[RawFinding]:
    lines = file_path.read_text(encoding="utf-8", errors="replace").splitlines()
    findings: list[RawFinding] = []

    for idx, raw_line in enumerate(lines, start=1):
        code = raw_line.split("#", 1)[0].strip()
        if _LEGACY_DISTRO_RE.match(code):
            findings.append(
                RawFinding(
                    rule_id="QS-DOCKER-PRE-OPENSSL35",
                    algorithm_name="Container-Base-Pre-OpenSSL-3.5",
                    asset_type=CryptoAssetType.PROTOCOL,
                    primitive=AlgorithmPrimitive.UNKNOWN,
                    quantum_status=QuantumReadinessStatus.QUANTUM_VULNERABLE,
                    severity=FindingSeverity.MEDIUM,
                    scope=scope,
                    file_path=relative_posix_path,
                    line_number=idx,
                    symbol="FROM",
                    sanitized_snippet=sanitize_snippet(code),
                    remediation_guidance=(
                        "Legacy base image ships OpenSSL < 3.5 without native ML-KEM/ML-DSA; "
                        "upgrade base image to OpenSSL 3.5+ capable OS."
                    ),
                )
            )

    return findings



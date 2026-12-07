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

_REQ_LINE_RE = re.compile(r"^\s*([A-Za-z0-9_.-]+)\s*(?:==|>=|~=)\s*([0-9]+(?:\.[0-9]+)*)")

_DEPRECATED_CRYPTO_PACKAGES: dict[str, tuple[str, FindingSeverity, str]] = {
    "pycrypto": (
        "QS-DEP-PYCRYPTO",
        FindingSeverity.CRITICAL,
        "Unmaintained package with known CVEs and zero PQC path; migrate to `cryptography`.",
    ),
    "python-jose": (
        "QS-DEP-PYTHON-JOSE",
        FindingSeverity.HIGH,
        "Legacy JWT package lacking PQC agility; migrate to `PyJWT` or `joserfc`.",
    ),
    "ecdsa": (
        "QS-DEP-PURE-ECDSA",
        FindingSeverity.HIGH,
        "Pure-Python classical ECC vulnerable to timing attacks and Shor's algorithm.",
    ),
}


def scan_dependency_lockfile(
    file_path: Path,
    relative_posix_path: str,
) -> list[RawFinding]:
    lines = file_path.read_text(encoding="utf-8", errors="replace").splitlines()
    findings: list[RawFinding] = []

    for idx, raw_line in enumerate(lines, start=1):
        code = raw_line.split("#", 1)[0].strip()
        if not code:
            continue

        match = _REQ_LINE_RE.match(code)
        if not match:
            continue

        pkg_name = match.group(1).lower().replace("_", "-")
        version_str = match.group(2)
        major_ver = int(version_str.split(".")[0])

        if pkg_name in _DEPRECATED_CRYPTO_PACKAGES:
            rule_id, sev, guidance = _DEPRECATED_CRYPTO_PACKAGES[pkg_name]
            findings.append(
                RawFinding(
                    rule_id=rule_id,
                    algorithm_name=f"Package:{pkg_name}=={version_str}",
                    asset_type=CryptoAssetType.ALGORITHM,
                    primitive=AlgorithmPrimitive.UNKNOWN,
                    quantum_status=QuantumReadinessStatus.LEGACY_BROKEN_CLASSICAL,
                    severity=sev,
                    scope=AssetScope.DEPENDENCY,
                    file_path=relative_posix_path,
                    line_number=idx,
                    symbol=pkg_name,
                    sanitized_snippet=sanitize_snippet(code),
                    remediation_guidance=guidance,
                )
            )
        elif pkg_name == "cryptography" and major_ver < 43:
            findings.append(
                RawFinding(
                    rule_id="QS-DEP-OLD-CRYPTOGRAPHY",
                    algorithm_name=f"Package:cryptography=={version_str}",
                    asset_type=CryptoAssetType.ALGORITHM,
                    primitive=AlgorithmPrimitive.UNKNOWN,
                    quantum_status=QuantumReadinessStatus.QUANTUM_VULNERABLE,
                    severity=FindingSeverity.MEDIUM,
                    scope=AssetScope.DEPENDENCY,
                    file_path=relative_posix_path,
                    line_number=idx,
                    symbol="cryptography",
                    sanitized_snippet=sanitize_snippet(code),
                    remediation_guidance=(
                        "Upgrade `cryptography` to latest OpenSSL 3.5+ backed wheel for PQC."
                    ),
                )
            )

    return findings



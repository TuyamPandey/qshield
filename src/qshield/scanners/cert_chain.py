from __future__ import annotations

import re
import socket
import ssl
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import (
    dsa,
    ec,
    ed448,
    ed25519,
    rsa,
    x448,
    x25519,
)

from qshield.models.cbom import (
    AlgorithmPrimitive,
    CryptoAssetType,
    QuantumReadinessStatus,
)
from qshield.models.findings import AssetScope, FindingSeverity, RawFinding
from qshield.rules.crypto_signatures import CURVE_SYMBOL_RULES, classify_rsa_key_size

_PEM_CERT_RE = re.compile(
    rb"-----BEGIN CERTIFICATE-----.*?-----END CERTIFICATE-----",
    re.DOTALL,
)
_PEM_PRIVKEY_RE = re.compile(
    rb"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----.*?-----END [A-Z0-9 ]*PRIVATE KEY-----",
    re.DOTALL,
)


def _classify_public_key(
    pub_key: object,
) -> tuple[str, str | None, int | None, QuantumReadinessStatus, FindingSeverity, str]:
    if isinstance(pub_key, rsa.RSAPublicKey):
        rule = classify_rsa_key_size(pub_key.key_size)
        return (
            rule.algorithm_name,
            None,
            pub_key.key_size,
            rule.quantum_status,
            rule.severity,
            rule.remediation,
        )
    if isinstance(pub_key, ec.EllipticCurvePublicKey):
        curve_upper = pub_key.curve.name.upper()
        ec_rule = CURVE_SYMBOL_RULES.get(curve_upper)
        if ec_rule is not None:
            return (
                ec_rule.algorithm_name,
                ec_rule.curve,
                pub_key.key_size,
                ec_rule.quantum_status,
                ec_rule.severity,
                ec_rule.remediation,
            )
        return (
            f"ECC-{pub_key.curve.name}",
            pub_key.curve.name,
            pub_key.key_size,
            QuantumReadinessStatus.QUANTUM_VULNERABLE,
            FindingSeverity.HIGH,
            "Migrate elliptic curve certificate/key to P-384 or ML-DSA.",
        )
    if isinstance(pub_key, (ed25519.Ed25519PublicKey, x25519.X25519PublicKey)):
        return (
            "Ed25519/X25519",
            "curve25519",
            256,
            QuantumReadinessStatus.QUANTUM_VULNERABLE,
            FindingSeverity.HIGH,
            "Migrate standalone 25519 key to ML-DSA-65 or hybrid X25519MLKEM768.",
        )
    if isinstance(pub_key, (ed448.Ed448PublicKey, x448.X448PublicKey)):
        return (
            "Ed448/X448",
            "curve448",
            448,
            QuantumReadinessStatus.INTERIM_CLASSICAL,
            FindingSeverity.LOW,
            "High-security classical curve; transition to PQC before 2035.",
        )
    if isinstance(pub_key, dsa.DSAPublicKey):
        return (
            f"DSA-{pub_key.key_size}",
            None,
            pub_key.key_size,
            QuantumReadinessStatus.LEGACY_BROKEN_CLASSICAL,
            FindingSeverity.CRITICAL,
            "DSA certificates/keys are disallowed; replace immediately.",
        )
    return (
        "Unknown-Asymmetric-Key",
        None,
        None,
        QuantumReadinessStatus.QUANTUM_VULNERABLE,
        FindingSeverity.MEDIUM,
        "Verify post-quantum readiness of custom certificate public key.",
    )


def _inspect_x509_obj(
    cert: x509.Certificate,
    location: str,
    chain_index: int,
    scope: AssetScope,
) -> RawFinding:
    algo_name, curve, key_bits, q_status, sev, guidance = _classify_public_key(
        cert.public_key()
    )
    subject_str = cert.subject.rfc4514_string()
    issuer_str = cert.issuer.rfc4514_string()
    is_self_signed = subject_str == issuer_str
    is_ca_entry = chain_index >= 1 or is_self_signed

    is_p256 = curve == "secp256r1"
    chrome_impact = is_ca_entry and is_p256
    if chrome_impact:
        sev = FindingSeverity.CRITICAL
        guidance = (
            "CHROME MARCH 15, 2027 CA DISTRUST + CERT-In P1: CA certificate uses "
            "ECDSA P-256. Re-issue chain under a P-384, RSA-3072+, or PQC CA."
        )

    role_label = "CA-Chain" if is_ca_entry else "Leaf"
    sunset_year = (
        2030 if q_status == QuantumReadinessStatus.QUANTUM_VULNERABLE else 2035
    )
    return RawFinding(
        rule_id="QS-CERT-CA-P256" if chrome_impact else f"QS-CERT-{role_label.upper()}",
        algorithm_name=algo_name,
        asset_type=CryptoAssetType.CERTIFICATE,
        primitive=AlgorithmPrimitive.SIGNATURE,
        oid=cert.signature_algorithm_oid.dotted_string,
        curve=curve,
        key_size=key_bits,
        quantum_status=q_status,
        severity=sev,
        scope=scope,
        file_path=location,
        symbol=f"X509[{chain_index}]:{role_label}",
        sanitized_snippet=f"X.509 {role_label} ({algo_name}) Subject={subject_str[:80]}",
        is_public_facing_hint=True,
        cert_chain_position=chain_index,
        cert_subject=subject_str,
        cert_issuer=issuer_str,
        cert_not_before=cert.not_valid_before_utc.strftime("%Y-%m-%dT%H:%M:%SZ"),
        cert_not_after=cert.not_valid_after_utc.strftime("%Y-%m-%dT%H:%M:%SZ"),
        chrome_2027_impacted=chrome_impact,
        nist_deprecation_year=sunset_year,
        remediation_guidance=guidance,
    )


def scan_certificate_or_key_file(
    file_path: Path,
    relative_posix_path: str,
    scope: AssetScope = AssetScope.PRODUCTION,
) -> list[RawFinding]:
    """Extract metadata from PEM bundles, binary DER certs, and private keys safely."""
    raw_bytes = file_path.read_bytes()
    findings: list[RawFinding] = []

    pem_certs = _PEM_CERT_RE.findall(raw_bytes)
    for idx, pem_block in enumerate(pem_certs):
        try:
            cert = x509.load_pem_x509_certificate(pem_block)
            findings.append(_inspect_x509_obj(cert, relative_posix_path, idx, scope))
        except ValueError:
            continue

    # Check private key blocks: extract metadata ONLY in RAM, discard raw bytes
    pem_keys = _PEM_PRIVKEY_RE.findall(raw_bytes)
    for key_block in pem_keys:
        try:
            priv_obj = serialization.load_pem_private_key(key_block, password=None)
            pub_obj = priv_obj.public_key()
            del priv_obj
            algo_name, curve, key_bits, q_status, sev, guidance = _classify_public_key(pub_obj)
            findings.append(
                RawFinding(
                    rule_id="QS-PRIVKEY-METADATA",
                    algorithm_name=algo_name,
                    asset_type=CryptoAssetType.RELATED_CRYPTO_MATERIAL,
                    primitive=AlgorithmPrimitive.SIGNATURE,
                    curve=curve,
                    key_size=key_bits,
                    quantum_status=q_status,
                    severity=sev,
                    scope=scope,
                    file_path=relative_posix_path,
                    symbol="PrivateKeyMetadata",
                    sanitized_snippet="[METADATA ONLY - PRIVATE KEY BYTES DISCARDED]",
                    nist_deprecation_year=2030,
                    remediation_guidance=guidance,
                )
            )
        except TypeError:
            # Password-encrypted private key
            findings.append(
                RawFinding(
                    rule_id="QS-PRIVKEY-ENCRYPTED",
                    algorithm_name="Encrypted-Private-Key",
                    asset_type=CryptoAssetType.RELATED_CRYPTO_MATERIAL,
                    primitive=AlgorithmPrimitive.UNKNOWN,
                    quantum_status=QuantumReadinessStatus.INTERIM_CLASSICAL,
                    severity=FindingSeverity.INFO,
                    scope=scope,
                    file_path=relative_posix_path,
                    symbol="EncryptedPrivateKey",
                    sanitized_snippet="[ENCRYPTED PRIVATE KEY - METADATA LOCKED]",
                    remediation_guidance="Verify underlying key size/curve during rotation.",
                )
            )
        except ValueError:
            continue

    # Binary DER fallback when no PEM markers exist
    if not pem_certs and not pem_keys and b"-----BEGIN" not in raw_bytes:
        try:
            der_cert = x509.load_der_x509_certificate(raw_bytes)
            findings.append(_inspect_x509_obj(der_cert, relative_posix_path, 0, scope))
        except ValueError:
            return findings

    return findings


def scan_encrypted_keystore_stub(
    relative_posix_path: str,
    scope: AssetScope = AssetScope.PRODUCTION,
) -> RawFinding:
    return RawFinding(
        rule_id="QS-KEYSTORE-OPAQUE",
        algorithm_name="Encrypted-Keystore-Archive",
        asset_type=CryptoAssetType.RELATED_CRYPTO_MATERIAL,
        primitive=AlgorithmPrimitive.UNKNOWN,
        quantum_status=QuantumReadinessStatus.QUANTUM_VULNERABLE,
        severity=FindingSeverity.MEDIUM,
        scope=scope,
        file_path=relative_posix_path,
        symbol="PKCS12/JKS-Keystore",
        sanitized_snippet="[OPAQUE BINARY KEYSTORE - CREDENTIALED AUDIT REQUIRED]",
        remediation_guidance="Inspect PKCS#12/JKS certificates for P-256 and RSA-2048 keys.",
    )


def inspect_live_tls_endpoint(host: str, port: int = 443, timeout: float = 5.0) -> list[RawFinding]:
    """Probe a live TLS endpoint for protocol version and leaf certificate readiness."""
    findings: list[RawFinding] = []
    ctx = ssl.create_default_context()
    location = f"tls://{host}:{port}"

    with (
        socket.create_connection((host, port), timeout=timeout) as tcp_sock,
        ctx.wrap_socket(tcp_sock, server_hostname=host) as tls_sock,
    ):
        tls_ver = tls_sock.version() or "unknown"
        der_bytes = tls_sock.getpeercert(binary_form=True)

        is_tls13 = tls_ver == "TLSv1.3"
        findings.append(
            RawFinding(
                rule_id="QS-LIVE-TLS-PROTO",
                algorithm_name=tls_ver,
                asset_type=CryptoAssetType.PROTOCOL,
                primitive=AlgorithmPrimitive.KEY_AGREE,
                quantum_status=(
                    QuantumReadinessStatus.INTERIM_CLASSICAL
                    if is_tls13
                    else QuantumReadinessStatus.QUANTUM_VULNERABLE
                ),
                severity=FindingSeverity.INFO if is_tls13 else FindingSeverity.HIGH,
                file_path=location,
                symbol="NegotiatedTLS",
                sanitized_snippet=f"Negotiated protocol: {tls_ver}",
                is_public_facing_hint=True,
                remediation_guidance=(
                    "Verify hybrid X25519MLKEM768 key share on TLS 1.3."
                    if is_tls13
                    else "Upgrade endpoint to TLS 1.3; hybrid ML-KEM requires TLS 1.3."
                ),
            )
        )
        if der_bytes:
            cert = x509.load_der_x509_certificate(der_bytes)
            findings.append(_inspect_x509_obj(cert, location, 0, AssetScope.PRODUCTION))

    return findings



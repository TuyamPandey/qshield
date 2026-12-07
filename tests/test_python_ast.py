from __future__ import annotations

from datetime import UTC, datetime, timedelta
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID

from qshield.models.cbom import QuantumReadinessStatus
from qshield.scanners.cert_chain import scan_certificate_or_key_file
from qshield.scanners.python_ast import scan_python_source


def test_ast_resolves_aliases_and_constant_indirection() -> None:
    code = b"""
from cryptography.hazmat.primitives.asymmetric import rsa as my_rsa
from cryptography.hazmat.primitives.asymmetric.ec import SECP256R1 as LEGACY_P256
from cryptography.hazmat.primitives.asymmetric.ec import generate_private_key

DEFAULT_BITS = 2048

# Commented out trap that MUST be ignored:
# my_rsa.generate_private_key(65537, 1024)

k1 = my_rsa.generate_private_key(public_exponent=65537, key_size=DEFAULT_BITS)
k2 = generate_private_key(LEGACY_P256())
"""
    findings = scan_python_source(code, "app/keys.py")
    rule_ids = {f.rule_id for f in findings}

    assert "QS-RSA-2048" in rule_ids
    assert "QS-ECC-P256" in rule_ids
    assert "QS-RSA-UNDER2048" not in rule_ids


def test_ast_distinguishes_kyber_draft_from_final_ml_kem() -> None:
    code = b"""
import oqs

kem_old = oqs.KeyEncapsulation("Kyber768")
kem_new = oqs.KeyEncapsulation("ML-KEM-768")
ctx.set_groups("X25519MLKEM768:secp384r1")
"""
    findings = scan_python_source(code, "app/pqc.py")
    by_rule = {f.rule_id: f for f in findings}

    assert by_rule["QS-PQC-DRAFT-KYBER768"].quantum_status == (
        QuantumReadinessStatus.DEPRECATED_PQC_DRAFT
    )
    assert by_rule["QS-PQC-MLKEM768"].quantum_status == QuantumReadinessStatus.QUANTUM_SAFE
    assert by_rule["QS-PQC-HYBRID-X25519MLKEM768"].quantum_status == (
        QuantumReadinessStatus.HYBRID_PQC_READY
    )


def test_ast_allowlists_aes256_and_ignores_non_security_md5() -> None:
    code = b"""
import hashlib
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

cipher = AESGCM(key_bytes)
safe_digest = hashlib.sha384(b"payload").hexdigest()
etag_checksum = hashlib.md5(b"static-asset", usedforsecurity=False).hexdigest()
broken_auth_hash = hashlib.sha1(b"token").hexdigest()
"""
    findings = scan_python_source(code, "app/storage.py")
    by_rule = {f.rule_id: f for f in findings}

    assert by_rule["QS-SYM-AES-GCM"].quantum_status == QuantumReadinessStatus.QUANTUM_SAFE
    assert by_rule["QS-HASH-SHA384"].quantum_status == QuantumReadinessStatus.QUANTUM_SAFE
    assert "QS-HASH-MD5" not in by_rule
    assert by_rule["QS-HASH-SHA1"].quantum_status == (
        QuantumReadinessStatus.LEGACY_BROKEN_CLASSICAL
    )


def test_cert_chain_flags_chrome_2027_p256_ca_and_discards_private_key_bytes(
    tmp_path: Path,
) -> None:
    ca_key = ec.generate_private_key(ec.SECP256R1())
    leaf_key = ec.generate_private_key(ec.SECP256R1())

    now = datetime.now(UTC)
    ca_name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "Test P-256 Intermediate CA")])
    leaf_name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "api.fintech.in")])

    ca_cert = (
        x509.CertificateBuilder()
        .subject_name(ca_name)
        .issuer_name(ca_name)
        .public_key(ca_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(days=1))
        .not_valid_after(now + timedelta(days=365))
        .sign(ca_key, hashes.SHA256())
    )
    leaf_cert = (
        x509.CertificateBuilder()
        .subject_name(leaf_name)
        .issuer_name(ca_name)
        .public_key(leaf_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(days=1))
        .not_valid_after(now + timedelta(days=180))
        .sign(ca_key, hashes.SHA256())
    )

    bundle_pem = (
        leaf_cert.public_bytes(serialization.Encoding.PEM)
        + ca_cert.public_bytes(serialization.Encoding.PEM)
        + leaf_key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        )
    )
    bundle_file = tmp_path / "fullchain_with_key.pem"
    bundle_file.write_bytes(bundle_pem)

    findings = scan_certificate_or_key_file(bundle_file, "certs/fullchain_with_key.pem")
    assert len(findings) == 3

    leaf_finding = findings[0]
    ca_finding = findings[1]
    key_finding = findings[2]

    assert leaf_finding.cert_chain_position == 0
    assert leaf_finding.chrome_2027_impacted is False

    assert ca_finding.cert_chain_position == 1
    assert ca_finding.chrome_2027_impacted is True
    assert ca_finding.rule_id == "QS-CERT-CA-P256"

    assert "BEGIN PRIVATE KEY" not in key_finding.sanitized_snippet
    assert key_finding.curve == "secp256r1"

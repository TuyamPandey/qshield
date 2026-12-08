from __future__ import annotations

import json
import warnings
from datetime import UTC, datetime, timedelta
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import dsa, ec, ed25519, rsa
from cryptography.x509.oid import NameOID
from typer.testing import CliRunner

from qshield.cli import app
from qshield.compliance.mapper import compute_scan_summary, enrich_findings
from qshield.config import FileCategory, ScanConfig
from qshield.models.cbom import CertInPriority, QuantumReadinessStatus
from qshield.models.findings import AssetScope, FindingSeverity, RawFinding
from qshield.scanners.cert_chain import (
    scan_certificate_or_key_file,
    scan_encrypted_keystore_stub,
)
from qshield.scanners.lockfile import scan_dependency_lockfile
from qshield.scanners.nginx_config import scan_dockerfile, scan_nginx_config
from qshield.scanners.python_ast import scan_python_file
from qshield.scanners.walker import walk_repository

runner = CliRunner()

type _SigningKey = (
    rsa.RSAPrivateKey
    | dsa.DSAPrivateKey
    | ec.EllipticCurvePrivateKey
    | ed25519.Ed25519PrivateKey
)


def _run_pipeline(repo_root: Path, *, include_non_prod: bool = True) -> list[RawFinding]:
    cfg = ScanConfig(include_non_production=include_non_prod)
    walk_res = walk_repository(repo_root, config=cfg)
    raw: list[RawFinding] = []
    for item in walk_res.files:
        if item.category == FileCategory.PYTHON_SOURCE:
            raw.extend(scan_python_file(item.absolute_path, item.relative_posix_path, item.scope))
        elif item.category == FileCategory.NGINX_CONFIG:
            raw.extend(scan_nginx_config(item.absolute_path, item.relative_posix_path, item.scope))
        elif item.category == FileCategory.DOCKERFILE:
            raw.extend(scan_dockerfile(item.absolute_path, item.relative_posix_path, item.scope))
        elif item.category == FileCategory.CERTIFICATE_OR_KEY:
            raw.extend(
                scan_certificate_or_key_file(
                    item.absolute_path, item.relative_posix_path, item.scope
                )
            )
        elif item.category == FileCategory.ENCRYPTED_KEYSTORE:
            raw.append(scan_encrypted_keystore_stub(item.relative_posix_path, item.scope))
        elif item.category == FileCategory.DEPENDENCY_LOCKFILE:
            raw.extend(scan_dependency_lockfile(item.absolute_path, item.relative_posix_path))
    return enrich_findings(raw)


def _build_x509_bytes(
    subject_cn: str,
    issuer_cn: str,
    pub_key_owner: _SigningKey,
    issuer_signing_key: _SigningKey,
    *,
    is_ca: bool,
    encoding: serialization.Encoding = serialization.Encoding.PEM,
) -> bytes:
    now = datetime.now(UTC)
    subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, subject_cn)])
    issuer = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, issuer_cn)])
    builder = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(issuer)
        .public_key(pub_key_owner.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(days=1))
        .not_valid_after(now + timedelta(days=365))
        .add_extension(x509.BasicConstraints(ca=is_ca, path_length=None), critical=True)
    )
    cert = builder.sign(private_key=issuer_signing_key, algorithm=hashes.SHA256())
    return cert.public_bytes(encoding)


# --- 1–8: X.509 Certificates, Chrome Mar 2027 CA Rules & Key Material ---


def test_trap_01_chrome_2027_p256_root_ca_blocker(tmp_path: Path) -> None:
    ca_key = ec.generate_private_key(ec.SECP256R1())
    pem = _build_x509_bytes("Corp P256 Root CA", "Corp P256 Root CA", ca_key, ca_key, is_ca=True)
    (tmp_path / "root_ca.pem").write_bytes(pem)

    findings = _run_pipeline(tmp_path)
    assert len(findings) == 1
    f = findings[0]
    assert f.rule_id == "QS-CERT-CA-P256"
    assert f.chrome_2027_impacted is True
    assert f.severity == FindingSeverity.CRITICAL
    assert f.cert_in_priority == CertInPriority.P1_IMMEDIATE_PUBLIC


def test_trap_02_p256_leaf_cert_not_flagged_as_chrome_ca_blocker(tmp_path: Path) -> None:
    ca_key = ec.generate_private_key(ec.SECP384R1())
    leaf_key = ec.generate_private_key(ec.SECP256R1())
    leaf_pem = _build_x509_bytes(
        "api.payments.example", "Corp P384 CA", leaf_key, ca_key, is_ca=False
    )
    (tmp_path / "leaf.pem").write_bytes(leaf_pem)

    findings = _run_pipeline(tmp_path)
    assert len(findings) == 1
    assert findings[0].rule_id == "QS-CERT-LEAF"
    assert findings[0].chrome_2027_impacted is False
    assert findings[0].quantum_status == QuantumReadinessStatus.QUANTUM_VULNERABLE


def test_trap_03_fullchain_p384_leaf_under_p256_intermediate_ca(tmp_path: Path) -> None:
    root_key = ec.generate_private_key(ec.SECP384R1())
    inter_key = ec.generate_private_key(ec.SECP256R1())
    leaf_key = ec.generate_private_key(ec.SECP384R1())

    leaf_pem = _build_x509_bytes("app.example", "Legacy Inter CA", leaf_key, inter_key, is_ca=False)
    inter_pem = _build_x509_bytes("Legacy Inter CA", "Root CA", inter_key, root_key, is_ca=True)
    (tmp_path / "fullchain.pem").write_bytes(leaf_pem + b"\n" + inter_pem)

    findings = _run_pipeline(tmp_path)
    assert len(findings) == 2
    by_pos = {f.cert_chain_position: f for f in findings}
    assert by_pos[0].chrome_2027_impacted is False
    assert by_pos[0].quantum_status == QuantumReadinessStatus.INTERIM_CLASSICAL
    assert by_pos[1].chrome_2027_impacted is True
    assert by_pos[1].rule_id == "QS-CERT-CA-P256"


def test_trap_04_p384_root_ca_interim_classical_passes_chrome_2027(tmp_path: Path) -> None:
    ca_key = ec.generate_private_key(ec.SECP384R1())
    pem = _build_x509_bytes("P384 Root CA", "P384 Root CA", ca_key, ca_key, is_ca=True)
    (tmp_path / "p384_ca.pem").write_bytes(pem)

    findings = _run_pipeline(tmp_path)
    assert len(findings) == 1
    assert findings[0].chrome_2027_impacted is False
    assert findings[0].quantum_status == QuantumReadinessStatus.INTERIM_CLASSICAL


def test_trap_05_rsa2048_x509_certificate_quantum_vulnerable(tmp_path: Path) -> None:
    ca_key = rsa.generate_private_key(public_exponent=65537, key_size=3072)
    leaf_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    pem = _build_x509_bytes("rsa.example", "RSA3072 CA", leaf_key, ca_key, is_ca=False)
    (tmp_path / "service.crt").write_bytes(pem)

    findings = _run_pipeline(tmp_path)
    assert len(findings) == 1
    assert findings[0].key_size == 2048
    assert findings[0].quantum_status == QuantumReadinessStatus.QUANTUM_VULNERABLE


def test_trap_06_binary_der_legacy_dsa_certificate_critical(tmp_path: Path) -> None:
    with warnings.catch_warnings():
        warnings.simplefilter("ignore", UserWarning)
        dsa_key = dsa.generate_private_key(key_size=2048)
        der = _build_x509_bytes(
            "legacy-dsa.example",
            "legacy-dsa.example",
            dsa_key,
            dsa_key,
            is_ca=True,
            encoding=serialization.Encoding.DER,
        )
    (tmp_path / "legacy.der").write_bytes(der)

    findings = _run_pipeline(tmp_path)
    assert len(findings) == 1
    assert findings[0].quantum_status == QuantumReadinessStatus.LEGACY_BROKEN_CLASSICAL
    assert findings[0].severity == FindingSeverity.CRITICAL


def test_trap_07_unencrypted_private_key_discards_secret_bytes(tmp_path: Path) -> None:
    priv = ed25519.Ed25519PrivateKey.generate()
    raw_pem = priv.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption(),
    )
    (tmp_path / "service.key").write_bytes(raw_pem)

    findings = _run_pipeline(tmp_path)
    assert len(findings) == 1
    assert findings[0].rule_id == "QS-PRIVKEY-METADATA"
    assert findings[0].sanitized_snippet == "[METADATA ONLY - PRIVATE KEY BYTES DISCARDED]"
    assert "PRIVATE KEY-----" not in findings[0].sanitized_snippet


def test_trap_08_encrypted_private_key_and_opaque_pkcs12_keystore(tmp_path: Path) -> None:
    priv = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    passphrase = b"benchmark-ephemeral-pass"
    enc_pem = priv.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.BestAvailableEncryption(passphrase),
    )
    (tmp_path / "encrypted.key").write_bytes(enc_pem)
    (tmp_path / "gateway.p12").write_bytes(b"\x30\x82\x01\x00opaque-pkcs12-stub")

    findings = _run_pipeline(tmp_path)
    rule_ids = {f.rule_id for f in findings}
    assert "QS-PRIVKEY-ENCRYPTED" in rule_ids
    assert "QS-KEYSTORE-OPAQUE" in rule_ids


# --- 9–12: Nginx TLS Protocols & Hybrid ECDH Curves ---


def test_trap_09_nginx_legacy_tlsv1_protocol_broken(tmp_path: Path) -> None:
    (tmp_path / "nginx.conf").write_text(
        "server { ssl_protocols TLSv1 TLSv1.1; }\n", encoding="utf-8"
    )
    findings = _run_pipeline(tmp_path)
    assert any(f.rule_id == "QS-NGINX-LEGACY-TLS" for f in findings)
    assert any(
        f.quantum_status == QuantumReadinessStatus.LEGACY_BROKEN_CLASSICAL for f in findings
    )


def test_trap_10_nginx_tls12_only_missing_tls13_for_pqc(tmp_path: Path) -> None:
    (tmp_path / "nginx.conf").write_text(
        "server { ssl_protocols TLSv1.2; }\n", encoding="utf-8"
    )
    findings = _run_pipeline(tmp_path)
    assert any(f.rule_id == "QS-NGINX-NO-TLS13" for f in findings)


def test_trap_11_nginx_prime256v1_curve_quantum_vulnerable(tmp_path: Path) -> None:
    (tmp_path / "nginx.conf").write_text(
        "server {\n  ssl_protocols TLSv1.3;\n  ssl_ecdh_curve prime256v1;\n}\n",
        encoding="utf-8",
    )
    findings = _run_pipeline(tmp_path)
    assert any(f.rule_id == "QS-NGINX-WEAK-CURVE" for f in findings)


def test_trap_12_nginx_hybrid_x25519mlkem768_config_clean(tmp_path: Path) -> None:
    (tmp_path / "nginx.conf").write_text(
        "server {\n  ssl_protocols TLSv1.3;\n  ssl_ecdh_curve X25519MLKEM768:secp384r1;\n}\n",
        encoding="utf-8",
    )
    findings = _run_pipeline(tmp_path)
    vulnerable = [
        f
        for f in findings
        if f.quantum_status
        in {
            QuantumReadinessStatus.QUANTUM_VULNERABLE,
            QuantumReadinessStatus.LEGACY_BROKEN_CLASSICAL,
        }
    ]
    assert vulnerable == []


# --- 13–22: Python AST Crypto, JWT, Hashes, Draft vs. Final PQC & Comments ---


def test_trap_13_python_rsa1024_broken_classical(tmp_path: Path) -> None:
    (tmp_path / "auth.py").write_text(
        "from cryptography.hazmat.primitives.asymmetric import rsa\n"
        "k = rsa.generate_private_key(public_exponent=65537, key_size=1024)\n",
        encoding="utf-8",
    )
    findings = _run_pipeline(tmp_path)
    assert len(findings) == 1
    assert findings[0].quantum_status == QuantumReadinessStatus.LEGACY_BROKEN_CLASSICAL
    assert findings[0].cert_in_priority == CertInPriority.P1_IMMEDIATE_PUBLIC


def test_trap_14_python_rsa2048_quantum_vulnerable(tmp_path: Path) -> None:
    (tmp_path / "billing.py").write_text(
        "from cryptography.hazmat.primitives.asymmetric import rsa\n"
        "k = rsa.generate_private_key(public_exponent=65537, key_size=2048)\n",
        encoding="utf-8",
    )
    findings = _run_pipeline(tmp_path)
    assert len(findings) == 1
    assert findings[0].rule_id == "QS-RSA-2048"
    assert findings[0].quantum_status == QuantumReadinessStatus.QUANTUM_VULNERABLE


def test_trap_15_python_ecdsa_p256_quantum_vulnerable(tmp_path: Path) -> None:
    (tmp_path / "signer.py").write_text(
        "from cryptography.hazmat.primitives.asymmetric import ec\n"
        "k = ec.generate_private_key(ec.SECP256R1())\n",
        encoding="utf-8",
    )
    findings = _run_pipeline(tmp_path)
    assert any(f.rule_id == "QS-ECC-P256" for f in findings)


def test_trap_16_python_ecdsa_p384_interim_classical(tmp_path: Path) -> None:
    (tmp_path / "cnsa_interim.py").write_text(
        "from cryptography.hazmat.primitives.asymmetric import ec\n"
        "k = ec.generate_private_key(ec.SECP384R1())\n",
        encoding="utf-8",
    )
    findings = _run_pipeline(tmp_path)
    assert len(findings) >= 1
    assert all(f.quantum_status == QuantumReadinessStatus.INTERIM_CLASSICAL for f in findings)


def test_trap_17_python_standalone_x25519_and_ed25519(tmp_path: Path) -> None:
    (tmp_path / "kex.py").write_text(
        "from cryptography.hazmat.primitives.asymmetric import ed25519, x25519\n"
        "a = x25519.X25519PrivateKey.generate()\n"
        "b = ed25519.Ed25519PrivateKey.generate()\n",
        encoding="utf-8",
    )
    findings = _run_pipeline(tmp_path)
    rules = {f.rule_id for f in findings}
    assert "QS-X25519-STANDALONE" in rules
    assert "QS-ED25519-STANDALONE" in rules


def test_trap_18_python_jwt_rs256_and_es256_tokens(tmp_path: Path) -> None:
    (tmp_path / "tokens.py").write_text(
        "import jwt\n"
        "def issue(signing_key: str) -> tuple[str, str]:\n"
        '    t1 = jwt.encode({"sub": "1"}, signing_key, algorithm="RS256")\n'
        '    t2 = jwt.encode({"sub": "1"}, signing_key, algorithm="ES256")\n'
        "    return t1, t2\n",
        encoding="utf-8",
    )
    findings = _run_pipeline(tmp_path)
    rules = {f.rule_id for f in findings}
    assert "QS-JWT-RS256" in rules
    assert "QS-JWT-ES256" in rules


def test_trap_19_python_broken_md5_and_sha1_hashes(tmp_path: Path) -> None:
    (tmp_path / "legacy_digest.py").write_text(
        "import hashlib\n"
        'd1 = hashlib.md5(b"payload")\n'
        'd2 = hashlib.sha1(b"payload")\n',
        encoding="utf-8",
    )
    findings = _run_pipeline(tmp_path)
    rules = {f.rule_id for f in findings}
    assert "QS-HASH-MD5" in rules
    assert "QS-HASH-SHA1" in rules


def test_trap_20_deprecated_pqc_draft_kyber768_flagged(tmp_path: Path) -> None:
    (tmp_path / "draft_pqc.py").write_text(
        "import oqs\n"
        'kem = oqs.KeyEncapsulation("Kyber768")\n'
        'sig = oqs.Signature("Dilithium3")\n',
        encoding="utf-8",
    )
    findings = _run_pipeline(tmp_path)
    assert len(findings) >= 1
    assert any(
        f.rule_id.startswith("QS-PQC-DRAFT") or "kyber" in f.algorithm_name.lower()
        for f in findings
    )


def test_trap_21_nist_fips_mlkem_mldsa_and_aes256_no_false_positives(tmp_path: Path) -> None:
    (tmp_path / "quantum_ready.py").write_text(
        "import hashlib\n"
        "import oqs\n"
        "from cryptography.hazmat.primitives.ciphers.aead import AESGCM\n"
        'kem = oqs.KeyEncapsulation("ML-KEM-768")\n'
        'sig = oqs.Signature("ML-DSA-65")\n'
        'aead = AESGCM(b"0" * 32)\n'
        'digest = hashlib.sha384(b"safe")\n',
        encoding="utf-8",
    )
    findings = _run_pipeline(tmp_path)
    vulnerable = [
        f
        for f in findings
        if f.quantum_status
        in {
            QuantumReadinessStatus.QUANTUM_VULNERABLE,
            QuantumReadinessStatus.LEGACY_BROKEN_CLASSICAL,
        }
    ]
    assert vulnerable == []
    summary = compute_scan_summary(findings)
    assert summary.grade == "A"
    assert summary.readiness_score == 100


def test_trap_22_comments_and_docstrings_do_not_trigger_false_positives(tmp_path: Path) -> None:
    (tmp_path / "docs_only.py").write_text(
        '"""Migration note: replace ec.SECP256R1(), Kyber768, and hashlib.md5()."""\n'
        "# rsa.generate_private_key(public_exponent=65537, key_size=1024)\n"
        "X = 42\n",
        encoding="utf-8",
    )
    findings = _run_pipeline(tmp_path)
    assert findings == []


# --- 23–25: Scope Demotion, Supply-Chain Baselines & Full Monorepo E2E ---


def test_trap_23_non_production_test_folder_demoted_to_p4_zero_penalty(tmp_path: Path) -> None:
    tests_dir = tmp_path / "tests"
    tests_dir.mkdir()
    (tests_dir / "test_jwt_fixture.py").write_text(
        "from cryptography.hazmat.primitives.asymmetric import rsa\n"
        "k = rsa.generate_private_key(public_exponent=65537, key_size=2048)\n",
        encoding="utf-8",
    )
    findings = _run_pipeline(tmp_path)
    assert len(findings) == 1
    assert findings[0].scope == AssetScope.NON_PRODUCTION
    assert findings[0].cert_in_priority == CertInPriority.P4_LONG_TERM_LOW_RISK

    summary = compute_scan_summary(findings)
    assert summary.p4_count == 1
    assert summary.readiness_score == 100
    assert summary.grade == "A"


def test_trap_24_legacy_dockerfile_and_lockfile_crypto_dependencies(tmp_path: Path) -> None:
    (tmp_path / "Dockerfile").write_text(
        "FROM ubuntu:18.04\nRUN apt-get update && apt-get install -y openssl=1.1.1\n",
        encoding="utf-8",
    )
    (tmp_path / "requirements.txt").write_text(
        "pycrypto==2.6.1\ncryptography==2.8\npyOpenSSL==19.0.0\n",
        encoding="utf-8",
    )
    findings = _run_pipeline(tmp_path)
    assert len(findings) >= 1
    assert any(f.file_path in {"Dockerfile", "requirements.txt"} for f in findings)


def test_trap_25_full_cryptogoat_monorepo_cbom_sarif_and_zero_secret(tmp_path: Path) -> None:
    repo = tmp_path / "cryptogoat_monorepo"
    (repo / "services" / "gateway").mkdir(parents=True)
    (repo / "tests").mkdir(parents=True)

    ca_key = ec.generate_private_key(ec.SECP256R1())
    ca_pem = _build_x509_bytes("Goat Root CA", "Goat Root CA", ca_key, ca_key, is_ca=True)
    (repo / "services" / "gateway" / "ca.pem").write_bytes(ca_pem)

    raw_priv = ca_key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption(),
    )
    (repo / "services" / "gateway" / "ca.key").write_bytes(raw_priv)

    (repo / "services" / "gateway" / "nginx.conf").write_text(
        "ssl_protocols TLSv1.2;\nssl_ecdh_curve prime256v1;\n", encoding="utf-8"
    )
    (repo / "services" / "gateway" / "app.py").write_text(
        "from cryptography.hazmat.primitives.asymmetric import rsa\n"
        "k = rsa.generate_private_key(public_exponent=65537, key_size=2048)\n",
        encoding="utf-8",
    )
    (repo / "tests" / "test_mock.py").write_text(
        "import hashlib\nh = hashlib.md5(b'fixture')\n", encoding="utf-8"
    )

    cbom_out = tmp_path / "cbom.json"
    html_out = tmp_path / "report.html"
    sarif_out = tmp_path / "qshield.sarif"

    res_adv = runner.invoke(
        app,
        [
            "scan",
            str(repo),
            "--policy-mode",
            "advisory",
            "--cbom-out",
            str(cbom_out),
            "--report-out",
            str(html_out),
            "--sarif-out",
            str(sarif_out),
        ],
    )
    assert res_adv.exit_code == 0

    res_strict = runner.invoke(
        app,
        [
            "scan",
            str(repo),
            "--policy-mode",
            "strict",
            "--cbom-out",
            str(cbom_out),
            "--report-out",
            str(html_out),
        ],
    )
    assert res_strict.exit_code == 2

    cbom_text = cbom_out.read_text(encoding="utf-8")
    sarif_text = sarif_out.read_text(encoding="utf-8")
    html_text = html_out.read_text(encoding="utf-8")

    cbom_json = json.loads(cbom_text)
    assert cbom_json["bomFormat"] == "CycloneDX"
    assert cbom_json["specVersion"] == "1.6"

    sarif_json = json.loads(sarif_text)
    assert sarif_json["version"] == "2.1.0"
    assert len(sarif_json["runs"][0]["results"]) >= 3

    assert "Chrome Mar 2027 Distrust" in html_text
    assert "Tier-2 Auto-Fix Ready" in html_text

    for artifact_payload in (cbom_text, sarif_text, html_text):
        assert "BEGIN PRIVATE KEY" not in artifact_payload

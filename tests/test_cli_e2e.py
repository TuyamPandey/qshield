from __future__ import annotations

import json
from datetime import UTC, datetime, timedelta
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID
from typer.testing import CliRunner

from qshield.cli import app

runner = CliRunner()


def test_full_cli_pipeline_cbom_html_xss_and_ci_exit_codes(tmp_path: Path) -> None:
    repo = tmp_path / "fintech_service"
    app_dir = repo / "app"
    infra_dir = repo / "infra"
    certs_dir = repo / "certs"
    tests_dir = repo / "tests"
    for folder in (app_dir, infra_dir, certs_dir, tests_dir):
        folder.mkdir(parents=True)

    (app_dir / "auth.py").write_text(
        "import jwt\n"
        "from cryptography.hazmat.primitives.asymmetric import rsa\n"
        "from cryptography.hazmat.primitives.ciphers.aead import AESGCM\n"
        "key = rsa.generate_private_key(public_exponent=65537, key_size=2048)\n"
        'tok = jwt.encode({"sub": "u1"}, "k", algorithm="ES256")\n'
        "aead = AESGCM(b'0' * 32)\n",
        encoding="utf-8",
    )

    (infra_dir / "nginx.conf").write_text(
        "ssl_protocols TLSv1.2;\nssl_ecdh_curve prime256v1;\n",
        encoding="utf-8",
    )
    (repo / "Dockerfile").write_text("FROM ubuntu:22.04\n", encoding="utf-8")
    (repo / "requirements.txt").write_text("pycrypto==2.6.1\n", encoding="utf-8")

    # Unit test folder finding must be downgraded to Priority 4
    (tests_dir / "test_old_rsa.py").write_text(
        "from cryptography.hazmat.primitives.asymmetric import rsa\n"
        "k = rsa.generate_private_key(65537, 2048)\n",
        encoding="utf-8",
    )

    # Self-signed P-256 CA with XSS payload in Subject CN + raw private key
    ca_key = ec.generate_private_key(ec.SECP256R1())
    now = datetime.now(UTC)
    malicious_cn = "Evil <script>alert(1)</script> P256 CA"
    subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, malicious_cn)])
    ca_cert = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(subject)
        .public_key(ca_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(days=1))
        .not_valid_after(now + timedelta(days=365))
        .sign(ca_key, hashes.SHA256())
    )
    pem_bundle = ca_cert.public_bytes(serialization.Encoding.PEM) + ca_key.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption(),
    )
    (certs_dir / "ca.pem").write_bytes(pem_bundle)

    cbom_out = tmp_path / "out" / "cbom.json"
    html_out = tmp_path / "out" / "report.html"

    result = runner.invoke(
        app,
        [
            "scan",
            str(repo),
            "--cbom-out",
            str(cbom_out),
            "--report-out",
            str(html_out),
            "--fail-on-p1",
        ],
    )

    # Must trigger CI failure code 2 due to Priority-1 / Chrome 2027 CA blocker
    assert result.exit_code == 2
    assert cbom_out.is_file()
    assert html_out.is_file()

    cbom_raw = cbom_out.read_text(encoding="utf-8")
    assert "BEGIN PRIVATE KEY" not in cbom_raw
    cbom_data = json.loads(cbom_raw)
    assert cbom_data["specVersion"] == "1.6"
    assert len(cbom_data["components"]) >= 7

    html_raw = html_out.read_text(encoding="utf-8")
    assert "BEGIN PRIVATE KEY" not in html_raw
    assert "<script>alert(1)</script>" not in html_raw
    assert r"\&lt;script\&gt;alert(1)\&lt;/script\&gt;" in html_raw
    assert "Content-Security-Policy" in html_raw



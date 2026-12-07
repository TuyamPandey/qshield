from __future__ import annotations

from pathlib import Path

import pytest

from qshield.config import FileCategory, ScanConfig
from qshield.models.findings import AssetScope
from qshield.scanners.walker import walk_repository
from qshield.security.sanitizer import (
    SecretLeakageError,
    assert_payload_is_secret_free,
    sanitize_snippet,
)


def test_redacts_multiline_and_inline_pem_private_keys() -> None:
    fake_pem = (
        "key = '''-----BEGIN EC PRIVATE KEY-----\n"
        "MHcCAQEEII9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b\n"
        "-----END EC PRIVATE KEY-----'''"
    )
    result = sanitize_snippet(fake_pem)
    assert "BEGIN EC PRIVATE KEY" not in result
    assert "<REDACTED_PRIVATE_KEY>" in result

    unclosed_header = 'raw = "-----BEGIN OPENSSH PRIVATE KEY----- b3BlbnNzaC1rZXktdjE="'
    result_inline = sanitize_snippet(unclosed_header)
    assert "OPENSSH PRIVATE KEY" not in result_inline
    assert "<REDACTED_PRIVATE_KEY>" in result_inline


def test_redacts_passwords_tokens_and_high_entropy_keys_but_keeps_algos() -> None:
    line = (
        'cfg = {"algo": "X25519MLKEM768", "curve": "SECP256R1", '
        '"passphrase": "SuperSecretPassword123!", '
        '"raw_hex": "9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08"}'
    )
    cleaned = sanitize_snippet(line, max_length=250)
    assert "X25519MLKEM768" in cleaned
    assert "SECP256R1" in cleaned
    assert "SuperSecretPassword123!" not in cleaned
    assert "9f86d081884c7d659a2feaa0c55ad015" not in cleaned
    assert "<REDACTED_SECRET>" in cleaned
    assert "<REDACTED_HIGH_ENTROPY_SECRET>" in cleaned


def test_strips_ansi_terminal_escape_injection() -> None:
    malicious_comment = "# \x1b[31mFAKE SYSTEM ALERT\x1b[0m ec.SECP256R1()"
    cleaned = sanitize_snippet(malicious_comment)
    assert "\x1b" not in cleaned
    assert "ec.SECP256R1()" in cleaned


def test_egress_guard_halts_on_private_key_header() -> None:
    assert_payload_is_secret_free('{"name": "RSA-2048", "curve": "secp256r1"}')
    with pytest.raises(SecretLeakageError):
        assert_payload_is_secret_free('{"leak": "-----BEGIN RSA PRIVATE KEY-----"}')


def test_walker_filters_binaries_oversized_and_tags_test_scope(tmp_path: Path) -> None:
    prod_dir = tmp_path / "app"
    prod_dir.mkdir()
    (prod_dir / "auth.py").write_text("import ssl\n", encoding="utf-8")

    # Misnamed binary file with .py extension must be skipped
    (prod_dir / "corrupt.py").write_bytes(b"\x7fELF\x00\x01\x02binaryblob")

    # Binary DER certificate MUST be allowed through
    (prod_dir / "server.der").write_bytes(b"\x30\x82\x01\x0a\x00\x01mock_der_cert")

    # Oversized file exceeding custom 100-byte cap must be skipped
    (prod_dir / "huge.py").write_text("x = 1\n" * 50, encoding="utf-8")

    # Excluded vendor directory must be pruned completely
    venv_dir = tmp_path / ".venv"
    venv_dir.mkdir()
    (venv_dir / "ignored.py").write_text("import rsa\n", encoding="utf-8")

    # Test file must be tagged NON_PRODUCTION
    tests_dir = tmp_path / "tests"
    tests_dir.mkdir()
    (tests_dir / "test_crypto.py").write_text("import hashlib\n", encoding="utf-8")

    cfg = ScanConfig(max_file_size_bytes=100)
    result = walk_repository(tmp_path, config=cfg)

    paths = {f.relative_posix_path: f for f in result.files}
    assert "app/auth.py" in paths
    assert paths["app/auth.py"].scope == AssetScope.PRODUCTION
    assert paths["app/auth.py"].category == FileCategory.PYTHON_SOURCE

    assert "app/server.der" in paths
    assert paths["app/server.der"].category == FileCategory.CERTIFICATE_OR_KEY

    assert "tests/test_crypto.py" in paths
    assert paths["tests/test_crypto.py"].scope == AssetScope.NON_PRODUCTION

    assert "app/corrupt.py" not in paths
    assert "app/huge.py" not in paths
    assert ".venv/ignored.py" not in paths
    assert result.stats.skipped_binary == 1
    assert result.stats.skipped_oversized == 1



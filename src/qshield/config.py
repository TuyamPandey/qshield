from __future__ import annotations

from dataclasses import dataclass, field
from enum import StrEnum


class FileCategory(StrEnum):
    PYTHON_SOURCE = "python-source"
    NGINX_CONFIG = "nginx-config"
    DOCKERFILE = "dockerfile"
    CERTIFICATE_OR_KEY = "certificate-or-key"
    ENCRYPTED_KEYSTORE = "encrypted-keystore"
    DEPENDENCY_LOCKFILE = "dependency-lockfile"


DEFAULT_EXCLUDED_DIRS: frozenset[str] = frozenset(
    {
        ".git",
        ".hg",
        ".svn",
        "__pycache__",
        ".venv",
        "venv",
        "env",
        "node_modules",
        "dist",
        "build",
        "out",
        "target",
        ".tox",
        ".nox",
        ".mypy_cache",
        ".pytest_cache",
        ".ruff_cache",
        "site-packages",
        "vendor",
        "third_party",
    }
)

NON_PRODUCTION_DIR_MARKERS: frozenset[str] = frozenset(
    {
        "test",
        "tests",
        "__tests__",
        "testing",
        "mock",
        "mocks",
        "fixture",
        "fixtures",
        "example",
        "examples",
        "sample",
        "samples",
        "benchmark",
        "benchmarks",
        "docs",
    }
)

CERT_AND_KEY_EXTENSIONS: frozenset[str] = frozenset(
    {".pem", ".crt", ".cer", ".der", ".key", ".pub"}
)

BINARY_ALLOWED_CERT_EXTENSIONS: frozenset[str] = frozenset({".der", ".cer", ".crt"})

KEYSTORE_EXTENSIONS: frozenset[str] = frozenset({".pfx", ".p12", ".jks", ".keystore"})

LOCKFILE_NAMES: frozenset[str] = frozenset(
    {
        "requirements.txt",
        "requirements-prod.txt",
        "pyproject.toml",
        "poetry.lock",
        "uv.lock",
        "Pipfile.lock",
    }
)


@dataclass(frozen=True)
class ScanConfig:
    max_file_size_bytes: int = 2 * 1024 * 1024  # 2 MB hard cap for text source files
    max_cert_size_bytes: int = 256 * 1024  # 256 KB cap for X.509 cert/DER files
    max_directory_depth: int = 32
    include_non_production: bool = True
    excluded_dirs: frozenset[str] = field(default_factory=lambda: DEFAULT_EXCLUDED_DIRS)
    non_prod_markers: frozenset[str] = field(default_factory=lambda: NON_PRODUCTION_DIR_MARKERS)



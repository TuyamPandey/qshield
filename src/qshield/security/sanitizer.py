from __future__ import annotations

import math
import re
from collections import Counter


class SecretLeakageError(RuntimeError):
    """Raised if raw private key or unredacted secret material reaches an egress boundary."""


_ANSI_ESCAPE_RE = re.compile(r"\x1b\[[0-9;]*[A-Za-z]")
_CONTROL_CHARS_RE = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]")

_PEM_BLOCK_RE = re.compile(
    r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY(?: BLOCK)?-----"
    r".*?"
    r"-----END [A-Z0-9 ]*PRIVATE KEY(?: BLOCK)?-----",
    re.DOTALL | re.IGNORECASE,
)

_PEM_HEADER_LINE_RE = re.compile(
    r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY(?: BLOCK)?-----[^\r\n]*",
    re.IGNORECASE,
)

_CLOUD_AND_AUTH_TOKENS_RE = re.compile(
    r"(?:"
    r"AKIA[0-9A-Z]{16}"
    r"|gh[pousr]_[A-Za-z0-9_]{20,}"
    r"|eyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}"
    r")"
)

_SECRET_ASSIGNMENT_RE = re.compile(
    r"(?i)(['\"]?\b(?:[a-z0-9_]*_)?(?:password|passwd|pwd|secret|secret_key|api_key|"
    r"private_key|passphrase|client_secret|access_token|auth_token)\b['\"]?)"
    r"(\s*[:=]\s*b?)"
    r"(['\"])([^'\"]+)\3"
)

_QUOTED_LITERAL_RE = re.compile(r"(['\"])([^'\"\r\n]{32,})\1")
_HEX_ONLY_RE = re.compile(r"^[0-9a-fA-F]{32,}$")

_EGRESS_FORBIDDEN_MARKERS: tuple[str, ...] = (
    "-----BEGIN PRIVATE KEY",
    "-----BEGIN RSA PRIVATE KEY",
    "-----BEGIN EC PRIVATE KEY",
    "-----BEGIN DSA PRIVATE KEY",
    "-----BEGIN OPENSSH PRIVATE KEY",
    "-----BEGIN ENCRYPTED PRIVATE KEY",
    "-----BEGIN PGP PRIVATE KEY",
)


def shannon_entropy(data: str) -> float:
    """Compute Shannon entropy in bits per character."""
    if not data:
        return 0.0
    length = len(data)
    counts = Counter(data)
    return -sum((count / length) * math.log2(count / length) for count in counts.values())


def _is_high_entropy_secret(candidate: str) -> bool:
    """Detect unlabeled raw hex or base64 cryptographic keys while ignoring paths/identifiers."""
    if " " in candidate or candidate.startswith(("http://", "https://", "crypto/")):
        return False

    if _HEX_ONLY_RE.match(candidate):
        return shannon_entropy(candidate) >= 3.3

    # Avoid redacting normal file paths (e.g., src/qshield/scanners/python_ast.py)
    if "/" in candidate and ("." in candidate or candidate.islower()):
        return False

    has_upper = any(c.isupper() for c in candidate)
    has_lower = any(c.islower() for c in candidate)
    has_digit = any(c.isdigit() for c in candidate)
    if has_upper and has_lower and has_digit and len(candidate) >= 32:
        return shannon_entropy(candidate) >= 4.25

    return False


def _redact_high_entropy_quotes(match: re.Match[str]) -> str:
    quote = match.group(1)
    inner = match.group(2)
    if _is_high_entropy_secret(inner):
        return f"{quote}<REDACTED_HIGH_ENTROPY_SECRET>{quote}"
    return match.group(0)


def sanitize_snippet(raw_text: str, max_length: int = 180) -> str:
    """Sanitize a code/config snippet for safe inclusion in CBOM and audit reports."""
    if not raw_text:
        return ""

    cleaned = _ANSI_ESCAPE_RE.sub("", raw_text)
    cleaned = _CONTROL_CHARS_RE.sub("", cleaned)
    cleaned = _PEM_BLOCK_RE.sub("<REDACTED_PRIVATE_KEY>", cleaned)
    cleaned = _PEM_HEADER_LINE_RE.sub("<REDACTED_PRIVATE_KEY>", cleaned)
    cleaned = _CLOUD_AND_AUTH_TOKENS_RE.sub("<REDACTED_TOKEN>", cleaned)
    cleaned = _SECRET_ASSIGNMENT_RE.sub(r"\1\2\3<REDACTED_SECRET>\3", cleaned)
    cleaned = _QUOTED_LITERAL_RE.sub(_redact_high_entropy_quotes, cleaned)
    cleaned = " ".join(cleaned.strip().split())

    if len(cleaned) > max_length:
        return f"{cleaned[: max_length - 3]}..."
    return cleaned


def contains_raw_secret(text: str) -> bool:
    upper = text.upper()
    return any(marker in upper for marker in _EGRESS_FORBIDDEN_MARKERS)


def assert_payload_is_secret_free(serialized_payload: str) -> None:
    """Final egress gate executed before writing any JSON or HTML report to disk."""
    if contains_raw_secret(serialized_payload):
        raise SecretLeakageError(
            "CRITICAL SECURITY HALT: Raw private key header detected in outgoing payload."
        )



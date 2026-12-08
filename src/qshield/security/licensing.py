from __future__ import annotations

import base64
import json
import os
from datetime import UTC, datetime
from enum import StrEnum

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
  )
from pydantic import BaseModel, ConfigDict, Field, ValidationError

DEFAULT_PUBLIC_KEY_HEX: str = ""
DEFAULT_WAITLIST_URL: str = "[https://qshield-self.vercel.app/](https://qshield-self.vercel.app/)"
_TOKEN_PREFIX = "QSL1"


class LicenseTier(StrEnum):
    COMMUNITY = "community"
    TIER1_ENTERPRISE = "tier1"
    TIER2_REMEDIATE = "tier2"


class LicenseVerificationError(ValueError):
    """Raised when a QShield license key is malformed, tampered with, or expired."""


class LicenseClaims(BaseModel):
    model_config = ConfigDict(frozen=True)

    org: str = Field(..., min_length=1, max_length=120)
    tier: LicenseTier
    exp: datetime
    max_repos: int = Field(default=10, ge=1)
    key_id: str = Field(default="default", min_length=1, max_length=40)

    @property
    def is_paid_tier(self) -> bool:
        return self.tier in {LicenseTier.TIER1_ENTERPRISE, LicenseTier.TIER2_REMEDIATE}


def sanitize_https_url(candidate: str | None) -> str:
    """Enforce strict HTTPS scheme to block javascript:/data: XSS links in reports."""
    raw = (candidate or os.environ.get("QSHIELD_WAITLIST_URL") or "").strip()
    if raw.startswith("https://") and not any(c in raw for c in ('"', "'", "<", ">", " ")):
        return raw
    return DEFAULT_WAITLIST_URL


def _b64url_encode(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def _b64url_decode(segment: str) -> bytes:
    padding = "=" * ((4 - (len(segment) % 4)) % 4)
    return base64.urlsafe_b64decode((segment + padding).encode("ascii"))


def community_default_claims() -> LicenseClaims:
    return LicenseClaims(
        org="Community Edition (100% Offline)",
        tier=LicenseTier.COMMUNITY,
        exp=datetime(2099, 12, 31, tzinfo=UTC),
        max_repos=100,
        key_id="community-free",
    )


def mint_signed_license_token(
    private_key: Ed25519PrivateKey,
    claims: LicenseClaims,
) -> str:
    """Sign a QSL1 offline license token using an injected Ed25519 private key."""
    payload_dict = {
        "org": claims.org,
        "tier": claims.tier.value,
        "exp": claims.exp.astimezone(UTC).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "max_repos": claims.max_repos,
        "key_id": claims.key_id,
    }
    payload_bytes = json.dumps(payload_dict, separators=(",", ":"), sort_keys=True).encode(
        "utf-8"
    )
    signature_bytes = private_key.sign(payload_bytes)
    return f"{_TOKEN_PREFIX}.{_b64url_encode(payload_bytes)}.{_b64url_encode(signature_bytes)}"


def verify_license_token(
    token: str | None,
    public_key_hex: str | None = None,
    now_utc: datetime | None = None,
) -> LicenseClaims:
    """Verify an offline QSL1 Ed25519 license key in <1ms with zero network calls."""
    cleaned_token = (token or os.environ.get("QSHIELD_LICENSE_KEY") or "").strip()
    if not cleaned_token:
        return community_default_claims()

    active_pub_hex = (
        public_key_hex or os.environ.get("QSHIELD_PUBLIC_KEY_HEX") or DEFAULT_PUBLIC_KEY_HEX
    ).strip()
    if len(active_pub_hex) != 64:
        raise LicenseVerificationError(
            "Vendor Ed25519 public key is not configured; cannot verify paid license key."
        )

    parts = cleaned_token.split(".")
    if len(parts) != 3 or parts[0] != _TOKEN_PREFIX:
        raise LicenseVerificationError("Invalid license format; expected QSL1.<payload>.<sig>.")

    try:
        pub_bytes = bytes.fromhex(active_pub_hex)
        pub_key = Ed25519PublicKey.from_public_bytes(pub_bytes)
        payload_bytes = _b64url_decode(parts[1])
        sig_bytes = _b64url_decode(parts[2])
    except (ValueError, TypeError) as exc:
        raise LicenseVerificationError("Malformed base64url or public key encoding.") from exc

    try:
        pub_key.verify(sig_bytes, payload_bytes)
    except InvalidSignature as exc:
        raise LicenseVerificationError(
            "License signature verification failed (key tampered or invalid)."
        ) from exc

    try:
        raw_obj = json.loads(payload_bytes.decode("utf-8"))
        claims = LicenseClaims.model_validate(raw_obj)
    except (UnicodeDecodeError, json.JSONDecodeError, ValidationError) as exc:
        raise LicenseVerificationError(f"Invalid license claims payload: {exc}") from exc

    reference_time = now_utc or datetime.now(UTC)
    exp_utc = claims.exp if claims.exp.tzinfo is not None else claims.exp.replace(tzinfo=UTC)
    if exp_utc <= reference_time:
        raise LicenseVerificationError(
            f"License key for '{claims.org}' expired on {exp_utc.strftime('%Y-%m-%d')}."
        )

    return claims

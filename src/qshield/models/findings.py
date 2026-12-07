from __future__ import annotations

from enum import StrEnum

from pydantic import BaseModel, ConfigDict, Field, field_validator

from qshield.models.cbom import (
    AlgorithmPrimitive,
    CertInPriority,
    CryptoAssetType,
    QuantumReadinessStatus,
)


class AssetScope(StrEnum):
    PRODUCTION = "production"
    NON_PRODUCTION = "non-production"
    DEPENDENCY = "dependency"


class DetectionConfidence(StrEnum):
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"


class FindingSeverity(StrEnum):
    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFO = "info"


class RawFinding(BaseModel):
    model_config = ConfigDict(frozen=True)

    rule_id: str = Field(..., min_length=1)
    algorithm_name: str = Field(..., min_length=1)
    asset_type: CryptoAssetType
    primitive: AlgorithmPrimitive = AlgorithmPrimitive.UNKNOWN
    oid: str | None = None
    parameter_set: str | None = None
    curve: str | None = None
    mode: str | None = None
    key_size: int | None = Field(default=None, ge=0)
    classical_security_level: int | None = Field(default=None, ge=0)
    nist_quantum_level: int = Field(default=0, ge=0, le=5)
    quantum_status: QuantumReadinessStatus
    severity: FindingSeverity
    confidence: DetectionConfidence = DetectionConfidence.HIGH
    scope: AssetScope = AssetScope.PRODUCTION

    file_path: str = Field(..., min_length=1)
    line_number: int | None = Field(default=None, ge=1)
    symbol: str | None = None
    sanitized_snippet: str = ""

    is_public_facing_hint: bool = False
    cert_chain_position: int | None = Field(
        default=None, ge=0, description="0 for leaf cert, >=1 for CA chain"
    )
    cert_subject: str | None = None
    cert_issuer: str | None = None
    cert_not_before: str | None = None
    cert_not_after: str | None = None

    cert_in_priority: CertInPriority = CertInPriority.NOT_APPLICABLE
    chrome_2027_impacted: bool = False
    nist_deprecation_year: int | None = None
    remediation_guidance: str = ""

    @field_validator("file_path")
    @classmethod
    def normalize_posix_path(cls, v: str) -> str:
        normalized = v.replace("\\", "/").strip()
        while normalized.startswith("./"):
            normalized = normalized[2:]
        if not normalized:
            raise ValueError("file_path cannot be empty")
        return normalized



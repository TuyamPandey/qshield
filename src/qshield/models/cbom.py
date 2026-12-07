from __future__ import annotations

from datetime import UTC, datetime
from enum import StrEnum
from typing import Any, Literal
from uuid import uuid4

from pydantic import BaseModel, ConfigDict, Field, field_validator


class CryptoAssetType(StrEnum):
    ALGORITHM = "algorithm"
    CERTIFICATE = "certificate"
    PROTOCOL = "protocol"
    RELATED_CRYPTO_MATERIAL = "related-crypto-material"


class AlgorithmPrimitive(StrEnum):
    AE = "ae"
    BLOCK_CIPHER = "block-cipher"
    COMBINER = "combiner"
    DRBG = "drbg"
    HASH = "hash"
    KDF = "kdf"
    KEM = "kem"
    KEY_AGREE = "key-agree"
    MAC = "mac"
    OTHER = "other"
    PKE = "pke"
    SIGNATURE = "signature"
    STREAM_CIPHER = "stream-cipher"
    UNKNOWN = "unknown"
    XOF = "xof"


class QuantumReadinessStatus(StrEnum):
    QUANTUM_VULNERABLE = "quantum-vulnerable"
    DEPRECATED_PQC_DRAFT = "deprecated-pqc-draft"
    LEGACY_BROKEN_CLASSICAL = "legacy-broken-classical"
    INTERIM_CLASSICAL = "interim-classical-fallback"
    HYBRID_PQC_READY = "hybrid-pqc-ready"
    QUANTUM_SAFE = "quantum-safe"


class CertInPriority(StrEnum):
    P1_IMMEDIATE_PUBLIC = "Priority-1-Immediate-Public-Facing"
    P2_NEAR_TERM_TRUST_ANCHORS = "Priority-2-Near-Term-Trust-Anchors"
    P3_MID_TERM_INTERNAL = "Priority-3-Mid-Term-Internal-Backends"
    P4_LONG_TERM_LOW_RISK = "Priority-4-Long-Term-Legacy-Or-Test"
    NOT_APPLICABLE = "Compliant-No-Action-Required"


_FORBIDDEN_KEY_MARKERS: tuple[str, ...] = (
    "BEGIN PRIVATE KEY",
    "BEGIN RSA PRIVATE",
    "BEGIN EC PRIVATE",
    "BEGIN DSA PRIVATE",
    "BEGIN OPENSSH PRIVATE",
    "BEGIN ENCRYPTED PRIVATE",
    "BEGIN PGP PRIVATE",
)


class AlgorithmProperties(BaseModel):
    model_config = ConfigDict(populate_by_name=True)

    primitive: AlgorithmPrimitive
    parameter_set_identifier: str | None = Field(default=None, alias="parameterSetIdentifier")
    curve: str | None = None
    execution_environment: Literal[
        "software-plain-ram",
        "software-encrypted-ram",
        "software-tee",
        "hsm",
        "tpm",
        "smartcard",
        "other",
        "unknown",
    ] = Field(default="software-plain-ram", alias="executionEnvironment")
    mode: str | None = None
    padding: str | None = None
    classical_security_level: int | None = Field(
        default=None, ge=0, alias="classicalSecurityLevel"
    )
    nist_quantum_security_level: int = Field(
        default=0, ge=0, le=5, alias="nistQuantumSecurityLevel"
    )


class CertificateProperties(BaseModel):
    model_config = ConfigDict(populate_by_name=True)

    subject_name: str | None = Field(default=None, alias="subjectName")
    issuer_name: str | None = Field(default=None, alias="issuerName")
    not_valid_before: str | None = Field(default=None, alias="notValidBefore")
    not_valid_after: str | None = Field(default=None, alias="notValidAfter")
    signature_algorithm_ref: str | None = Field(default=None, alias="signatureAlgorithmRef")
    subject_public_key_ref: str | None = Field(default=None, alias="subjectPublicKeyRef")
    certificate_format: str | None = Field(default="X.509", alias="certificateFormat")
    certificate_extension: str | None = Field(default=None, alias="certificateExtension")


class ProtocolProperties(BaseModel):
    model_config = ConfigDict(populate_by_name=True)

    type: Literal["tls", "ssh", "ipsec", "ike", "sstp", "wpa", "other", "unknown"]
    version: str | None = None


class RelatedCryptoMaterialProperties(BaseModel):
    model_config = ConfigDict(populate_by_name=True)

    type: Literal[
        "private-key",
        "public-key",
        "secret-key",
        "key",
        "token",
        "password",
        "digest",
        "initialization-vector",
        "nonce",
        "seed",
        "salt",
        "shared-secret",
        "other",
        "unknown",
    ]
    size: int | None = Field(default=None, ge=0)
    format: str | None = None


class CryptoProperties(BaseModel):
    model_config = ConfigDict(populate_by_name=True)

    asset_type: CryptoAssetType = Field(..., alias="assetType")
    algorithm_properties: AlgorithmProperties | None = Field(
        default=None, alias="algorithmProperties"
    )
    certificate_properties: CertificateProperties | None = Field(
        default=None, alias="certificateProperties"
    )
    protocol_properties: ProtocolProperties | None = Field(
        default=None, alias="protocolProperties"
    )
    related_crypto_material_properties: RelatedCryptoMaterialProperties | None = Field(
        default=None, alias="relatedCryptoMaterialProperties"
    )
    oid: str | None = None


class PropertyItem(BaseModel):
    name: str = Field(..., min_length=1)
    value: str

    @field_validator("value")
    @classmethod
    def block_private_key_leakage(cls, v: str) -> str:
        upper_val = v.upper()
        if any(marker in upper_val for marker in _FORBIDDEN_KEY_MARKERS):
            raise ValueError("SECURITY VIOLATION: Raw private key material detected in CBOM.")
        return v


class EvidenceOccurrence(BaseModel):
    model_config = ConfigDict(populate_by_name=True)

    location: str = Field(..., min_length=1)
    line: int | None = Field(default=None, ge=1)
    symbol: str | None = None
    additional_context: str | None = Field(default=None, alias="additionalContext")


class ComponentEvidence(BaseModel):
    occurrences: list[EvidenceOccurrence]


class CbomComponent(BaseModel):
    model_config = ConfigDict(populate_by_name=True)

    type: Literal["cryptographic-asset"] = "cryptographic-asset"
    bom_ref: str = Field(..., alias="bom-ref", min_length=1)
    name: str = Field(..., min_length=1)
    crypto_properties: CryptoProperties = Field(..., alias="cryptoProperties")
    evidence: ComponentEvidence | None = None
    properties: list[PropertyItem] | None = None


class ToolComponent(BaseModel):
    type: Literal["application"] = "application"
    name: str = "qshield"
    version: str = "0.1.0"


class MetadataTools(BaseModel):
    components: list[ToolComponent] = Field(default_factory=lambda: [ToolComponent()])


class BomMetadata(BaseModel):
    timestamp: str = Field(
        default_factory=lambda: datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")
    )
    tools: MetadataTools = Field(default_factory=MetadataTools)


class CbomDocument(BaseModel):
    model_config = ConfigDict(populate_by_name=True)

    bom_format: Literal["CycloneDX"] = Field(default="CycloneDX", alias="bomFormat")
    spec_version: Literal["1.6"] = Field(default="1.6", alias="specVersion")
    serial_number: str = Field(
        default_factory=lambda: f"urn:uuid:{uuid4()}",
        alias="serialNumber",
        pattern=r"^urn:uuid:[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$",
    )
    version: int = Field(default=1, ge=1)
    metadata: BomMetadata = Field(default_factory=BomMetadata)
    components: list[CbomComponent] = Field(default_factory=list)

    def to_cyclonedx_dict(self) -> dict[str, Any]:
        """Serialize to CycloneDX 1.6 dict, omitting None values per JSON Schema Draft-07."""
        return self.model_dump(mode="json", by_alias=True, exclude_none=True)



from __future__ import annotations

import json
from pathlib import Path

import pytest
from pydantic import ValidationError

from qshield.exporters.cyclonedx_json import export_cbom_json
from qshield.models.cbom import (
    AlgorithmPrimitive,
    AlgorithmProperties,
    CbomComponent,
    CbomDocument,
    CertificateProperties,
    ComponentEvidence,
    CryptoAssetType,
    CryptoProperties,
    EvidenceOccurrence,
    PropertyItem,
    ProtocolProperties,
)


def test_cbom_validates_against_official_cyclonedx_1_6_schema(tmp_path: Path) -> None:
    doc = CbomDocument(
        components=[
            CbomComponent(
                bom_ref="crypto/algorithm/ecdsa-secp256r1",
                name="ECDSA-P256",
                crypto_properties=CryptoProperties(
                    asset_type=CryptoAssetType.ALGORITHM,
                    algorithm_properties=AlgorithmProperties(
                        primitive=AlgorithmPrimitive.SIGNATURE,
                        curve="secp256r1",
                        classical_security_level=128,
                        nist_quantum_security_level=0,
                    ),
                    oid="1.2.840.10045.3.1.7",
                ),
                evidence=ComponentEvidence(
                    occurrences=[
                        EvidenceOccurrence(
                            location="app/auth/jwt_signer.py",
                            line=42,
                            symbol="generate_signing_key",
                        )
                    ]
                ),
                properties=[
                    PropertyItem(
                        name="qshield:quantumStatus",
                        value="quantum-vulnerable",
                    ),
                    PropertyItem(
                        name="qshield:certInPriority",
                        value="Priority-1-Immediate-Public-Facing",
                    ),
                ],
            ),
            CbomComponent(
                bom_ref="crypto/algorithm/aes-256-gcm",
                name="AES-256-GCM",
                crypto_properties=CryptoProperties(
                    asset_type=CryptoAssetType.ALGORITHM,
                    algorithm_properties=AlgorithmProperties(
                        primitive=AlgorithmPrimitive.AE,
                        parameter_set_identifier="256",
                        mode="gcm",
                        classical_security_level=256,
                        nist_quantum_security_level=5,
                    ),
                ),
            ),
            CbomComponent(
                bom_ref="crypto/certificate/api-leaf-cert",
                name="CN=api.example.in",
                crypto_properties=CryptoProperties(
                    asset_type=CryptoAssetType.CERTIFICATE,
                    certificate_properties=CertificateProperties(
                        subject_name="CN=api.example.in",
                        issuer_name="CN=Example P-256 Intermediate CA",
                        not_valid_before="2026-01-01T00:00:00Z",
                        not_valid_after="2027-06-01T00:00:00Z",
                        signature_algorithm_ref="crypto/algorithm/ecdsa-secp256r1",
                        certificate_format="X.509",
                        certificate_extension="pem",
                    ),
                ),
            ),
            CbomComponent(
                bom_ref="crypto/protocol/tls-1.3",
                name="TLS-1.3",
                crypto_properties=CryptoProperties(
                    asset_type=CryptoAssetType.PROTOCOL,
                    protocol_properties=ProtocolProperties(
                        type="tls",
                        version="1.3",
                    ),
                ),
            ),
        ]
    )

    out_file = tmp_path / "cbom.json"
    rendered = export_cbom_json(doc, output_path=out_file)

    assert out_file.is_file()
    parsed = json.loads(rendered)
    assert parsed["bomFormat"] == "CycloneDX"
    assert parsed["specVersion"] == "1.6"
    assert len(parsed["components"]) == 4


def test_property_item_blocks_private_key_injection() -> None:
    with pytest.raises(ValidationError):
        PropertyItem(
            name="qshield:rawKey",
            value="-----BEGIN PRIVATE KEY-----MIIEvQIBADANBgkqhkiG9w0BAQEFAASC",
        )



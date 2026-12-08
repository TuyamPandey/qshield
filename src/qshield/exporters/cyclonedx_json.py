from __future__ import annotations

import json
import os
from pathlib import Path
from typing import Any

from jsonschema import Draft7Validator
from referencing import Registry, Resource
from referencing.jsonschema import DRAFT7

from qshield.models.cbom import CbomDocument
from qshield.security.sanitizer import assert_payload_is_secret_free


class CbomSchemaValidationError(ValueError):
    """Raised when generated CBOM JSON violates the official CycloneDX 1.6 JSON Schema."""


def _resolve_schema_dir(explicit_dir: Path | None = None) -> Path:
    if explicit_dir is not None:
        return explicit_dir
    env_dir = os.environ.get("QSHIELD_SCHEMA_DIR", "").strip()
    if env_dir:
        return Path(env_dir)
    bundled_dir = Path(__file__).resolve().parents[1] / "schemas"
    if (bundled_dir / "bom-1.6.schema.json").is_file():
        return bundled_dir
    return Path(__file__).resolve().parents[3] / "schemas"


def _build_offline_schema_validator(schema_dir: Path | None = None) -> Draft7Validator:
    target_dir = _resolve_schema_dir(schema_dir)
    bom_path = target_dir / "bom-1.6.schema.json"
    spdx_path = target_dir / "spdx.schema.json"
    jsf_path = target_dir / "jsf-0.82.schema.json"

    for required in (bom_path, spdx_path, jsf_path):
        if not required.is_file():
            raise FileNotFoundError(
                f"Missing official CycloneDX schema file: {required}. "
                "Download bom-1.6.schema.json, spdx.schema.json, and jsf-0.82.schema.json."
            )

    bom_schema: dict[str, Any] = json.loads(bom_path.read_text(encoding="utf-8"))
    spdx_schema: dict[str, Any] = json.loads(spdx_path.read_text(encoding="utf-8"))
    jsf_schema: dict[str, Any] = json.loads(jsf_path.read_text(encoding="utf-8"))

    registry: Registry[Any] = Registry().with_resources(
        [
            (
                "http://cyclonedx.org/schema/bom-1.6.schema.json",
                Resource.from_contents(bom_schema, default_specification=DRAFT7),
            ),
            (
                "http://cyclonedx.org/schema/spdx.schema.json",
                Resource.from_contents(spdx_schema, default_specification=DRAFT7),
            ),
            (
                "http://cyclonedx.org/schema/jsf-0.82.schema.json",
                Resource.from_contents(jsf_schema, default_specification=DRAFT7),
            ),
        ]
    )
    return Draft7Validator(bom_schema, registry=registry)


def validate_cbom_payload(payload: dict[str, Any], schema_dir: Path | None = None) -> None:
    validator = _build_offline_schema_validator(schema_dir=schema_dir)
    errors = sorted(validator.iter_errors(payload), key=lambda err: list(err.absolute_path))
    if errors:
        first = errors[0]
        json_path = ".".join(str(p) for p in first.absolute_path) or "<root>"
        raise CbomSchemaValidationError(
            f"CycloneDX 1.6 schema violation at '{json_path}': {first.message}"
        )


def export_cbom_json(
    document: CbomDocument,
    output_path: Path | None = None,
    schema_dir: Path | None = None,
) -> str:
    """Validate against ECMA-424 CycloneDX 1.6, enforce zero-secret egress, and export JSON."""
    payload = document.to_cyclonedx_dict()
    validate_cbom_payload(payload, schema_dir=schema_dir)

    serialized = json.dumps(payload, indent=2, ensure_ascii=False)
    assert_payload_is_secret_free(serialized)

    if output_path is not None:
        output_path.parent.mkdir(parents=True, exist_ok=True)
        output_path.write_text(serialized + "\n", encoding="utf-8")

    return serialized



"""Build the public, hash-bound executable protocol operator catalog."""

from __future__ import annotations

import argparse
import json
from pathlib import Path
import sys

REPOSITORY_ROOT = Path(__file__).resolve().parents[2]
SOURCE_ROOT = REPOSITORY_ROOT / "src"
if str(SOURCE_ROOT) not in sys.path:
    sys.path.insert(0, str(SOURCE_ROOT))

from sylph_tr.generation.executable_protocol_operator import (
    executable_operator_catalog,
)


def _validate_operator(operator: object, schema: dict) -> list[str]:
    """Validate the closed catalog surface without an optional dependency."""

    if not isinstance(operator, dict):
        return ["operator is not an object"]
    required = set(schema.get("required", []))
    properties = set(schema.get("properties", {}))
    errors: list[str] = []
    if set(operator) - properties:
        errors.append(f"unexpected fields: {sorted(set(operator) - properties)}")
    if required - set(operator):
        errors.append(f"missing fields: {sorted(required - set(operator))}")
    if operator.get("schema_version") != "sylph-tr.executable-protocol-operator/1.0":
        errors.append("unsupported schema_version")
    constructor = operator.get("ir_constructor")
    if not isinstance(constructor, dict) or constructor.get("deterministic") is not True:
        errors.append("constructor is not deterministic")
    if isinstance(constructor, dict) and constructor.get("llm_code_accepted") is not False:
        errors.append("constructor accepts LLM code")
    source_hash = operator.get("source_hash")
    if not isinstance(source_hash, str) or len(source_hash) != 64:
        errors.append("source_hash is invalid")
    ports = operator.get("composition_ports")
    if not isinstance(ports, dict) or any(
        not isinstance(port, dict)
        or port.get("direction") not in {"in", "out"}
        or not isinstance(port.get("type"), str)
        for port in ports.values()
    ):
        errors.append("composition port is invalid")
    return errors


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument(
        "--schema",
        type=Path,
        default=Path("schemas/executable-protocol-operator.schema.json"),
    )
    args = parser.parse_args()
    schema = json.loads(args.schema.read_text(encoding="utf-8"))
    catalog = executable_operator_catalog()
    errors = [
        f"{operator.get('operator_id', '<unknown>')}: {error}"
        for operator in catalog["operators"]
        for error in _validate_operator(operator, schema)
    ]
    if errors:
        raise SystemExit("operator schema validation failed: " + "; ".join(errors))
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(
        json.dumps(catalog, ensure_ascii=False, indent=2) + "\n",
        encoding="utf-8",
        newline="\n",
    )
    print(
        json.dumps(
            {
                "output": str(args.output),
                "operator_count": len(catalog["operators"]),
                "catalog_sha256": catalog["catalog_sha256"],
            },
            ensure_ascii=False,
        )
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

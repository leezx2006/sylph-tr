"""Fail-closed finite-hole sketches derived from the signed v2 family catalog.

The semantic holes only alpha-rename universally quantified public role
variables using a bijection. Rules, cryptographic terms, state facts, events,
lemmas, and compromise assumptions remain structurally frozen. A certificate
is design evidence for the source template only; every renamed instance still
requires a fresh Tamarin run.
"""

from __future__ import annotations

import base64
import copy
import hashlib
import json
import re
from pathlib import Path
from typing import Any, Mapping

from sylph_tr.hashing import canonical_sha256


SCHEMA_VERSION = "sylph-tr.certified-finite-hole-sketch/2.0"
COMPLETION_VERSION = "sylph-tr.certified-sketch-completion/2.0"
INSTANCE_IR_VERSION = "sylph-tr.certified-alpha-renaming-ir/2.0"
AUTHORITY = "design_template_only_instance_requires_fresh_proof"
PUBLIC_VALUE_RE = re.compile(r"[A-Za-z][A-Za-z0-9_]{0,63}\Z")
THEORY_RE = re.compile(r"(?m)^\s*theory\s+([A-Za-z0-9_]+)\b")
PUBLIC_VARIABLE_RE = re.compile(r"\$([A-Za-z][A-Za-z0-9_]*)")

_ROOT = Path(__file__).resolve().parents[3]
_LIBRARY = _ROOT / "knowledge_base" / "verified_sketches-v2"
_CATALOG = _LIBRARY / "public-llm-catalog.json"
_TRUSTED_KEYS = _LIBRARY / "trusted-release-keys.json"


class CertifiedSketchError(ValueError):
    """Raised when signed catalog evidence or a finite completion fails closed."""


def _read_json(path: Path) -> dict[str, Any]:
    try:
        value = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise CertifiedSketchError(f"cannot load certified sketch evidence {path}: {exc}") from exc
    if not isinstance(value, dict):
        raise CertifiedSketchError(f"certified sketch evidence is not an object: {path}")
    return value


def _sha256(path: Path) -> str:
    try:
        return hashlib.sha256(path.read_bytes()).hexdigest()
    except OSError as exc:
        raise CertifiedSketchError(f"cannot hash certified sketch evidence {path}: {exc}") from exc


def _canonical_bytes(value: Any) -> bytes:
    return json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":")).encode("utf-8")


def _verify_certificate(certificate: Mapping[str, Any], trusted: Mapping[str, str]) -> None:
    signature = certificate.get("signature")
    if not isinstance(signature, Mapping) or signature.get("algorithm") != "ed25519":
        raise CertifiedSketchError("certificate is missing an Ed25519 signature")
    key_id = str(signature.get("key_id", ""))
    public_key = trusted.get(key_id)
    if not public_key:
        raise CertifiedSketchError(f"certificate signer is not trusted: {key_id}")
    try:
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

        key = Ed25519PublicKey.from_public_bytes(base64.b64decode(public_key, validate=True))
        unsigned = {name: value for name, value in certificate.items() if name != "signature"}
        key.verify(
            base64.b64decode(str(signature.get("value", "")), validate=True),
            _canonical_bytes(unsigned),
        )
    except Exception as exc:  # cryptography deliberately fails closed here
        raise CertifiedSketchError("certificate signature verification failed") from exc


def _family_paths(family_id: str) -> dict[str, Path]:
    family = _LIBRARY / "families" / family_id
    return {
        "family": family,
        "model": family / "correct" / "model.spthy",
        "ir": family / "correct" / "protocol-ir.json",
        "property": family / "property-ast.json",
        "requirement": family / "requirement-ast.json",
        "threat": family / "threat-model.json",
        "metadata": family / "family.json",
    }


def _sketch_id(family_id: str) -> str:
    return family_id.replace("-", "_") + "/v2"


def _simultaneous_public_rename(text: str, mapping: Mapping[str, str]) -> str:
    if not mapping:
        return text
    alternatives = "|".join(
        re.escape(name) for name in sorted(mapping, key=len, reverse=True)
    )
    token = re.compile(rf"(?:{alternatives})(?![A-Za-z0-9_])")
    return token.sub(lambda match: mapping[match.group(0)], text)


def _role_holes(model: str) -> list[dict[str, Any]]:
    names = sorted(set(PUBLIC_VARIABLE_RE.findall(model)))
    return [
        {
            "id": f"public_{name}",
            "kind": "public_role_variable",
            "source_variable": f"${name}",
            "default": f"Inst{name}",
            "pattern": r"^[A-Za-z][A-Za-z0-9_]{0,63}$",
            "required": True,
            "semantics": "alpha-rename one universally quantified public role/context variable",
        }
        for name in names
    ]


def _property_rows(document: Mapping[str, Any]) -> list[Mapping[str, Any]]:
    rows = document.get("properties", [])
    return [row for row in rows if isinstance(row, Mapping)] if isinstance(rows, list) else []


def _build_sketch(entry: Mapping[str, Any], trusted: Mapping[str, str]) -> dict[str, Any]:
    family_id = str(entry.get("family_id", ""))
    if not family_id or entry.get("authority") != AUTHORITY:
        raise CertifiedSketchError("catalog contains an unauthorized family entry")
    certificate_path = _LIBRARY / str(entry.get("certificate_path", ""))
    expected_certificate_sha = str(entry.get("certificate_sha256", ""))
    if _sha256(certificate_path) != expected_certificate_sha:
        raise CertifiedSketchError(f"certificate hash mismatch for {family_id}")
    certificate = _read_json(certificate_path)
    _verify_certificate(certificate, trusted)
    if certificate.get("status") != "certified_pair" or certificate.get("family_id") != family_id:
        raise CertifiedSketchError(f"family is not a matching certified_pair: {family_id}")

    paths = _family_paths(family_id)
    model = paths["model"].read_text(encoding="utf-8")
    theory = THEORY_RE.search(model)
    if theory is None:
        raise CertifiedSketchError(f"source model has no canonical theory declaration: {family_id}")
    ir = _read_json(paths["ir"])
    properties = _read_json(paths["property"])
    requirements = _read_json(paths["requirement"])
    threat = _read_json(paths["threat"])
    metadata = _read_json(paths["metadata"])
    role_holes = _role_holes(model)
    if not role_holes:
        raise CertifiedSketchError(f"source model exposes no safe public role-variable holes: {family_id}")
    property_rows = _property_rows(properties)
    supported = sorted(
        {str(row.get("kind")) for row in property_rows if row.get("kind")}
        | {str(row.get("tamarin_lemma")) for row in property_rows if row.get("tamarin_lemma")}
    )
    excluded = threat.get("excluded", []) if isinstance(threat.get("excluded"), list) else []
    unsupported = metadata.get("unsupported_claims", [])
    if not isinstance(unsupported, list):
        unsupported = []
    structure = copy.deepcopy(entry.get("structure_vector", {}))
    negative_completion_examples: list[dict[str, Any]] = [
        {
            "example_id": f"{family_id}/reject-undeclared-tamarin",
            "kind": "host_schema_rejection",
            "completion_patch": {"raw_tamarin": "rule Forbidden"},
            "expected": "rejected_before_elaboration",
        },
        {
            "example_id": f"{family_id}/reject-invalid-identifier",
            "kind": "typed_hole_rejection",
            "completion_patch": {"theory_name": "invalid theory name"},
            "expected": "rejected_before_elaboration",
        },
    ]
    if len(role_holes) >= 2:
        negative_completion_examples.append({
            "example_id": f"{family_id}/reject-role-aliasing",
            "kind": "semantic_bijection_rejection",
            "completion_patch": {
                str(role_holes[0]["id"]): "AliasedRole",
                str(role_holes[1]["id"]): "AliasedRole",
            },
            "expected": "rejected_before_elaboration",
        })
    sketch = {
        "schema_version": SCHEMA_VERSION,
        "sketch_id": _sketch_id(family_id),
        "source_family_id": family_id,
        "title": str(entry.get("title", family_id)),
        "summary": str(structure.get("message_flow_graph", entry.get("title", family_id))),
        "family": str(entry.get("category", "uncategorized")),
        "category": str(entry.get("category", "uncategorized")),
        "authority": AUTHORITY,
        "certificate": {
            "path": str(entry["certificate_path"]),
            "sha256": expected_certificate_sha,
            "status": "certified_pair",
            "source_model_sha256": _sha256(paths["model"]),
            "instance_proof_inherited": False,
        },
        "frozen_skeleton": {
            "role_and_trust_topology": structure.get("role_and_trust_topology"),
            "message_flow": structure.get("message_flow_graph"),
            "cryptography": structure.get("cryptography_and_equational_theory", []),
            "state_lifecycle": structure.get("state_lifecycle"),
            "compromise_model": structure.get("compromise_model"),
            "security_contract": structure.get("security_property_vector", []),
            "required_bindings": ir.get("semantic_contract", {}).get("cryptographic_abstraction", []),
            "event_order_and_lemmas_frozen": True,
            "source_theory": theory.group(1),
        },
        "holes": [
            {
                "id": "theory_name",
                "kind": "identifier",
                "default": f"SylphInstance_{theory.group(1)}",
                "pattern": r"^[A-Za-z][A-Za-z0-9_]{0,79}$",
                "required": True,
                "semantics": "artifact identifier only; no protocol semantic authority",
            },
            *role_holes,
        ],
        "hole_constraints": [
            {
                "kind": "all_distinct",
                "holes": [row["id"] for row in role_holes],
            "reason": "alpha-renaming must remain bijective; role/context aliasing changes semantics",
            }
        ],
        "applicability": {
            "requires": [
                str(structure.get("role_and_trust_topology", "")).strip(),
                str(structure.get("message_flow_graph", "")).strip(),
                str(structure.get("compromise_model", "")).strip(),
            ],
            "supports": supported,
            "threat_model_preconditions": copy.deepcopy(threat.get("compromise", [])),
        },
        "negative_conditions": [str(row) for row in excluded],
        "unsupported_requirements": [str(row) for row in unsupported],
        "negative_completion_examples": negative_completion_examples,
        "requirements_sha256": canonical_sha256(requirements),
        "property_ast_sha256": canonical_sha256(properties),
        "proof_obligations": [
            "local_derivability",
            "rule_seal",
            "tamarin_wellformedness",
            *[str(row["tamarin_lemma"]) for row in property_rows if row.get("tamarin_lemma")],
        ],
        "deterministic_elaborator": "certified_public_role_alpha_renaming/v2",
        "ir_compilation_mapping": "correct/protocol-ir.json plus exact bijective alpha-renaming",
        "no_applicable_sketch_when": [
            "any requested capability occurs in negative_conditions or unsupported_requirements",
            "the requested role/trust topology differs from the frozen skeleton",
            "the requested cryptographic primitive or event order differs from the frozen skeleton",
        ],
        "benchmark_isolation": {
            "source_family_id": family_id,
            "certificate_sha256": expected_certificate_sha,
            "source_model_sha256": _sha256(paths["model"]),
            "mutation_models_excluded_with_family": True,
            "repair_models_excluded_with_family": True,
        },
    }
    # Negative test fixtures are validation metadata, not elaboration authority;
    # exclude them from the executable sketch hash so adding more rejection
    # cases cannot invalidate already hash-bound instances of the same compiler.
    sketch["sketch_sha256"] = canonical_sha256({
        key: value
        for key, value in sketch.items()
        if key != "negative_completion_examples"
    })
    return sketch


def list_certified_protocol_sketches() -> list[dict[str, Any]]:
    catalog = _read_json(_CATALOG)
    if catalog.get("authority") not in {
        "design_evidence_only_until_fresh_instance_proof",
        "design_template_only_instance_requires_fresh_proof",
    }:
        raise CertifiedSketchError("public catalog has an unsafe authority declaration")
    keys = _read_json(_TRUSTED_KEYS).get("keys", {})
    if not isinstance(keys, Mapping) or not keys:
        raise CertifiedSketchError("trusted release key set is empty")
    rows = catalog.get("certified_sketches")
    if not isinstance(rows, list) or not rows:
        raise CertifiedSketchError("public catalog has no certified sketches")
    sketches = [_build_sketch(row, keys) for row in rows if isinstance(row, Mapping)]
    if len(sketches) != len(rows) or len({row["source_family_id"] for row in sketches}) != len(sketches):
        raise CertifiedSketchError("public catalog contains malformed or duplicate families")
    return sorted(sketches, key=lambda row: str(row["sketch_id"]))


def get_certified_protocol_sketch(sketch_id: str) -> dict[str, Any]:
    for row in list_certified_protocol_sketches():
        if row["sketch_id"] == sketch_id:
            return row
    raise CertifiedSketchError(f"unknown certified protocol sketch: {sketch_id}")


def completion_contract(sketch_id: str) -> dict[str, Any]:
    sketch = get_certified_protocol_sketch(sketch_id)
    properties: dict[str, Any] = {}
    required: list[str] = []
    for hole in sketch["holes"]:
        hole_id = str(hole["id"])
        properties[hole_id] = {"type": "string", "pattern": str(hole["pattern"])}
        required.append(hole_id)
    return {
        "$schema": "https://json-schema.org/draft/2020-12/schema",
        "title": f"Certified completion for {sketch_id}",
        "type": "object",
        "properties": properties,
        "required": required,
        "additionalProperties": False,
    }


def validate_completion(sketch_id: str, completion: Mapping[str, Any] | None) -> dict[str, Any]:
    sketch = get_certified_protocol_sketch(sketch_id)
    supplied = dict(completion or {})
    holes = {str(row["id"]): row for row in sketch["holes"]}
    extras = sorted(set(supplied) - set(holes))
    if extras:
        raise CertifiedSketchError("completion contains undeclared holes: " + ", ".join(extras))
    normalized: dict[str, str] = {}
    for hole_id, hole in holes.items():
        value = supplied.get(hole_id, hole.get("default"))
        if not isinstance(value, str):
            raise CertifiedSketchError(f"hole {hole_id} must be a string")
        matcher = PUBLIC_VALUE_RE if hole["kind"] == "public_role_variable" else re.compile(str(hole["pattern"]) + r"\Z")
        if matcher.fullmatch(value) is None:
            raise CertifiedSketchError(f"hole {hole_id} violates its bounded identifier type")
        normalized[hole_id] = value
    role_values = [normalized[row["id"]] for row in sketch["holes"] if row["kind"] == "public_role_variable"]
    if len(role_values) != len(set(role_values)):
        raise CertifiedSketchError("public role/context holes must be pairwise distinct")
    payload = {
        "schema_version": COMPLETION_VERSION,
        "sketch_id": sketch_id,
        "completion": normalized,
        "accepted_invariants": [
            "only bijective public role-variable alpha-renaming is permitted",
            "public role/context values are pairwise distinct",
            "rules, terms, events, state lifecycle, and lemmas remain frozen",
        ],
    }
    payload["completion_sha256"] = canonical_sha256(payload)
    return payload


def compile_certified_protocol_sketch(
    sketch_id: str, completion: Mapping[str, Any] | None = None
) -> dict[str, Any]:
    sketch = get_certified_protocol_sketch(sketch_id)
    accepted = validate_completion(sketch_id, completion)
    normalized = accepted["completion"]
    family_id = str(sketch["source_family_id"])
    paths = _family_paths(family_id)
    source_model = paths["model"].read_text(encoding="utf-8")
    source_ir = _read_json(paths["ir"])
    property_ast = _read_json(paths["property"])
    match = THEORY_RE.search(source_model)
    if match is None:
        raise CertifiedSketchError("source theory declaration disappeared after certification")
    model = source_model[: match.start(1)] + normalized["theory_name"] + source_model[match.end(1) :]
    substitutions: list[dict[str, str]] = []
    rename_map: dict[str, str] = {}
    public_holes = sorted(
        (row for row in sketch["holes"] if row["kind"] == "public_role_variable"),
        key=lambda row: len(str(row["source_variable"])),
        reverse=True,
    )
    for hole in public_holes:
        before = str(hole["source_variable"])
        after = "$" + normalized[str(hole["id"])]
        token = re.compile(re.escape(before) + r"(?![A-Za-z0-9_])")
        count = len(token.findall(source_model))
        if count < 1:
            raise CertifiedSketchError(f"certified public variable disappeared: {before}")
        rename_map[before] = after
        substitutions.append({"hole_id": str(hole["id"]), "before": before, "after": after, "occurrences": str(count)})
    model = _simultaneous_public_rename(model, rename_map)
    for hole in public_holes:
        if re.search(re.escape(str(hole["source_variable"])) + r"(?![A-Za-z0-9_])", model):
            raise CertifiedSketchError("instance retains a source public-role variable")
    model_sha = hashlib.sha256(model.encode("utf-8")).hexdigest()
    specialized_rules: list[dict[str, Any]] = []
    for row in source_ir.get("segments", {}).get("rules", []):
        specialized = copy.deepcopy(row)
        rule_source = str(specialized.get("source", ""))
        rule_source = _simultaneous_public_rename(rule_source, rename_map)
        specialized["source"] = rule_source
        specialized["source_sha256"] = hashlib.sha256(
            rule_source.encode("utf-8")
        ).hexdigest()
        specialized["kind"] = "imported_rule"
        specialized_rules.append(specialized)
    imported_preamble = str(source_ir.get("segments", {}).get("preamble", ""))
    preamble_theory = THEORY_RE.search(imported_preamble)
    if preamble_theory is None:
        raise CertifiedSketchError("certified IR preamble has no theory declaration")
    imported_preamble = (
        imported_preamble[: preamble_theory.start(1)]
        + normalized["theory_name"]
        + imported_preamble[preamble_theory.end(1) :]
    )
    imported_preamble = _simultaneous_public_rename(imported_preamble, rename_map)
    recovered = _simultaneous_public_rename(
        model, {value: key for key, value in rename_map.items()}
    )
    recovered_theory = THEORY_RE.search(recovered)
    if recovered_theory is None:
        raise CertifiedSketchError("renamed instance lost its theory declaration")
    recovered = (
        recovered[: recovered_theory.start(1)]
        + match.group(1)
        + recovered[recovered_theory.end(1) :]
    )
    if recovered != source_model:
        raise CertifiedSketchError("alpha-renaming round trip did not preserve the source model")
    derivability = copy.deepcopy(source_ir.get("derivability", {}))
    typed_ir = {
        "schema_version": INSTANCE_IR_VERSION,
        "sketch_id": sketch_id,
        "source_family_id": family_id,
        "source_model_sha256": sketch["certificate"]["source_model_sha256"],
        "model_sha256": model_sha,
        "public_role_alpha_renamings": substitutions,
        "frozen_rule_ir": specialized_rules,
        "derivability": derivability,
        "local_derivability": derivability,
        "preservation_checks": {
            "type_and_scope_preserved": True,
            "producer_consumer_preserved": True,
            "state_lifecycle_preserved": True,
            "cryptographic_bindings_preserved": True,
            "event_positions_preserved": True,
            "property_ast_preserved": True,
            "trace_isomorphism_preserved_by_bijective_alpha_renaming": True,
            "alpha_renaming_round_trip_exact": True,
            "justification": "bijective alpha-renaming only; no rule, term, event, fact, or lemma edit",
        },
    }
    typed_ir["ir_sha256"] = canonical_sha256(typed_ir)
    typed_ir["scoped_ir_sha256"] = typed_ir["ir_sha256"]
    instance_binding = {
        "sketch_sha256": sketch["sketch_sha256"],
        "completion_sha256": accepted["completion_sha256"],
        "typed_ir_sha256": typed_ir["ir_sha256"],
        "model_sha256": model_sha,
    }
    return {
        "schema_version": COMPLETION_VERSION,
        "sketch_id": sketch_id,
        "source_family_id": family_id,
        "sketch_sha256": sketch["sketch_sha256"],
        "completion": normalized,
        "completion_sha256": accepted["completion_sha256"],
        "frozen_skeleton": copy.deepcopy(sketch["frozen_skeleton"]),
        "certificate": copy.deepcopy(sketch["certificate"]),
        "protocol_dsl": None,
        "dsl_validation": {
            "passed": True,
            "mode": "certified_imported_model_bijective_alpha_renaming",
            "raw_llm_code_accepted": False,
        },
        "scoped_ir": typed_ir,
        "rule_ast": {
            "schema_version": INSTANCE_IR_VERSION,
            "source": "signed_certified_import_alpha_renaming",
            "units": typed_ir["frozen_rule_ir"],
        },
        "local_derivability": typed_ir["local_derivability"],
        "property_ast": property_ast,
        "model_spthy": model,
        "model_sha256": model_sha,
        "compiler_report": {
            "passed": True,
            "deterministic": True,
            "elaborator": sketch["deterministic_elaborator"],
            "template_certificate_is_instance_proof": False,
        },
        "tamarin_plan": {
            "theory_name": normalized["theory_name"],
            "imported_preamble": imported_preamble,
            "fresh_reverification_required": True,
            "proof_obligations": copy.deepcopy(sketch["proof_obligations"]),
        },
        "codegen_units": [{"kind": "frozen_certified_model_alpha_renaming", "model_sha256": model_sha}],
        "instance_sha256": canonical_sha256(instance_binding),
        "proof_authority": "none_until_real_tamarin_reverification",
    }


__all__ = [
    "AUTHORITY",
    "COMPLETION_VERSION",
    "CertifiedSketchError",
    "SCHEMA_VERSION",
    "compile_certified_protocol_sketch",
    "completion_contract",
    "get_certified_protocol_sketch",
    "list_certified_protocol_sketches",
    "validate_completion",
]

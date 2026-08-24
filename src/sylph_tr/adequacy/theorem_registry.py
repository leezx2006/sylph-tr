"""Machine-readable mapping from Lean obligations to firewall invariants."""

from __future__ import annotations

from copy import deepcopy
import hashlib
import json
from pathlib import Path
from typing import Any


THEOREM_REGISTRY_SCHEMA_VERSION = "sylph-tr.semantic-adequacy-theorems/1.0"

_ENGINEERING = {
    "T1": {
        "invariant": "The requirement contract is built outside the candidate-generation context.",
        "runtime_component": "candidate_independence",
        "failure_mode": "A candidate-derived oracle can reproduce the same correlated drift.",
    },
    "T2": {
        "invariant": "Acceptance requires every declared component verdict to be exactly pass.",
        "runtime_component": "certificate_composition",
        "failure_mode": "Unknown, missing, failure, or provenance error must never be truthy.",
    },
    "T3": {
        "invariant": "Only a validated finite requirement-contract predicate is evaluated.",
        "runtime_component": "contract_anchor",
        "failure_mode": "An unchecked compiler or malformed contract changes the predicate being certified.",
    },
    "T4": {
        "invariant": "Semantic slots use structural term paths and equality, not identifier spelling.",
        "runtime_component": "bindings",
        "failure_mode": "Name-based checks can reject alpha-renaming or accept consistent semantic redirection.",
    },
    "T5": {
        "invariant": "Candidate compromise exceptions must be contained in the independently allowed boundary.",
        "runtime_component": "exceptions",
        "failure_mode": "A widened exception silently weakens a verified security property.",
    },
    "T6": {
        "invariant": "A required positive result is backed by a source-bound executable witness.",
        "runtime_component": "required_traces",
        "failure_mode": "Universal-only proof success may be vacuous.",
    },
    "T7": {
        "invariant": "Commit identity, session, payload, and freshness fields are bound to signed fields and Fr origin.",
        "runtime_component": "bindings",
        "failure_mode": "Model and property can redirect the same semantic slot together.",
    },
    "T8": {
        "invariant": "Certificate evidence, candidate bytes, theorem manifest, prover, and verdict are hash-bound.",
        "runtime_component": "artifact_binding",
        "failure_mode": "A valid proof or certificate can be replayed for a different candidate.",
    },
    "T9": {
        "invariant": "Declared applicable requirement-breaking mutations are rejected and retained in factorial evidence.",
        "runtime_component": "experiment_design",
        "failure_mode": "Mutation recall is overstated when preconditions, survivors, or failures are filtered.",
    },
}


def _manifest_path() -> Path:
    return Path(__file__).resolve().parents[3] / "formal" / "semantic_adequacy" / "proof-manifest.json"


def load_theorem_registry() -> dict[str, Any]:
    path = _manifest_path()
    payload = path.read_bytes()
    manifest = json.loads(payload.decode("utf-8"))
    obligations = {str(row["id"]): row for row in manifest.get("obligations", [])}
    expected = [f"T{index}" for index in range(1, 10)]
    missing = [identifier for identifier in expected if identifier not in obligations]
    if missing:
        raise ValueError("Lean proof manifest is missing " + ", ".join(missing))
    rows = []
    for identifier in expected:
        formal = obligations[identifier]
        rows.append(
            {
                "id": identifier,
                "claim": formal["claim"],
                "formal_status": formal["status"],
                "theorems": list(formal["theorems"]),
                "formal_boundary": formal["boundary"],
                **deepcopy(_ENGINEERING[identifier]),
            }
        )
    return {
        "schema_version": THEOREM_REGISTRY_SCHEMA_VERSION,
        "lean_manifest_sha256": hashlib.sha256(payload).hexdigest(),
        "lean": deepcopy(manifest.get("lean", {})),
        "obligations": rows,
    }


__all__ = ["THEOREM_REGISTRY_SCHEMA_VERSION", "load_theorem_registry"]

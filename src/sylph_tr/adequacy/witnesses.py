"""Executable witness families for observation-limited gate claims."""

from __future__ import annotations

from copy import deepcopy
from typing import Any

from .contracts import requirement_contract
from .mutations import apply_semantic_mutation
from .pilot import semantic_drift_pilot_cases


def correlated_same_type_binding_witness() -> dict[str, Any]:
    """Build an interface-preserving payload/decoy binding substitution pair."""

    base = deepcopy(semantic_drift_pilot_cases()[0]["protocol_dsl"])
    payload = {"kind": "variable", "name": "M", "type": "message"}
    decoy = {"kind": "variable", "name": "Decoy", "type": "message"}
    base["terms"].append({"id": "Decoy", "type": "message", "owner": "Alice"})
    base["transitions"][0]["fresh"].append(
        {"name": "Decoy", "type": "message", "owner": "Alice"}
    )
    base["transitions"][0]["knowledge_effects"].append(
        {"term": "Decoy", "origin": "fresh"}
    )
    for transition in base["transitions"]:
        for field in ("send", "receive"):
            message = transition.get(field)
            if isinstance(message, dict) and message.get("kind") == "symmetric_encrypt":
                message["message"] = {
                    "kind": "tuple",
                    "items": [deepcopy(payload), deepcopy(decoy)],
                }

    contract = requirement_contract(
        contract_id="e-witness-payload-binding-v1",
        protocol_id=str(base["protocol_id"]),
        requirement_text=(
            "Alice sends payload M to Bob; Bob's acceptance must authenticate "
            "Alice and agree on that exact payload M."
        ),
        obligations=[
            {
                "id": "bind_payload_m_to_authentication_observations",
                "kind": "action_binding",
                "actions": ["Sent", "Delivered"],
                "properties": ["delivery_authentication"],
                "term": payload,
                "semantic_impact": (
                    "Authentication may establish agreement on a same-typed "
                    "decoy rather than the required payload M."
                ),
            }
        ],
        independence_level="structural_only",
        candidate_model_access=False,
    )
    specification = {
        "id": "joint-substitute-payload-with-decoy",
        "operator": "joint_substitute_action_binding",
        "source_variable": "M",
        "target_variable": "Decoy",
        "actions": ["Sent", "Delivered"],
        "properties": ["executable", "delivery_authentication"],
        "semantic_target": "payload_binding",
        "side": "joint",
        "preserved_observations": ["schema", "types", "interface"],
        "violated_requirements": [
            "bind_payload_m_to_authentication_observations"
        ],
    }
    mutant = apply_semantic_mutation(base, specification)
    return {
        "schema_version": "sylph-tr.paper-a.e-witness/1.0",
        "requirement_contract": contract,
        "adequate_artifact": base,
        "drifted_artifact": mutant["protocol_dsl"],
        "mutation": {key: value for key, value in mutant.items() if key != "protocol_dsl"},
    }


__all__ = ["correlated_same_type_binding_witness"]

"""Display/statistics adapter for current host-authority projections only.

This is not an offline evidence verifier. The caller must obtain the projection
from its configured service (or privileged host finalizer) and preserve that
provenance. Arbitrarily edited, self-consistent JSON is not authenticated here.
Legacy endpoint booleans are diagnostics and cannot authorize strict success.
"""
from typing import Any, Mapping


CURRENT_SCHEMA = "sylph-tr.strict-verdict/1.0"
ENDPOINTS = ("semantic_fidelity_passed", "executability_proved", "security_goal_proved")


def strict_projection_summary(projection: Any) -> dict[str, Any]:
    value = projection if isinstance(projection, Mapping) else {}
    unified = value.get("unified_verdict")
    strict = value.get("strict_acceptance")
    accepted = (
        value.get("accepted") is True
        and isinstance(unified, Mapping) and unified.get("schema_version") == CURRENT_SCHEMA
        and unified.get("accepted") is True and unified.get("status") == "accepted"
        and unified.get("proof_status") == "verified"
        and isinstance(strict, Mapping) and strict.get("schema_version") == CURRENT_SCHEMA
        and strict.get("passed") is True and strict.get("status") == "accepted"
        # A retained standalone diagnostic cannot contradict the authority.
        # Reviewed projections may retain their pre-review fidelity boundary.
        and ("status" not in value or value.get("status") in (
            "verified", "semantic_fidelity_required", "experimental_refinement_required"
        ))
        and all(unified.get(field) is True and value.get(field) is True for field in ENDPOINTS)
    )
    return {
        "strict_three_endpoint": accepted,
        "strict_acceptance_source": "service_unified_verdict",
        "strict_acceptance_trust_boundary": "configured service projection; not an independent receipt, signature or proof verifier",
    }

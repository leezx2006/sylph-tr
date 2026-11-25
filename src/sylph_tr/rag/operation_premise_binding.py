"""Closed references to one current host-observed operation, never inferred facts."""
from copy import deepcopy
from collections.abc import Mapping

from sylph_tr.hashing import canonical_sha256
from sylph_tr.generation.planning.semantic_action_context import PUBLIC_OPERATION_REFERENCE_KINDS, public_requirement_environment


def validate_reference(reference, kind):
    if isinstance(reference,str) and reference:
        return
    if (not isinstance(reference,dict) or set(reference)!={"scope","field","operation_kinds"}
            or reference["scope"]!="current_operation" or not isinstance(reference["field"],str)
            or not isinstance(reference["operation_kinds"],list) or not 1<=len(reference["operation_kinds"])<=16
            or any(not isinstance(item,str) or PUBLIC_OPERATION_REFERENCE_KINDS.get(item,{}).get(reference["field"])!=kind
                for item in reference["operation_kinds"])
            or len(set(reference["operation_kinds"]))!=len(reference["operation_kinds"])):
        raise ValueError("applicability.premise: closed current-operation binding selector required")


def current_operation(environment, dependencies, *, operation_kind=None):
    if (not isinstance(environment,Mapping) or not isinstance(dependencies,Mapping)
            or dependencies.get("schema_version") not in {"sylph-tr.semantic-dependency-context/1.1",
                                                          "sylph-tr.semantic-dependency-context/1.2"}
            or operation_kind is not None and dependencies.get("schema_version") != "sylph-tr.semantic-dependency-context/1.2"
            or dependencies.get("candidate_status") not in {"failed_candidate","complete_locally_checked"}
            or not dependencies.get("failed_step_id")
            or dependencies.get("omissions",{}).get("ranges",{}).get("operation_frontiers")):
        return None
    # Raw complete environments need host normalization. The native retrieval
    # boundary already supplies that public projection without security_goals;
    # compare it directly rather than trying to validate it as a full task.
    public=(public_requirement_environment(environment)
        if "security_goals" in environment else dict(environment))
    expected=dependencies.get("declared_public_requirement_sha256",dependencies.get("public_requirement_sha256"))
    if expected!=canonical_sha256(public):
        return None
    rows=[row for row in dependencies.get("operation_frontiers",[]) if isinstance(row,dict)
        and row.get("step_id")==dependencies["failed_step_id"]]
    failed=[row for row in rows if row.get("checked") is False]
    if operation_kind is None:
        row=failed[0] if len(failed)==1 else min(rows,key=lambda item:item["operation_index"]) if rows and not failed else None
    else:
        # Only the selected step: a failed current action cannot be rescued by
        # a different action, and successful multiple matches are ambiguous.
        matches = [row for row in (failed if failed else rows)
            if isinstance(row.get("public_operation_bindings"), dict)
            and row["public_operation_bindings"].get("kind") == operation_kind]
        row = matches[0] if len(matches) == 1 and len(failed) <= 1 else None
    if (row is None or not isinstance(row.get("public_operation_bindings"),dict)
            or row["public_operation_bindings"].get("role")!=row.get("role")):
        return None
    return row


def resolve_reference(reference, kind, *, environment, frontier):
    validate_reference(reference,kind)
    if isinstance(reference,str):
        return reference,None
    bindings={} if frontier is None else frontier["public_operation_bindings"]
    ref=bindings.get(reference["field"])
    collection={"key":"keys","state":"states","role":"roles","value":"values"}[kind]
    if (bindings.get("kind") not in reference["operation_kinds"] or not isinstance(ref,str)
            or sum(row.get("id")==ref for row in (environment or {}).get(collection,[]) if isinstance(row,Mapping))!=1):
        return None,None
    return ref,{"selector":deepcopy(reference),"resolved_id":ref,"step_id":frontier["step_id"],
        "role":frontier["role"],"operation_index":frontier["operation_index"],
        "operation_sha256":frontier["operation_sha256"],"basis":"host_observed_current_operation_before_scope"}

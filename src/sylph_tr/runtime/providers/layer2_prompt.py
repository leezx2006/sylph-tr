"""Adapt canonical calls at the transport boundary using host-resolved records.

Existing legacy workflows retain their prompts. For reviewed structured input,
every generation/repair call carries the whole six-module context. Raw verifier
proofs, hidden goal names, audit records and reference results are not copied.
"""
from copy import deepcopy
import json

from sylph_tr.requirements.layer2_input import build_layer2_input, layer2_instructions
from sylph_tr.runtime.api.runtime_clarification import validate_workflow_clarification


def structured_layer2_messages(host, messages, response_schema):
    workflow_id = getattr(host._model_call_context, "workflow_id", None)
    job = getattr(host, '_workflow_jobs', {}).get(workflow_id)
    if job is None or getattr(job, "layer1_output", None) is None:
        return messages
    validate_workflow_clarification(host, job)
    if not messages or messages[-1].get("role") != "user":
        raise ValueError("layer2.prompt: expected canonical structured user packet")
    original = json.loads(messages[-1]["content"])
    if not isinstance(original, dict):
        raise ValueError("layer2.prompt: object packet required")
    retrieval_keys = ("atomic_guidance", "retrieved_cross_family_semantics", "retrieved_executable_operators",
                      "retrieval_search_binding", "dependency_context", "knowledge_applicability",
                      "knowledge_content_layers")
    retrieval = {key: deepcopy(original[key]) for key in retrieval_keys if key in original}
    retrieval["authority"] = "advisory_knowledge_cannot_override_reviewed_requirements"
    candidate = None
    node = str(getattr(host._model_call_context, "node", ""))
    if node in {"requirement_semantic_plan_repair", "requirement_semantic_plan_cross_layer_repair"}:
        previous, diagnostic = original.get("previous_candidate"), original.get("host_diagnostic")
        if (not isinstance(previous, dict) or not isinstance(diagnostic, dict)
                or not isinstance(diagnostic.get("code"), str)
                or not isinstance(diagnostic.get("path"), str)):
            raise ValueError("layer2.prompt: requirement repair needs the previous plan and located host diagnostic")
        candidate = {"candidate": deepcopy(previous),
                     "public_diagnostics": [{"code": diagnostic["code"], "path": diagnostic["path"]}],
                     "dependencies": deepcopy(original.get("dependency_context", {})),
                     "modification_scope": {"kind": "replace_requirement_semantic_plan"}}
    elif "repair" in node or "completion" in node:
        plan = original.get("rejected_semantic_action_plan") or (job.result or {}).get("semantic_action_plan")
        failed_step = original.get("failed_step")
        step_id = failed_step.get("step_id") if isinstance(failed_step, dict) else None
        diagnostics = []
        for key in ("diagnostic", "host_dependency_cycle", "action_diagnostic"):
            row = original.get(key)
            if isinstance(row, dict):
                # Free-form verifier messages can contain evaluator goal names.
                diagnostics.append({field: row[field] for field in ("code", "path") if field in row})
        candidate = {"candidate": deepcopy(plan or failed_step), "public_diagnostics": diagnostics,
                     "dependencies": deepcopy(original.get("dependency_context", {})),
                     "modification_scope": {"kind": "replace_step_operations" if step_id else "existing_host_repair_contract",
                                            "step_id": step_id}}
    task_context = {key: deepcopy(original[key]) for key in (
        "protocol_id", "instruction", "repair_instruction", "rules", "goal_interface", "supported_scope") if key in original}
    packet = build_layer2_input(job.layer1_output, operation_contract=dict(response_schema or {}),
                               retrieval_context=retrieval, candidate_context=candidate,
                               environment_public=original.get("public_requirement_environment"),
                               task_context=task_context)
    # Stage instructions/ABI are host-owned. Existing proof-specific feedback is
    # intentionally absent; candidate dependency context supplies public causes.
    result = deepcopy(messages)
    result[-1]["content"] = json.dumps(packet, ensure_ascii=False)
    for message in result:
        if message.get("role") == "system":
            message["content"] += " " + layer2_instructions(packet)
            break
    return result

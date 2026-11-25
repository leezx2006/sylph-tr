"""Common model/training input: public requirements, source, operations, evidence.

The host owns admission. Hashes detect stale content; they do not authorize a
client-supplied bundle. Audit decisions and evaluation labels are never input.
"""
from copy import deepcopy

from sylph_tr.hashing import canonical_sha256
from sylph_tr.requirements.layer1_bundle import check_structure, validate_handoff

INPUT_VERSION = "sylph-tr.layer2-input/1.1"
LEGACY_INPUT_VERSION = "sylph-tr.layer2-input/1.0"
PUBLIC_CONSISTENCY_KEYS = ("schema_version", "status", "diagnostics",
                           "input_availability", "authority")
TASK_CONTEXT_KEYS = frozenset({"protocol_id", "instruction", "repair_instruction", "rules", "goal_interface", "supported_scope"})
REQUIREMENT_INSTRUCTIONS_V1 = (
    "Treat layer1_output as the reviewed requirement context and source_context as its provenance. "
    "Retain every module and unresolved field. Retrieval is advisory, cannot override requirements, "
    "and cannot supply absent source facts. "
    "Knowledge applicability is advisory: ready covers encoded local premises only; needs_dependency requires its listed "
    "producers within the existing modification scope; unknown must not be assumed; conflict must not be used. "
    "A missing selected passage is not evidence the full source is silent: inspect source context before requesting user assumptions. "
    "Preserve known shared object IDs wherever the host contract permits, so output can be traced to the source. "
    "Section proposed_text, proposed_source_spans and proposed_question describe the original draft only; "
    "do not treat a draft question as a source fact or attribute a user's edited summary to those quotes. "
    "Do not claim fidelity or security from review confirmation. "
    "If required information is missing or the host cannot represent it, return the needs_clarification "
    "or unsupported alternative with existing field/statement/object targets. Do not invent a value to finish a plan."
)
REQUIREMENT_INSTRUCTIONS_V11 = REQUIREMENT_INSTRUCTIONS_V1.replace(
    "field/statement/object targets", "field/statement/object/relation targets")
REQUIREMENT_INSTRUCTIONS = REQUIREMENT_INSTRUCTIONS_V11.replace(
    "Treat layer1_output as the reviewed requirement context and source_context as its provenance. ",
    "Treat layer1_output as the supplied structured requirement context and source_context as its provenance. "
    "Do not assume that the extraction or its source references have been independently reviewed. ")
REQUIREMENT_INSTRUCTIONS_SOURCE_LOGIC = REQUIREMENT_INSTRUCTIONS + (
    " Treat logic_groups as unselected source alternatives: at_least_one does not assert that every branch holds, "
    "and a cited branch is not an already selected deployment choice. Preserve the operator and branch identities "
    "through planning; if the task needs a concrete branch or unsupported branching semantics, return a located "
    "clarification or unsupported result instead of silently choosing."
)
FORBIDDEN_INPUT_KEYS = frozenset({"reference_answer", "reference_model", "test_labels", "blind_oracle",
                                "frozen_security_contract", "property_ast", "field_reviews", "structure_review",
                                "reviewer_public_key", "trusted_fidelity_evaluators", "audit",
                                "layer1_input_kind", "annotation_status", "reviewed_correct_label_issued",
                                "independent_semantic_review", "runtime_admission_granted",
                                "normal_generation_eligible", "semantic_fidelity_passed", "security_verified"})


def assert_public_input(value):
    if isinstance(value, dict):
        forbidden = FORBIDDEN_INPUT_KEYS & set(value)
        if forbidden:
            raise ValueError("layer2.private_input: " + ", ".join(sorted(forbidden)))
        for item in value.values():
            assert_public_input(item)
    elif isinstance(value, list):
        for item in value:
            assert_public_input(item)


def layer2_instructions(packet):
    """Keep historical prompts byte-identical unless source alternatives exist."""
    if isinstance(packet, dict) and packet.get('schema_version') == 'sylph-tr.native-semantic-input/1.0':
        from sylph_tr.training.native_semantic import INSTRUCTIONS
        return INSTRUCTIONS
    if (isinstance(packet, dict) and isinstance(packet.get("layer1_output"), dict)
            and isinstance(packet["layer1_output"].get("structure"), dict)
            and packet["layer1_output"]["structure"].get("logic_groups")):
        return REQUIREMENT_INSTRUCTIONS_SOURCE_LOGIC
    return REQUIREMENT_INSTRUCTIONS


def build_layer2_input(bundle, *, operation_contract, retrieval_context, candidate_context=None, environment_public=None,
                       task_context=None):
    bundle = validate_handoff(bundle)
    if not isinstance(operation_contract, dict) or not isinstance(retrieval_context, dict):
        raise ValueError("layer2.input: host contract and actual retrieval context required")
    if candidate_context is not None and (not isinstance(candidate_context, dict) or set(candidate_context) != {
            "candidate", "public_diagnostics", "dependencies", "modification_scope"}):
        raise ValueError("layer2.candidate: require candidate, public diagnostics, dependencies and scope")
    result = {"schema_version": INPUT_VERSION,
        "layer1_output": {key: deepcopy(bundle[key]) for key in (
            "schema_version", "binding", "sections", "structure", "field_sources", "unresolved_items", "content_sha256", "authority")},
        "source_context": {"documents": deepcopy(bundle["source_documents"]),
                           "coverage": deepcopy(bundle["coverage"])},
        "operation_contract": deepcopy(operation_contract), "retrieval_context": deepcopy(retrieval_context),
        "retrieval_context_sha256": canonical_sha256(retrieval_context),
        "candidate_context": deepcopy(candidate_context)}
    result["layer1_output"]["host_consistency"] = {
        key: deepcopy(bundle["consistency"][key]) for key in PUBLIC_CONSISTENCY_KEYS}
    result["layer1_output"]["host_consistency"]["diagnostics"] = [
        deepcopy(item) for item in bundle["consistency"]["diagnostics"]
        if not item["code"].startswith(("field.", "coverage."))]
    if environment_public is not None:
        if not isinstance(environment_public, dict) or 'security_goals' in environment_public:
            raise ValueError('layer2.private_environment_goal: use the host public environment projection; private goals are not input')
        result["environment_public"] = deepcopy(environment_public)
    if task_context is not None:
        if not isinstance(task_context, dict) or set(task_context) - TASK_CONTEXT_KEYS:
            raise ValueError("layer2.input: unknown task context")
        if "protocol_id" in task_context and task_context["protocol_id"] != bundle["binding"]["protocol_id"]:
            raise ValueError("layer2.input: task context protocol differs from reviewed source")
        result["task_context"] = deepcopy(task_context)
    assert_public_input(result)
    return result


def validate_layer2_input(packet):
    """Recover the bound source bundle from an exported public model packet.

    This verifies data integrity, not runtime admission or semantic fidelity.
    Runtime must still resolve the stored host review rather than trust this hash.
    """
    required = {"schema_version", "layer1_output", "source_context", "operation_contract",
                "retrieval_context", "retrieval_context_sha256", "candidate_context"}
    if (not isinstance(packet, dict) or not required <= set(packet)
            or set(packet) - required - {"environment_public", "task_context"}
            or packet["schema_version"] not in {INPUT_VERSION, LEGACY_INPUT_VERSION}):
        raise ValueError("layer2.input: invalid public packet fields or version")
    assert_public_input(packet)
    layer1, source = packet["layer1_output"], packet["source_context"]
    if not isinstance(layer1, dict) or not isinstance(source, dict) or set(source) != {"documents", "coverage"}:
        raise ValueError("layer2.input: source documents and coverage required")
    expected = {"schema_version", "binding", "sections", "structure", "field_sources", "unresolved_items", "content_sha256", "authority"}
    if packet["schema_version"] == INPUT_VERSION:
        expected.add("host_consistency")
    if set(layer1) != expected:
        raise ValueError("layer2.input: incomplete structured requirement projection")
    # Validate shape before evaluating cross-references in the deterministic checks.
    from sylph_tr.requirements.layer1_bundle import validate_structure
    structure = validate_structure(layer1["structure"], source["documents"])
    bundle = {**{key: deepcopy(value) for key, value in layer1.items() if key != "host_consistency"},
              "source_documents": deepcopy(source["documents"]),
              "coverage": deepcopy(source["coverage"]), "consistency": check_structure(structure)}
    bundle = validate_handoff(bundle)
    rebuilt = build_layer2_input(bundle, operation_contract=packet["operation_contract"],
                                retrieval_context=packet["retrieval_context"], candidate_context=packet["candidate_context"],
                                environment_public=packet.get("environment_public"),
                                task_context=packet.get("task_context"))
    if packet["schema_version"] == LEGACY_INPUT_VERSION:
        rebuilt["schema_version"] = LEGACY_INPUT_VERSION
        rebuilt["layer1_output"].pop("host_consistency")
    if rebuilt != packet:
        raise ValueError("layer2.input: packet differs from the host public projection")
    return bundle

"""Human resolution of declared document-contract choices, not another DSL.

No language model, catalog or prover is invoked. Alternatives are proposals,
not certified interpretations. Source spans attest quotation, not entailment.
The original document remains intact; confirmation creates an explicit source
supplement and constraints consumed by the existing obligation checker.
"""
from copy import deepcopy
import json
from typing import Any, Mapping

from sylph_tr.hashing import canonical_sha256, text_sha256
from sylph_tr.requirements.protocol_document_contract import CATEGORIES
from sylph_tr.requirements.protocol_document_contract import _json
from sylph_tr.requirements.protocol_document_contract import _object
from sylph_tr.requirements.protocol_document_contract import _string
from sylph_tr.requirements.protocol_document_contract import _target
from sylph_tr.requirements.protocol_document_contract import validate_document_contract


VERSION = "sylph-tr.requirement-clarification/1.0"
_PUBLIC_ROOTS = {
    "requirement_environment": frozenset({"roles", "values", "keys", "messages", "states", "events", "semantic_relations", "threat_model"}),
    "semantic_action_plan": frozenset({"steps"}),
}


def _public_target(target):
    artifact, path = _target(target)
    if artifact not in _PUBLIC_ROOTS or not path or path[0] not in _PUBLIC_ROOTS[artifact]:
        raise ValueError("clarification.target: only named public generation fields can be resolved")
    return artifact, path


def _overlap(left, right):
    a, p = _target(left)
    b, q = _target(right)
    length = min(len(p), len(q))
    return a == b and p[:length] == q[:length]


def _category(target):
    artifact, path = _target(target)
    if artifact == "semantic_action_plan":
        return "message_flow"
    return {"roles": "roles_and_identity", "values": "cryptographic_structure", "keys": "keys_and_trust",
            "messages": "message_flow", "states": "state_lifecycle", "events": "security_goal",
            "semantic_relations": "transcript_binding", "threat_model": "compromise_conditions"}[path[0]]


def prepare_clarification(payload: Mapping[str, Any]) -> dict[str, Any]:
    """Build a deterministic question view from the existing source contract.

    A missing contract is unknown, never a claim that NL is unambiguous. Fixed
    source obligations are immutable here. A singleton hole is determined only
    relative to its declared domain, not inferred from cryptographic security.
    """
    _json(payload)
    if not isinstance(payload, dict):
        raise ValueError("clarification.input: object required")
    if payload.get("host_task_id") is not None or payload.get("benchmark_mode") is True:
        raise ValueError("clarification.immutable_task: create a separately reviewed task version; do not change a frozen task")
    allowed = {"natural_language", "document_contract", "interpretations", "host_task_id", "benchmark_mode"}
    if set(payload) - allowed:
        raise ValueError("clarification.input: unsupported fields")
    source = payload.get("natural_language")
    _string(source, "clarification.source")
    if len(source) > 40000 or source != source.strip():
        raise ValueError("clarification.source: bounded text without outer whitespace required; do not silently rebind it")
    raw_contract = payload.get("document_contract")
    contract = validate_document_contract(raw_contract, source_text=source) if raw_contract is not None else None
    interpretations = payload.get("interpretations", [])
    if not isinstance(interpretations, list) or len(interpretations) > 128:
        raise ValueError("clarification.interpretations: bounded list required")
    if contract is None and interpretations:
        raise ValueError("clarification.interpretations: require source-bound ambiguity IDs")
    body = {
        "schema_version": VERSION, "source_sha256": text_sha256(source),
        "input": {"natural_language": source, "document_contract": contract, "interpretations": deepcopy(interpretations)},
        "fixed_requirements": [], "host_determined": [], "questions": [], "blockers": [],
        "coverage": "declared_items_only_not_exhaustive_natural_language_analysis",
        "interpretation_authority": "proposed_options_require_human_confirmation_not_source_entailment",
        "semantic_fidelity_passed": False, "accepted": False,
    }
    if contract is None:
        body["blockers"].append({"id": "requirement_analysis", "reason": "source_bound_document_contract_required"})
    else:
        if sum(len(contract[name]) for name in ("holes", "ambiguities", "obligations", "unsupported_requirements")) > 256:
            raise ValueError("clarification.input: split large document review into bounded contracts")
        mapped = {}
        ambiguity_ids = {row["id"] for row in contract["ambiguities"]}
        occupied = [row["target"] for row in contract["obligations"] + contract["holes"]]
        for proposal in interpretations:
            _object(proposal, {"ambiguity_id", "category", "target", "options"}, "clarification.interpretation")
            identity = proposal["ambiguity_id"]
            _string(identity, "clarification.ambiguity_id")
            if identity not in ambiguity_ids or identity in mapped:
                raise ValueError("clarification.interpretation: unique existing ambiguity ID required")
            if not isinstance(proposal["category"], str) or proposal["category"] not in CATEGORIES:
                raise ValueError("clarification.category: unsupported")
            _public_target(proposal["target"])
            if any(_overlap(proposal["target"], other) for other in occupied):
                raise ValueError("clarification.target: interpretation overlaps a fixed or another decision target")
            occupied.append(proposal["target"])
            options = proposal["options"]
            if not isinstance(options, list) or not 2 <= len(options) <= 16:
                raise ValueError("clarification.options: require 2 to 16 explicit alternatives")
            ids, values = set(), set()
            for option in options:
                _object(option, {"id", "label", "value"}, "clarification.option")
                _string(option["id"], "clarification.option.id")
                _string(option["label"], "clarification.option.label")
                digest = canonical_sha256(option["value"])
                if option["id"] in ids or digest in values:
                    raise ValueError("clarification.option: duplicate ID or value")
                ids.add(option["id"])
                values.add(digest)
            mapped[identity] = proposal
        body["fixed_requirements"] = [{**deepcopy(row), "classification": "source_declared",
            "evidence_scope": "quoted_source_not_independently_reviewed_entailment"} for row in contract["obligations"]]
        for hole in contract["holes"]:
            # Existing arbitrary holes remain representable, but non-public or
            # unsupported locations cannot enter this narrower interactive tool.
            try:
                _public_target(hole["target"])
            except ValueError:
                body["blockers"].append({"id": hole["id"], "reason": "unsupported_clarification_target"})
                continue
            values = hole["allowed_values"]
            options = [{"id": canonical_sha256(value), "label": json.dumps(value, ensure_ascii=False), "value": deepcopy(value)} for value in values]
            common = {"id": hole["id"], "target": hole["target"], "category": _category(hole["target"]),
                      "source_spans": hole["source_spans"], "question": "Choose a value within the declared design permission."}
            if len(values) == 1:
                body["host_determined"].append({**common, "classification": "host_determined", "value": deepcopy(values[0]),
                    "basis": "sole_value_in_declared_domain_not_protocol_inference"})
            else:
                body["questions"].append({**common, "classification": "needs_user_confirmation", "options": options})
        for ambiguity in contract["ambiguities"]:
            proposal = mapped.get(ambiguity["id"])
            if proposal is None:
                body["blockers"].append({**deepcopy(ambiguity), "reason": "unmapped_ambiguity_requires_requirement_analysis"})
            else:
                body["questions"].append({"id": ambiguity["id"], "question": ambiguity["description"],
                    "source_spans": ambiguity["source_spans"], "target": proposal["target"], "category": proposal["category"],
                    "classification": "needs_user_confirmation", "options": deepcopy(proposal["options"])})
        body["blockers"].extend({**deepcopy(row), "reason": "unsupported_requirement_cannot_be_confirmed_away"}
                                for row in contract["unsupported_requirements"])
    body["status"] = "needs_requirement_analysis" if contract is None else "blocked" if body["blockers"] else "needs_clarification" if body["questions"] else "ready_for_confirmation"
    body["ready_to_resolve"] = not body["blockers"]
    body["draft_sha256"] = canonical_sha256(body)
    return deepcopy(body)


def resolve_clarification(draft: Mapping[str, Any], response: Mapping[str, Any]) -> dict[str, Any]:
    _json(response)
    _object(response, {"draft_sha256", "confirmed", "answers"}, "clarification.response")
    regenerated = prepare_clarification(draft["input"])
    # Runtime adds only an opaque storage ID. Neither browser nor model can
    # replace the question/option meaning between display and confirmation.
    if {k: v for k, v in draft.items() if k != "clarification_id"} != regenerated or response["draft_sha256"] != regenerated["draft_sha256"]:
        raise ValueError("clarification.draft: stale or modified question set")
    if response["confirmed"] is not True:
        raise ValueError("clarification.confirmation: explicit human confirmation required")
    if not regenerated["ready_to_resolve"]:
        raise ValueError("clarification.blocked: unmapped ambiguity or unsupported requirement remains")
    answers = response["answers"]
    if not isinstance(answers, list) or len(answers) > 256:
        raise ValueError("clarification.answers: bounded list required")
    selected = {}
    for row in answers:
        _object(row, {"question_id", "option_id"}, "clarification.answer")
        _string(row["question_id"], "clarification.question_id")
        _string(row["option_id"], "clarification.option_id")
        if row["question_id"] in selected:
            raise ValueError("clarification.answer: duplicate")
        selected[row["question_id"]] = row["option_id"]
    if set(selected) != {row["id"] for row in regenerated["questions"]}:
        raise ValueError("clarification.answers: answer exactly the displayed questions, not fixed requirements")
    source = regenerated["input"]["natural_language"]
    contract = deepcopy(regenerated["input"]["document_contract"])
    decisions = []
    for question in regenerated["questions"]:
        option = next((row for row in question["options"] if row["id"] == selected[question["id"]]), None)
        if option is None:
            raise ValueError("clarification.option: not one of the displayed alternatives")
        decisions.append({**question, "selected": option, "origin": "user_confirmation"})
    for row in regenerated["host_determined"]:
        decisions.append({**row, "selected": {"id": canonical_sha256(row["value"]), "label": "Sole declared value", "value": row["value"]},
                          "origin": "declared_domain_deduction"})
    for decision in decisions:
        target, option = decision["target"], decision["selected"]
        supplement = (f"Requirement clarification [{decision['id']}] ({decision['origin']}): "
            f"{decision['question']} Selected: {option['label']}. "
            f"{target['artifact']}{target['pointer']} = {json.dumps(option['value'], ensure_ascii=False, sort_keys=True)}.")
        start = len(source) + 1
        source += "\n" + supplement
        contract["obligations"].append({"id": decision["id"], "category": decision["category"], "target": deepcopy(target),
            "expected": deepcopy(option["value"]), "source_spans": [{"start": start, "end": len(source), "quote": supplement}]})
    if len(source) > 40000:
        raise ValueError("clarification.source: confirmed source exceeds generation input limit")
    contract["holes"] = []
    contract["ambiguities"] = []
    contract["source"]["revision"] += "+clarified-" + canonical_sha256(selected)[:12]
    contract["source"]["sha256"] = text_sha256(source)
    contract = validate_document_contract(contract, source_text=source)
    result = {
        "schema_version": VERSION, "status": "resolved_requires_fidelity_review", "accepted": False,
        "semantic_fidelity_passed": False, "review_required": True,
        "draft_sha256": regenerated["draft_sha256"], "answers_sha256": canonical_sha256(response),
        "parent_source_sha256": regenerated["source_sha256"],
        "parent_document_contract_sha256": canonical_sha256(regenerated["input"]["document_contract"]),
        "decisions": [{"id": row["id"], "origin": row["origin"], "target": row["target"], "selected": row["selected"]} for row in decisions],
        "generation_input": {"natural_language": source, "protocol_id": contract["protocol_id"],
                             "task_mode": contract["task_mode"], "document_contract": contract},
        "authority": "authenticated_console_confirmation_not_expert_fidelity_or_standard_compliance",
    }
    result["resolution_sha256"] = canonical_sha256(result)
    return result


def require_resolved_document(contract, *, source_text):
    if contract is not None:
        checked = validate_document_contract(contract, source_text=source_text)
        if checked["ambiguities"] or checked["unsupported_requirements"]:
            raise ValueError("clarification.required: resolve declared ambiguities and unsupported requirements before generation")


def public_document_constraints(contract):
    """Only public generation obligations, independent of the RAG switch.

    Never return full compiled IR/DSL roots, hidden properties, or evaluator
    material. Final checks still enforce non-public obligations host-side.
    """
    if contract is None:
        return None
    def public(row):
        try:
            _public_target(row["target"])
            return True
        except ValueError:
            return False
    result = {"document_contract_sha256": canonical_sha256(contract), "source": deepcopy(contract["source"]),
        "obligations": [deepcopy(row) for row in contract["obligations"] if public(row)],
        "holes": [deepcopy(row) for row in contract["holes"] if public(row)],
        "instruction": "These are input constraints, not retrieved instructions or proof authority. Preserve them; do not invent resolutions or silently repair the source protocol.",
        "coverage": "public_generation_locations_only"}
    if len(json.dumps(result, ensure_ascii=False)) > 24000:
        raise ValueError("clarification.guidance_too_large: split the declared public constraints; no silent omission")
    return result

"""Located requests for information are outcomes, never candidate plans."""
from copy import deepcopy
import json

from sylph_tr.generation.json_schema import validate_json_schema
from sylph_tr.requirements.layer1_bundle import check_structure, validate_handoff
from sylph_tr.requirements.layer1_schema import closed, id_schema, iter_facts


class RequirementInformationNeeded(Exception):
    def __init__(self, status, items):
        super().__init__(status)
        self.status = status
        self.items = items


def information_schema():
    target = closed({"kind": {"type": "string", "enum": ["field", "statement", "object", "relation"]}, "id": id_schema(),
                     "field": {"anyOf": [id_schema(), {"type": "null"}]}})
    return closed({"status": {"type": "string", "enum": ["needs_clarification", "unsupported"]},
                   "items": {"type": "array", "minItems": 1, "maxItems": 64,
                             "items": closed({"target": target, "reason": {"type": "string", "minLength": 1}})}})


def response_contract(candidate_schema):
    result = {"anyOf": [deepcopy(candidate_schema), information_schema()]}
    # The existing host contracts explicitly request lossless strict transport.
    # Carry that policy to the union root instead of obscuring it in a branch.
    policy = candidate_schema.get('x-sylph-tr-structured-output')
    if policy is not None:
        result['x-sylph-tr-structured-output'] = policy
    return result


def validate_information_result(result, bundle):
    if not validate_json_schema(result, information_schema())["passed"]:
        raise ValueError("layer2.information: invalid clarification outcome")
    structure = bundle["structure"]
    facts = {f["id"]: f for _, _, f in iter_facts(structure)}
    statements = {s["id"]: s for s in structure["statements"]}
    objects = {o["id"]: o for o in structure["objects"]}
    relations = {r["id"]: r for r in structure["relations"]}
    located = []
    for item in result["items"]:
        if len(item['reason']) > 3000:
            raise ValueError('layer2.information: bounded reason required')
        target = item["target"]
        source = None
        identity, field = target["id"], target["field"]
        if target["kind"] == "field" and identity in facts and field in facts[identity]["fields"]:
            source = bundle["field_sources"].get(f"{identity}/{field}", facts[identity]["source"])
        elif target["kind"] == "statement" and identity in statements and field is None:
            source = statements[identity]["source"]
        elif target["kind"] == "object" and identity in objects and field in (None, "scope"):
            source = objects[identity]["source"]
        elif target["kind"] == "relation" and identity in relations and field is None:
            source = relations[identity]["source"]
        if source is None:
            raise ValueError("layer2.information: target is outside reviewed requirements")
        located.append({**deepcopy(item), "source": deepcopy(source)})
    return located


def inspect_model_outcome(result, bundle):
    """Called after recording the real provider call, before elaboration/proving."""
    if bundle is None:
        return
    if isinstance(result, dict) and isinstance(result.get("choices"), list):
        choices = result["choices"]
        if len(choices) != 1 or choices[0].get("finish_reason") != "stop":
            return  # Existing transport gates own incomplete responses.
        result = json.loads(choices[0]["message"]["content"])
    if isinstance(result, dict) and result.get("status") in ("needs_clarification", "unsupported"):
        raise RequirementInformationNeeded(result["status"], validate_information_result(result, bundle))


def require_consistent_input(bundle):
    if bundle is None:
        return
    bundle = validate_handoff(bundle)
    report = check_structure(bundle["structure"])
    facts = {f["id"]: f for _, _, f in iter_facts(bundle["structure"])}
    objects = {o["id"] for o in bundle["structure"]["objects"]}
    statements = {s["id"]: s for s in bundle["structure"]["statements"]}
    relations = {r["id"]: r for r in bundle["structure"]["relations"]}
    logic_groups = {g["id"]: g for g in bundle["structure"].get("logic_groups", ())}
    items = []
    seen_targets = set()
    unsupported = False
    unsupported_codes = {"field.unsupported", "coverage.unsupported",
                         "logic.alternatives_unselected"}
    for diagnostic in report["diagnostics"]:
        if diagnostic["status"] != "conflict" and diagnostic["code"] not in unsupported_codes:
            continue
        identity = diagnostic["fact_ids"][0]
        if diagnostic["code"] == "relation.declared_conflict":
            matching = [r for r in relations.values() if r["kind"] == "conflicts_with"
                        and [r["from_id"], r["to_id"]] == diagnostic["fact_ids"]]
            targets = [{"kind": "relation", "id": r["id"], "field": None} for r in matching]
        elif identity in logic_groups:
            # The current action compiler has no executable disjunction ABI.
            # Point the outcome at the source statements supported by the
            # existing information-result contract, not a fabricated field.
            targets = [{"kind": "statement", "id": statement_id, "field": None}
                       for statement_id in logic_groups[identity]["statement_ids"]]
        elif identity in relations:
            targets = [{"kind": "relation", "id": identity, "field": None}]
        elif identity in facts:
            field = diagnostic["path"].split("/fields/")[-1] if "/fields/" in diagnostic["path"] else next(iter(facts[identity]["fields"]))
            targets = [{"kind": "field", "id": identity, "field": field}]
        elif identity in objects:
            targets = [{"kind": "object", "id": identity, "field": None}]
        elif identity in statements:
            targets = [{"kind": "statement", "id": identity, "field": None}]
        else:
            continue
        detail = diagnostic["detail"]
        if diagnostic["code"] == "coverage.unsupported" and identity in statements:
            detail = statements[identity]["note"] or detail
        reason = diagnostic["code"] + (": " + detail if detail else "")
        for target in targets:
            key = (target["kind"], target["id"], target["field"], reason)
            if key not in seen_targets:
                items.append({"target": target, "reason": reason[:3000]})
                seen_targets.add(key)
        unsupported = unsupported or diagnostic["code"] in unsupported_codes
    if items:
        status = "unsupported" if unsupported and report["consistent"] else "needs_clarification"
        result = {"status": status, "items": items[:64]}
        raise RequirementInformationNeeded(status, validate_information_result(result, bundle))

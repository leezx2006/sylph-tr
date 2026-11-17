"""Trace reviewed source locations through a candidate to real compiler artifacts.

This is a mechanical lineage record. It cannot establish that a source
interpretation is correct or that any generated security property holds.
"""
from __future__ import annotations

from copy import deepcopy
import re
from typing import Any, Mapping

from sylph_tr.compiler.protocol_dsl import _tamarin_action_name
from sylph_tr.compiler.tamarin_ast import render_tamarin_unit
from sylph_tr.hashing import canonical_sha256, text_sha256
from sylph_tr.requirements.layer1_bundle import validate_handoff
from sylph_tr.requirements.layer1_schema import iter_facts
from sylph_tr.verification.tamarin_surface_parser import TamarinSurfaceError, crosscheck_codegen_surface


LINEAGE_VERSION = "sylph-tr.layer1-compiler-lineage/1.1"
SOURCE_SESSION_LINEAGE_VERSION = "sylph-tr.layer1-compiler-lineage/1.2"
_ACTION_POINTER = re.compile(r"^/steps/(\d+)/operations/(\d+)(?:/.*)?$")
_GOAL_POINTER = re.compile(r"^/security_goals/(\d+)(?:/.*)?$")
_EMIT_KINDS = {"emit_running", "emit_commit", "emit_secret"}


def _check_compilation(bundle: Mapping[str, Any], alignment: Mapping[str, Any],
                       environment: Mapping[str, Any], plan: Mapping[str, Any],
                       projection: Mapping[str, Any], surface_check: Mapping[str, Any]) -> None:
    binding = alignment.get("binding", {})
    if binding.get("layer1_output_sha256") != bundle["content_sha256"]:
        raise ValueError("layer1 lineage: stale source alignment")
    if binding.get("semantic_action_plan_sha256") != canonical_sha256(plan):
        raise ValueError("layer1 lineage: stale action plan alignment")
    if binding.get("requirement_environment_sha256") != canonical_sha256(environment):
        raise ValueError("layer1 lineage: stale requirement environment alignment")
    if canonical_sha256({k: v for k, v in alignment.items() if k != "alignment_sha256"}) != alignment.get("alignment_sha256"):
        raise ValueError("layer1 lineage: alignment report hash mismatch")
    typed = projection["typed_action_ir"]
    if typed.get("model_semantic_action_plan_sha256") != canonical_sha256(plan):
        raise ValueError("layer1 lineage: projection does not belong to this action plan")
    if typed.get("protocol_id") != bundle["binding"]["protocol_id"]:
        raise ValueError("layer1 lineage: protocol identity mismatch")
    compiled = projection["compiled_protocol"]
    compiler = compiled["compiler_report"]
    if canonical_sha256(projection["protocol_dsl"]) != compiled.get("protocol_dsl_sha256"):
        raise ValueError("layer1 lineage: DSL hash mismatch")
    if canonical_sha256(compiled["rule_ast"]) != compiler.get("rule_ast_sha256"):
        raise ValueError("layer1 lineage: rule AST hash mismatch")
    property_ast = compiled["property_ast"]
    if (canonical_sha256({k: v for k, v in property_ast.items() if k != "property_ast_sha256"})
        != property_ast.get("property_ast_sha256")
        or property_ast.get("property_ast_sha256") != compiler.get("property_ast_sha256")):
        raise ValueError("layer1 lineage: property AST hash mismatch")
    if text_sha256(compiled["model_spthy"]) != compiled.get("model_sha256") or compiled.get("model_sha256") != compiler.get("model_sha256"):
        raise ValueError("layer1 lineage: model hash mismatch")
    try:
        fresh_surface = crosscheck_codegen_surface(compiled)
    except TamarinSurfaceError as exc:
        raise ValueError("layer1 lineage: compiled model surface differs") from exc
    if fresh_surface != surface_check:
        raise ValueError("layer1 lineage: stale or altered surface check")


def _text_span(model: str, start: int, end: int) -> dict[str, int]:
    before_start, before_end = model[:start], model[:end]
    return {"start_offset": start, "end_offset": end,
            "start_line": before_start.count("\n") + 1,
            "start_column": start - before_start.rfind("\n"),
            "end_line": before_end.count("\n") + 1,
            "end_column": end - before_end.rfind("\n")}


def trace_layer1_compilation(bundle: Mapping[str, Any], *, alignment: Mapping[str, Any],
                             requirement_environment: Mapping[str, Any],
                             semantic_action_plan: Mapping[str, Any],
                             projection: Mapping[str, Any],
                             surface_check: Mapping[str, Any]) -> dict[str, Any]:
    """Record actual rule, event, and lemma IDs reached by aligned pointers."""
    bundle = validate_handoff(bundle)
    _check_compilation(bundle, alignment, requirement_environment, semantic_action_plan,
                       projection, surface_check)
    source_logic = bundle["structure"].get("logic_groups", ())
    if source_logic:
        expected_logic = [{"id": group["id"], "source": group["source"],
                           "output_status": "pending", "reason": "source_alternatives_not_compiled",
                           "output_locations": []} for group in source_logic]
        if alignment.get("logic_groups") != expected_logic:
            raise ValueError("layer1 lineage: source alternatives lack a pending alignment record")
    typed = projection["typed_action_ir"]
    compiled = projection["compiled_protocol"]
    split = {row["model_step_id"]: row for row in
             typed["deterministic_schedule"]["phase_expansion"]["split_steps"]}
    transitions = {row["step_id"]: row for row in typed["transitions"]}
    dsl_transitions = {row["id"]: row for row in projection["protocol_dsl"]["transitions"]}
    compiled_rules = {row["transition_id"]: row for row in compiled["tamarin_plan"]["rules"]
                      if row["kind"] == "transition"}
    ast_rules = {row["name"]: row for row in compiled["rule_ast"]["units"]}
    surface_rules = {row["name"]: row for row in surface_check["rules"]}
    properties = {row["id"] for row in compiled["property_ast"]["properties"]}
    dsl_goals = {row["id"]: row for row in projection["protocol_dsl"]["security_properties"]}
    source_goals = requirement_environment["security_goals"]

    def targets(locations: list[dict[str, str]], *, include_properties: bool = False) -> tuple[list[str], list[str], list[str]]:
        rules: set[str] = set()
        events: set[str] = set()
        goals: set[str] = set()
        for location in locations:
            if location["artifact"] == "semantic_action_plan":
                match = _ACTION_POINTER.match(location["pointer"])
                if not match:
                    continue
                step_index, op_index = map(int, match.groups())
                try:
                    source_step = semantic_action_plan["steps"][step_index]
                    operation = source_step["operations"][op_index]
                except (IndexError, KeyError, TypeError) as exc:
                    raise ValueError("layer1 lineage: aligned action pointer is stale") from exc
                step_id = source_step["step_id"]
                phase = split.get(step_id)
                transition_id = (phase["generated_step_id"] if phase is not None
                                 and op_index < phase["leading_send_count"] else step_id)
                transition = transitions.get(transition_id)
                dsl_transition = dsl_transitions.get(transition_id)
                rule = compiled_rules.get(transition_id)
                if (transition is None or dsl_transition is None or rule is None
                    or transition["role"] != source_step["role"]
                    or operation not in transition["operations"]
                    or rule["name"] not in ast_rules or rule["name"] not in surface_rules):
                    raise ValueError("layer1 lineage: aligned action lacks a compiled rule")
                rules.add(rule["name"])
                if operation["kind"] in _EMIT_KINDS:
                    event = operation["event_id"]
                    tamarin_event = _tamarin_action_name(event)
                    ast_actions = {row["name"] for row in ast_rules[rule["name"]]["actions"]}
                    surface_actions = {row["name"] for row in surface_rules[rule["name"]]["actions"]}
                    dsl_actions = {row["name"] for row in dsl_transition["emitted_actions"]}
                    if (event not in rule["actions"] or tamarin_event not in ast_actions
                        or tamarin_event not in surface_actions or event not in dsl_actions):
                        raise ValueError("layer1 lineage: aligned event lacks a compiled action")
                    events.add(event)
            elif include_properties and location["artifact"] == "requirement_environment":
                match = _GOAL_POINTER.match(location["pointer"])
                if match is None:
                    continue
                index = int(match[1])
                if index >= len(source_goals):
                    raise ValueError("layer1 lineage: aligned security goal is stale")
                source_goal = source_goals[index]
                goal = dsl_goals.get(source_goal["id"])
                if goal is None or goal["kind"] != source_goal["kind"] or goal["id"] not in properties:
                    raise ValueError("layer1 lineage: aligned security goal lacks a compiled property")
                goals.add(goal["id"])
        return sorted(rules), sorted(events), sorted(goals)

    def row(item: Mapping[str, Any], *, property_locations: list[dict[str, str]] | None = None) -> dict[str, Any]:
        locations = item["output_locations"]
        rules, events, _ = targets(locations)
        _, _, goals = targets(property_locations or [], include_properties=True)
        return {"id": item["id"], "source": deepcopy(item["source"]),
                "output_status": item.get("output_status", item.get("status")),
                "output_locations": deepcopy(locations),
                "compiled_rule_ids": rules, "emitted_event_ids": events, "property_ids": goals}

    source_facts = {f["id"]: f for _, _, f in iter_facts(bundle["structure"])}
    facts = []
    for item in alignment["facts"]:
        property_field = item["fields"].get("property", {})
        property_locations = list(property_field["output_locations"]
                              if property_field.get("status") == "matched" else [])
        source_fact = source_facts[item["id"]]
        if (source_fact["kind"] == "session" and alignment.get("session_execution_status") == "projection_validated"
                and all(item["fields"][name]["status"] == "matched" for name in ("session", "identity_values"))):
            fields = source_fact["fields"]
            if any(fields[name]["status"] != "specified" for name in ("session", "identity_values")):
                raise ValueError("layer1 lineage: unresolved source session cannot claim a matched witness")
            for location in item["fields"]["session"]["output_locations"]:
                match = _GOAL_POINTER.match(location["pointer"]) if location["artifact"] == "requirement_environment" else None
                if match is None:
                    continue
                index = int(match[1])
                if index >= len(source_goals):
                    raise ValueError("layer1 lineage: source session goal location is stale")
                goal = source_goals[index]
                witness = goal.get("execution_witness", {})
                if (goal["kind"] != "exists_trace" or witness.get("schema_version") != "sylph-tr.execution-witness/1.1"
                        or witness.get("source_session_ref") != fields["session"]["value"]
                        or [witness.get("session_ref")] != fields["identity_values"]["value"]
                        or dsl_goals.get(goal["id"], {}).get("execution_witness") != witness):
                    raise ValueError("layer1 lineage: compiled witness differs from the explicit source session binding")
                property_locations.append(location)
        facts.append(row(item, property_locations=property_locations))
    relations = [row(item) for item in alignment["relations"]]
    by_fact = {item["id"]: item for item in facts}
    by_relation = {item["id"]: item for item in relations}
    statements = []
    for item in alignment["coverage"]["statements"]:
        linked = [by_fact[fid] for fid in item["fact_ids"] if fid in by_fact]
        linked += [by_relation[rid] for rid in item["relation_ids"] if rid in by_relation]
        statements.append({"id": item["statement_id"], "source": deepcopy(item["source"]),
                           "fact_ids": list(item["fact_ids"]), "relation_ids": list(item["relation_ids"]),
                           **({"logic_group_ids": list(item["logic_group_ids"])}
                              if "logic_group_ids" in item else {}),
                           "source_status": item["source_status"], "output_status": item["output_status"],
                           "output_locations": deepcopy(item["output_locations"]),
                           "compiled_rule_ids": sorted({name for link in linked for name in link["compiled_rule_ids"]}),
                           "emitted_event_ids": sorted({name for link in linked for name in link["emitted_event_ids"]}),
                           "property_ids": sorted({name for link in linked for name in link["property_ids"]})})
    used_rules = {name for item in [*facts, *relations] for name in item["compiled_rule_ids"]}
    used_events = {name for item in [*facts, *relations] for name in item["emitted_event_ids"]}
    used_properties = {name for item in facts for name in item["property_ids"]}
    model = compiled["model_spthy"]
    rule_locations = {name: deepcopy(surface_rules[name]["source_span"]) for name in sorted(used_rules)}
    event_locations = {}
    for event in sorted(used_events):
        target = _tamarin_action_name(event)
        event_locations[event] = [{"rule_id": rule_name, "source_span": deepcopy(action["source_span"])}
                                  for rule_name in sorted(used_rules)
                                  for action in surface_rules[rule_name]["actions"]
                                  if action["name"] == target]
        if not event_locations[event]:
            raise ValueError("layer1 lineage: mapped event has no model text location")
    lemma_units = {unit["name"]: unit for unit in compiled["codegen_units"] if unit["kind"] == "lemma"}
    property_locations = {}
    for property_id in sorted(used_properties):
        if property_id not in lemma_units:
            raise ValueError("layer1 lineage: mapped property has no compiled lemma")
        rendered = render_tamarin_unit(lemma_units[property_id])
        if model.count(rendered) != 1:
            raise ValueError("layer1 lineage: mapped lemma has no unique model text location")
        start = model.index(rendered)
        property_locations[property_id] = _text_span(model, start, start + len(rendered))
    body = {"schema_version": SOURCE_SESSION_LINEAGE_VERSION if "session_execution_status" in alignment else LINEAGE_VERSION,
            "binding": {"layer1_output_sha256": bundle["content_sha256"],
                        "alignment_sha256": alignment["alignment_sha256"],
                        "requirement_environment_sha256": canonical_sha256(requirement_environment),
                        "semantic_action_plan_sha256": canonical_sha256(semantic_action_plan),
                        "protocol_dsl_sha256": compiled["protocol_dsl_sha256"],
                        "rule_ast_sha256": compiled["compiler_report"]["rule_ast_sha256"],
                        "property_ast_sha256": compiled["compiler_report"]["property_ast_sha256"],
                        "surface_check_sha256": canonical_sha256(surface_check),
                        "model_sha256": compiled["model_sha256"]},
            "facts": facts, "relations": relations, "statements": statements,
            "compiled_locations": {"rules": rule_locations, "events": event_locations,
                                   "properties": property_locations},
            "status": "needs_review", "semantic_fidelity_passed": False,
            "security_verified": False,
            "authority": "mechanical_pointer_to_compiler_artifact_not_source_entailment_or_proof"}
    if source_logic:
        body["logic_groups"] = [{"id": group["id"], "source": deepcopy(group["source"]),
                                 "output_status": "pending", "compiled_rule_ids": [],
                                 "emitted_event_ids": [], "property_ids": []}
                                for group in source_logic]
    return {**body, "lineage_sha256": canonical_sha256(body)}

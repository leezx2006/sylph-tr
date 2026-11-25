"""Candidate-specific event/property translation checks, not full refinement.

This checker does not call the compiler or its property constructor. It checks
the finite canonical event-correspondence surface against the frozen input.
Rendering consistency uses the shared renderer. Selected crypto let-bindings,
key premises and guards are checked syntactically; their full equation theory,
renderer semantics and complete Tamarin rule traces remain unproved.
"""
from __future__ import annotations

from collections import Counter
import re
from typing import Any, Mapping

from sylph_tr.hashing import canonical_sha256, text_sha256
from sylph_tr.requirements.semantic_action_environment import RequirementEnvironment
from sylph_tr.compiler.tamarin_ast import render_tamarin_unit


_CRYPTO_OPERATION_KINDS = frozenset({"build_transcript", "bind_identity", "bind_context", "build_pair", "project_pair", "derive_public_key", "encrypt_registered",
    "decrypt_owned", "sign_registered", "verify_registered_signature", "compute_mac", "verify_mac", "compare_bound_field"})
_STATE_OPERATION_KINDS = frozenset({"create_state", "consume_state", "read_persistent_state"})
CHECKED_OPERATION_KINDS = _CRYPTO_OPERATION_KINDS | _STATE_OPERATION_KINDS


def _event(name: str, arguments: list[str], time: str) -> dict[str, Any]:
    return {"kind": "action", "fact": {"name": "Event_" + name, "arguments": arguments, "persistent": False}, "timepoint": "#" + time}


def _conjunction(parts: list[dict[str, Any]]) -> dict[str, Any]:
    return parts[0] if len(parts) == 1 else {"kind": "and", "operands": parts}


def _expected_formula(kind, running, commit, left_names, right_names, same_rule):
    witness_time, trigger_time = ("i", "i") if same_rule else ("i", "j")
    parts = [_event(running, left_names, witness_time)]
    if not same_rule:
        parts.append({"kind": "order", "left": "#i", "right": "#j", "operator": "<"})
    if kind == "injective_agreement":
        parts.append({"kind": "not", "operand": {"kind": "quantifier", "quantifier": "exists",
            "variables": [{"name": "i2", "sort": "time"}],
            "body": _conjunction([_event(commit, right_names, "i2"),
                {"kind": "not", "operand": {"kind": "equality", "left": "#" + trigger_time, "right": "#i2", "operator": "="}}])}})
    return {"kind": "quantifier", "quantifier": "all",
        "variables": [{"name": name, "sort": "message"} for name in right_names] + [{"name": trigger_time, "sort": "time"}],
        "body": {"kind": "implies", "left": _event(commit, right_names, trigger_time),
            "right": {"kind": "quantifier", "quantifier": "exists",
                "variables": [] if same_rule else [{"name": witness_time, "sort": "time"}],
                "body": _conjunction(parts)}}}


def _check_crypto_operations(environment, steps, units, fail):
    """Check source operations against real terms, without calling lowering.

    This is a structural translation check, not a statement about all possible
    rule transitions. Other operations/state and extra restrictions are outside
    this check; existing experimental certification blockers remain mandatory.
    """
    checked = []
    needs_equality = False
    from sylph_tr.compiler.symbols import source_variable_symbols
    symbols = source_variable_symbols(environment.values)
    for step in steps:
        operations = step["operations"]
        selected = [(i, op) for i, op in enumerate(operations) if op["kind"] in _CRYPTO_OPERATION_KINDS]
        if not selected:
            continue
        rule_name = "Step_" + step["step_id"]
        rules = [u for u in units if u.get("kind") == "rule" and u.get("name") == rule_name]
        if len(rules) != 1:
            fail("crypto_binding", rule_name, "source crypto step needs exactly one generated rule")
            continue
        rule = rules[0]
        fresh = {op["value_ref"] for op in operations if op["kind"] == "fresh_value"}
        private_ids = {op["key_ref"] for op in operations
                       if op["kind"] in {"sign_registered", "decrypt_owned", "derive_public_key"}}
        key_bindings, helper_bindings = {}, set()

        def value(ref):
            return "'" + ref + "'" if ref in environment.public_values else "~" + symbols.get(ref,ref) if ref in fresh else symbols.get(ref,ref)

        def binding(name, term):
            name = symbols.get(name,name)
            rows = [b for b in rule["let_bindings"] if b["name"] == name]
            if len(rows) != 1 or rows[0]["term"] != term:
                fail("crypto_binding", rule_name + "." + name, "actual local computation differs from the source operation")

        def key_binder(fact_name, owners):
            rows = [p for p in rule['premises'] if p['name'] == fact_name]
            name = rows[0]['arguments'][-1] if len(rows) == 1 and rows[0]['arguments'] else ''
            expected = {'name': fact_name, 'arguments': [*owners, name], 'persistent': True}
            if (rows != [expected] or re.fullmatch('[A-Za-z][A-Za-z0-9_]*', name) is None
                    or name in environment.values
                    or (name in key_bindings and key_bindings[name] != fact_name)):
                fail('key_source', rule_name + '.' + fact_name,
                     'key needs its exact owned persistent fact and a noncapturing binder')
            key_bindings[name] = fact_name
            return name

        def helper(term, left):
            # Read the actual guard-bound temporary, not a host naming convention.
            rows = [b for b in rule['let_bindings'] if b['term'] == term
                    and b['name'] not in environment.values and b['name'] not in helper_bindings
                    and {'name': 'Eq', 'arguments': [left, b['name']], 'persistent': False} in rule['actions']]
            if not rows:
                fail('crypto_binding', rule_name, 'missing noncapturing helper computation and guard')
                return ''
            name = rows[0]['name']
            helper_bindings.add(name)
            return name

        def key(key_id, private=False):
            local_private = private or key_id in private_ids
            name = key_binder(('Ltk_' if local_private else 'Pk_') + key_id,
                              ["'" + environment.keys[key_id]['owner'] + "'"])
            return name if private or not local_private else 'pk(' + name + ')'

        def shared_key(key_id):
            return key_binder('Shared_' + key_id,
                              ["'" + owner + "'" for owner in environment.keys[key_id]['owners']])

        def guard(left, right):
            nonlocal needs_equality
            needs_equality = True
            expected = {"name": "Eq", "arguments": [left, right], "persistent": False}
            if expected not in rule["actions"]:
                fail("crypto_guard", rule_name, "required successful verification/decryption/projection guard is absent or changed")

        for index, op in selected:
            kind, output = op["kind"], op.get("output_ref")
            checked.append({"step_id": step["step_id"], "operation_index": index, "kind": kind, "output_ref": output})
            if kind == "compare_bound_field":
                guard(value(op["left_ref"]), value(op["right_ref"]))
                continue
            if kind in {"build_transcript", "bind_identity", "bind_context"}:
                components = op["components"] if kind == "build_transcript" else [
                    op["transcript_ref"], op["identity_ref" if kind == "bind_identity" else "context_ref"]]
                if len(components) < 2:
                    raise ValueError("a compiled transcript needs at least two source components")
                term = "<" + ", ".join(value(ref) for ref in components) + ">"
            elif kind in {"compute_mac", "verify_mac"}:
                calculated = f"mac({value(op['message_ref'])}, {shared_key(op['key_ref'])})"
                if kind == "compute_mac":
                    term = calculated
                else:
                    name = helper(calculated, value(op['mac_ref']))
                    binding(name, calculated)
                    guard(value(op["mac_ref"]), name)
                    term = "'verified'"
            elif kind == "build_pair":
                term = f"<{value(op['left_ref'])}, {value(op['right_ref'])}>"
            elif kind == "project_pair":
                source = value(op["pair_ref"])
                term = ("fst" if op["index"] == 0 else "snd") + f"({source})"
                guard(source, f"<fst({source}), snd({source})>")
            elif kind == "derive_public_key":
                term = key(op["key_ref"])
            elif kind == "sign_registered":
                term = f"sign({value(op['message_ref'])}, {key(op['key_ref'], private=True)})"
            elif kind == "encrypt_registered":
                private = environment.keys[op["key_ref"]]["paired_with"]
                term = f"aenc({value(op['message_ref'])}, {key(private)})"
            elif kind == "decrypt_owned":
                private = key(op["key_ref"], private=True)
                source = value(op["ciphertext_ref"])
                term = f"adec({source}, {private})"
                guard(source, f"aenc({value(output)}, pk({private}))")
            else:
                public = environment.keys[op["key_ref"]]
                private = public.get("paired_with")
                if private is None:
                    candidates = [k for k, row in environment.keys.items() if row["kind"] == "signing_private" and row["owner"] == public["owner"]]
                    if len(candidates) != 1:
                        fail("key_source", rule_name, "verification key has no unique private pair")
                        continue
                    private = candidates[0]
                public_term = key(private)
                if "public_key_ref" in op:
                    registered = helper(public_term, value(op['public_key_ref']))
                    public_term = value(op["public_key_ref"])
                    guard(public_term, registered)
                term = f"verify({value(op['signature_ref'])}, {value(op['message_ref'])}, {public_term})"
                guard(symbols.get(output,output), "true")
            binding(output, term)
    if needs_equality:
        expected = {"kind": "quantifier", "quantifier": "all",
            "variables": [{"name": "x", "sort": "message"}, {"name": "y", "sort": "message"}, {"name": "i", "sort": "time"}],
            "body": {"kind": "implies", "left": {"kind": "action", "fact": {"name": "Eq", "arguments": ["x", "y"], "persistent": False}, "timepoint": "#i"},
                     "right": {"kind": "equality", "left": "x", "right": "y", "operator": "="}}}
        restrictions = [u for u in units if u.get("kind") == "restriction" and u.get("name") == "Equality"]
        if len(restrictions) != 1 or restrictions[0].get("formula") != expected:
            fail("equality_restriction", "Equality", "Eq action must be enforced by the canonical equality restriction")
    return checked


def _check_state_routes(environment, steps, units, fail):
    """Closed inventory of declared state-fact occurrences, not MSR refinement.

    Build expectations directly from source declarations/actions, never from
    compiler transition/state metadata. Field order is significant; independent
    facts are compared as multisets so duplicates cannot silently disappear.
    """
    expected, checked, initial = [], [], []
    from sylph_tr.compiler.symbols import source_variable_symbols
    symbols = source_variable_symbols(environment.values)

    def fact(state_id, arguments):
        return {"name": "State_" + state_id, "arguments": arguments,
                "persistent": environment.states[state_id]["persistent"]}

    def occurrence(rule, section, row):
        return (rule, section, row["name"], tuple(row["arguments"]), row["persistent"])

    for step in steps:
        fresh = {op["value_ref"] for op in step["operations"] if op["kind"] == "fresh_value"}
        for index, op in enumerate(step["operations"]):
            if op["kind"] not in _STATE_OPERATION_KINDS:
                continue
            state_id = op["state_id"]
            state = environment.states[state_id]
            args = ["'" + state["owner"] + "'"] + [
                "'" + ref + "'" if ref in environment.public_values else "~" + symbols.get(ref,ref) if ref in fresh else symbols.get(ref,ref)
                for ref in state["fields"]]
            section = "conclusions" if op["kind"] == "create_state" else "premises"
            row = fact(state_id, args)
            expected.append(occurrence("Step_" + step["step_id"], section, row))
            checked.append({"step_id": step["step_id"], "operation_index": index,
                "kind": op["kind"], "state_id": state_id, "section": section, "expected_fact": row})

    for state_id, state in environment.states.items():
        if not state["initial"]:
            continue
        initial.append(state_id)
        args, premises = ["'" + state["owner"] + "'"], []
        values = {v['id']:v for v in environment.normalized['values']}
        relations = environment.semantic_relations or {}
        def initial_expression(ref,stack=()):
            if ref in stack: raise ValueError('initializer cycle')
            if ref in environment.public_values: return "'"+ref+"'"
            if ref in environment.initial_values[state['owner']]:
                name = symbols.get(ref,ref)
                premise = {'name':'Initial_'+ref,'arguments':["'"+state['owner']+"'",name],'persistent':True}
                if premise not in premises: premises.append(premise)
                return name
            nested = lambda r:initial_expression(r,(*stack,ref))
            if values[ref].get('source')=='derived':
                if ref in relations.get('transcripts',{}):
                    return '<'+', '.join(nested(r) for r in relations['transcripts'][ref])+'>'
                if ref in relations.get('hash_bindings',{}):
                    return 'h('+nested(relations['hash_bindings'][ref]['input_ref'])+')'
                if ref in relations.get('pairs',{}):
                    pair=relations['pairs'][ref]
                    return '<'+nested(pair['left_ref'])+', '+nested(pair['right_ref'])+'>'
            raise ValueError('unavailable initializer input')
        for ref in state["fields"]:
            if values[ref].get('source'):
                try: args.append(initial_expression(ref))
                except ValueError:
                    fail('state_setup',state_id,'initializer does not preserve the declared value origin')
                continue
            knowing = sorted(role for role, values in environment.initial_values.items()
                             if ref in values and ref not in environment.public_values)
            if knowing:
                args.append(ref)
                premises.append({"name": "Initial_" + ref, "arguments": ["'" + knowing[0] + "'", ref], "persistent": True})
            elif ref in environment.public_values:
                args.append("'" + ref + "'")
            else:
                args.append("~" + ref)
                premises.append({"name": "Fr", "arguments": ["~" + ref], "persistent": False})
        name = "SetupState_" + state_id
        row = fact(state_id, args)
        wanted = {"kind": "rule", "name": name, "let_bindings": [], "premises": premises,
            "actions": [{"name": "Initialized_" + state_id, "arguments": ["'" + state["owner"] + "'"], "persistent": False}],
            "conclusions": [row]}
        if [u for u in units if u.get("kind") == "rule" and u.get("name") == name] != [wanted]:
            fail("state_setup", name, "initial state must retain its exact declared owner, fields, source premises and persistence")
        expected.append(occurrence(name, "conclusions", row))

    actual = [occurrence(u["name"], section, row) for u in units if u.get("kind") == "rule"
        for section in ("premises", "actions", "conclusions") for row in u[section]
        if row["name"].startswith("State_")]
    if Counter(actual) != Counter(expected):
        fail("state_routes", "State_*", "actual state producers/consumers, owner, ordered fields or persistence differ from source")
    return checked, initial


def check_event_compilation(environment: RequirementEnvironment, plan: Mapping[str, Any], compiled: Mapping[str, Any]) -> dict[str, Any]:
    """Recheck actual input/output data; never consume a supplied 'passed' flag."""
    goals = [g for g in environment.security_goals if "argument_correspondence" in g]
    violations: list[dict[str, str]] = []
    checked_operations = []
    checked_states, checked_initial = [], []

    def fail(code, target, message):
        violations.append({"code": "event_compilation." + code, "target": target, "message": message})

    try:
        units = compiled["codegen_units"]
        properties = compiled["property_ast"]["properties"]
        steps = plan["steps"]
        checked_operations = _check_crypto_operations(environment, steps, units, fail)
        checked_states, checked_initial = _check_state_routes(environment, steps, units, fail)
        for goal in goals:
            target = str(goal["id"])
            props = [p for p in properties if p.get("id") == target]
            lemmas = [u for u in units if u.get("kind") == "lemma" and u.get("name") == target]
            if len(props) != 1 or len(lemmas) != 1:
                fail("unit_multiplicity", target, "exactly one property and one generated lemma required")
                continue
            prop, lemma = props[0], lemmas[0]
            if prop["kind"] != goal["kind"] or prop["trace_quantifier"] != "all-traces":
                fail("goal_kind", target, "compiled goal kind/quantifier differs from source")
            event_ids = [goal["running_event"], goal["commit_event"]]
            queries = prop["events"]
            if len(queries) != 2 or [q["action"] for q in queries] != event_ids:
                fail("events", target, "witness and trigger must match the declared source events")
                continue
            binder_maps, producers = [], []
            for event_id, query in zip(event_ids, queries):
                refs = environment.events[event_id]["arguments"]
                args = query["arguments"]
                if len(args) != len(refs) or any(a.get("kind") != "variable" or not isinstance(a.get("name"), str) for a in args):
                    fail("binding", target, "each source argument needs a logical variable, not a constant or dropped field")
                    break
                names = [a["name"] for a in args]
                if len(set(names)) != len(names):
                    fail("binding", target, "distinct source fields must not collapse to one trigger variable")
                binder_maps.append(dict(zip(refs, names)))
                emitters = [step for step in steps if any(op.get("event_id") == event_id and op.get("kind") in {"emit_running", "emit_commit"} for op in step["operations"])]
                if len(emitters) != 1:
                    fail("emission", event_id, "source event must have a unique emitting step")
                    break
                step = emitters[0]
                producers.append(step["step_id"])
                if query.get("producer_transition") != step["step_id"]:
                    fail("emission", event_id, "query producer does not match source step")
                fresh = {op["value_ref"] for op in step["operations"] if op["kind"] == "fresh_value"}
                from sylph_tr.compiler.symbols import source_variable_symbols
                symbols = source_variable_symbols(environment.values)
                expected_args = ["'" + ref + "'" if ref in environment.public_values else "~" + symbols.get(ref,ref) if ref in fresh else symbols.get(ref,ref) for ref in refs]
                emissions = [(u["name"], action) for u in units if u.get("kind") == "rule" for action in u["actions"] if action["name"] == "Event_" + event_id]
                if len(emissions) != 1 or emissions[0][0] != "Step_" + step["step_id"] or emissions[0][1]["arguments"] != expected_args or emissions[0][1].get("persistent", False):
                    fail("emission", event_id, "actual rule must emit the source local observations in their original positions")
            if len(binder_maps) != 2 or len(producers) != 2:
                continue
            if any(binder_maps[0][pair["running_ref"]] != binder_maps[1][pair["commit_ref"]] for pair in goal["argument_correspondence"]):
                fail("binding", target, "corresponding observations do not share the same logical binder")
            names = [[q["name"] for q in event["arguments"]] for event in queries]
            expected_formula = _expected_formula(goal["kind"], *event_ids, *names, producers[0] == producers[1])
            if goal.get('authentication_exceptions'):
                occupied = {n for group in names for n in group} | {'i', 'j', 'i2'}
                alternatives = [expected_formula['body']['right']]
                for number, exception in enumerate(goal['authentication_exceptions'], 1):
                    time = f'auth_shared_reveal_{number}'
                    while time in occupied:
                        time += '_fresh'
                    occupied.add(time)
                    kid = exception['key_id']; key = environment.keys[kid]
                    parts = [{'kind': 'action', 'fact': {'name': 'Reveal_' + kid,
                        'arguments': ["'" + r + "'" for r in key['owners']], 'persistent': False}, 'timepoint': '#' + time}]
                    if exception['timing'] == 'before_commit':
                        parts.append({'kind': 'order', 'left': '#' + time, 'right': '#' + ('i' if producers[0] == producers[1] else 'j'), 'operator': '<'})
                    alternatives.append({'kind': 'quantifier', 'quantifier': 'exists',
                        'variables': [{'name': time, 'sort': 'time'}], 'body': _conjunction(parts)})
                expected_formula['body']['right'] = {'kind': 'or', 'operands': alternatives}
            if prop["formula_ast"] != expected_formula or lemma["formula"] != expected_formula or lemma.get("trace_quantifier") != "all-traces" or lemma.get("attributes") != []:
                fail("formula", target, "formula or lemma does not express the declared full correspondence with its required order/injectivity")

        # Check exact bytes, not merely a compiler-supplied hash or AST flag.
        header = ["theory SylphTR_" + environment.protocol_id, "begin"]
        tamarin_plan = compiled["tamarin_plan"]
        if tamarin_plan["builtins"]:
            header.extend(["", "builtins: " + ", ".join(sorted(tamarin_plan["builtins"]))])
        if tamarin_plan["functions"]:
            functions = sorted((f["name"], f["arity"]) for f in tamarin_plan["functions"])
            header.extend(["", "functions: " + ", ".join(f"{name}/{arity}" for name, arity in functions)])
        for unit in units:
            header.extend(["", render_tamarin_unit(unit)])
        header.extend(["", "end", ""])
        rendered = "\n".join(header)
        if rendered != compiled["model_spthy"]:
            if compiled.get("external_model_candidate") is True:
                # This separate, closed parser consumes the complete signing
                # theory, including header, restrictions, formulas and end.
                # The rule-only surface parser is insufficient for this check.
                # Preserve the exact-byte compiler assertion for ordinary
                # compilation, and require complete declaration equality for
                # an explicitly supplied external candidate's presentation.
                from sylph_tr.verification.canonical_formula_surface import actual_units, normalize_formula
                actual, actual_surface = actual_units(compiled, environment.protocol_id)
                expected, expected_surface = actual_units({"model_spthy": rendered}, environment.protocol_id)
                if (normalize_formula(actual) != normalize_formula(expected)
                        or actual_surface['crypto_declarations'] != expected_surface['crypto_declarations']):
                    fail("model_render", "model_spthy", "actual complete declarations differ from checked generated units")
            else:
                fail("model_render", "model_spthy", "actual verifier input differs from checked generated units")
        if compiled.get("model_sha256") != text_sha256(compiled["model_spthy"]):
            fail("model_hash", "model_sha256", "compiler-supplied model hash does not bind the actual verifier input")
    except (KeyError, TypeError, ValueError, IndexError) as exc:
        fail("malformed", "compiled", f"invalid compilation evidence: {type(exc).__name__}: {exc}")

    report = {"schema_version": "sylph-tr.event-compilation-check/1.4", "passed": not violations,
        "checked_goals": [g["id"] for g in goals], "violations": violations, "refinement_proved": False,
        "checked_crypto_operations": checked_operations,
        "checked_state_operations": checked_states, "checked_initial_states": checked_initial,
        "scope": "explicit event-field correspondence, emitted arguments, canonical formula, transcript construction and staged binding, selected crypto bindings/key premises/guards, declared state routes/setup and rendering consistency; not complete source/target trace refinement",
        "requirement_sha256": canonical_sha256(environment.normalized), "plan_sha256": canonical_sha256(plan),
        "compiled_evidence_sha256": canonical_sha256(compiled), "model_sha256": text_sha256(str(compiled.get("model_spthy", "")))}
    return {**report, "report_sha256": canonical_sha256(report)}

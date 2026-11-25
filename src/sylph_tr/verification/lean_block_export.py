"""Development-only bridge from saved compiler evidence to concrete Lean blocks.

No certificate is granted here. Boundaries (network/state/fresh/other
operations) are inventoried, not claimed proved. Checked target destructors
require the independent Python guard check, whose semantic refinement remains
open. The emitted Lean theorem proves the two *extracted* blocks correspond.
"""
from __future__ import annotations

import re
from pathlib import Path
from typing import Any

from sylph_tr.requirements.semantic_action_environment import validate_requirement_environment
from sylph_tr.generation.planning.semantic_action_plan import elaborate_semantic_action_plan
from sylph_tr.hashing import canonical_sha256, text_sha256
from sylph_tr.verification.surface_state_bridge_export import (
    build_state_fact_schemas, render_state_fact_schemas, build_state_consumers, render_state_consumers,
)
from sylph_tr.verification.event_compilation import check_event_compilation
from sylph_tr.verification.tamarin_surface_parser import (
    crosscheck_codegen_surface,
    parse_surface_term,
)


_SUPPORTED = {"build_pair", "encrypt_registered", "sign_registered", "decrypt_owned", "project_pair"}
_TRANSCRIPT = {"build_transcript", "bind_identity", "bind_context"}
_EMIT = {"emit_running", "emit_commit", "emit_secret"}
_SUPPORTED |= _EMIT | _TRANSCRIPT | {"compare_bound_field", "verify_registered_signature"}


def write_lean_witness(path: Path, source: str) -> None:
    """Keep the verified file's bytes identical to the hashed UTF-8 source."""
    path.write_text(source, encoding="utf-8", newline="\n")


def _key_variables(env, rule, keys):
    """Read key identities from actual owned facts, independently of spelling."""
    result = {}
    for kid, identity in keys.items():
        owner = "'" + env.keys[kid]['owner'] + "'"
        for prefix, kind in (('Ltk_', 'privateKey'), ('Pk_', 'registeredPublic')):
            rows = [f for f in rule['premises'] if f['name'] == prefix + kid]
            if not rows:
                continue
            if len(rows) != 1 or len(rows[0]['arguments']) != 2:
                raise ValueError('ambiguous actual key premise')
            name = rows[0]['arguments'][-1]
            if (rows[0] != {'name': prefix + kid, 'arguments': [owner, name], 'persistent': True}
                    or re.fullmatch('[A-Za-z][A-Za-z0-9_]*', name) is None
                    or name in env.values or name in result):
                raise ValueError('invalid or capturing actual key binder')
            result[name] = {'kind': kind, 'key': identity}
    return result


def parse_target_term(text: str, slots: dict, public: dict, keys: dict, key_variables=None) -> dict:
    """Parse a closed canonical term fragment; never interpolate input as Lean."""
    tokens, pos = [], 0
    while pos < len(text):
        if not text[pos:].strip():
            break
        match = re.match(r"\s*(~?[A-Za-z_][A-Za-z0-9_]*|'[^']*'|[(),<>])", text[pos:])
        if not match:
            raise ValueError("unsupported target term syntax")
        tokens.append(match[1])
        pos += match.end()
    cursor = 0

    def take(expected=None):
        nonlocal cursor
        if cursor >= len(tokens) or (expected is not None and tokens[cursor] != expected):
            raise ValueError("unsupported target term structure")
        token = tokens[cursor]
        cursor += 1
        return token

    def parse():
        name = take()
        if name == "<":
            items = [parse()]
            take(",")
            items.append(parse())
            while cursor < len(tokens) and tokens[cursor] == ",":
                take(",")
                items.append(parse())
            take(">")
            # Tamarin tuple syntax is right-associated. Explicitly parsed
            # nested items stay intact; do not flatten the operand trees.
            result = items[-1]
            for item in reversed(items[:-1]):
                result = {"kind": "binary", "symbol": "pair", "left": item, "right": result}
            return result
        if cursor < len(tokens) and tokens[cursor] == "(":
            take("("); left = parse()
            if name in {"fst", "snd"}:
                take(")")
                return {"kind": "checkedProject", "first": name == "fst", "value": left}
            take(","); right = parse()
            if name == "verify":
                take(","); public_key = parse(); take(")")
                return {"kind": "verification", "signature": left, "message": right, "public_key": public_key}
            take(")")
            if name in {"sign", "aenc"}:
                return {"kind": "binary", "symbol": name, "left": left, "right": right}
            if name == "adec" and right["kind"] == "privateKey":
                return {"kind": "checkedDecrypt", "value": left, "key": right["key"]}
            raise ValueError("unsupported target function or destructor key")
        if name.startswith("'") and name[1:-1] in public:
            return {"kind": "atom", "slot": public[name[1:-1]]}
        choices = []
        if name.lstrip("~") in slots and name.lstrip('~') not in public:
            choices.append({"kind": "ref", "slot": slots[name.lstrip("~")]})
        if key_variables is not None:
            if name in key_variables:
                choices.append(key_variables[name])
        else:
            # Standalone parser compatibility only. Actual exports always pass
            # identities extracted from this rule's persistent key premises.
            for prefix, kind in (("ltk_", "privateKey"), ("pk_", "registeredPublic")):
                if name.startswith(prefix) and name[len(prefix):] in keys:
                    choices.append({"kind": kind, "key": keys[name[len(prefix):]]})
        if len(choices) != 1:
            raise ValueError("unsupported or ambiguous target identifier")
        return choices[0]

    result = parse()
    if cursor != len(tokens):
        raise ValueError("unsupported trailing target syntax")
    return result


def _lean_expr(expr: dict) -> str:
    kind = expr["kind"]
    if kind in {"ref", "atom"}:
        return f"(.{kind} {expr['slot']})"
    if kind in {"privateKey", "registeredPublic"}:
        return f"(.{kind} ⟨{expr['key'][0]}, {expr['key'][1]}⟩)"
    if kind in {"pair", "binary"}:
        prefix = ".pair" if kind == "pair" else ".binary ." + expr["symbol"]
        return f"({prefix} {_lean_expr(expr['left'])} {_lean_expr(expr['right'])})"
    if kind in {"project", "checkedProject"}:
        return f"(.{kind} {'true' if expr['first'] else 'false'} {_lean_expr(expr['value'])})"
    if kind in {"sign", "encrypt", "decrypt", "checkedDecrypt"}:
        return f"(.{kind} {_lean_expr(expr['value'])} ⟨{expr['key'][0]}, {expr['key'][1]}⟩)"
    raise ValueError("unsupported Lean expression")


def _surface_symbol_names(term: dict) -> set[str]:
    kind = term["kind"]
    if kind == "public_name":
        return {"atom:" + term["surface"]}
    if kind == "builtin_constant":
        return {"builtin:" + term["name"]}
    if kind == "application":
        names = {"function:" + term["symbol"]}
        for argument in term["arguments"]:
            names.update(_surface_symbol_names(argument))
        return names
    if kind == "tuple":
        names = {"function:pair"}
        for argument in term["arguments"]:
            names.update(_surface_symbol_names(argument))
        return names
    return set()


def _finite_surface_term(term: dict, variable_slots: dict[str, int],
                         symbol_slots: dict[str, int]) -> dict:
    kind = term["kind"]
    if kind in {"variable", "fresh_variable", "public_variable"}:
        return {"kind": "variable", "slot": variable_slots[term["name"]]}
    if kind == "public_name":
        return {"kind": "atom", "slot": symbol_slots["atom:" + term["surface"]]}
    if kind == "builtin_constant":
        return {"kind": "atom", "slot": symbol_slots["builtin:" + term["name"]]}
    if kind == "application":
        arguments = [_finite_surface_term(argument, variable_slots, symbol_slots)
                     for argument in term["arguments"]]
        if len(arguments) > 3:
            raise ValueError("finite surface substitution supports function arity at most three")
        return {"kind": "application", "slot": symbol_slots["function:" + term["symbol"]],
                "arguments": arguments}
    if kind == "tuple":
        arguments = [_finite_surface_term(argument, variable_slots, symbol_slots)
                     for argument in term["arguments"]]
        if len(arguments) < 2:
            raise ValueError("finite surface substitution requires tuple arity at least two")
        result = arguments[-1]
        for argument in reversed(arguments[:-1]):
            result = {"kind": "application", "slot": symbol_slots["function:pair"],
                      "arguments": [argument, result]}
        return result
    raise ValueError("unsupported finite surface term kind")


def _instantiate_finite_surface_term(term: dict, substitution: dict[int, dict]) -> dict:
    """Instantiate a finite surface term using an explicit ground environment."""
    kind = term["kind"]
    if kind == "variable":
        if term["slot"] not in substitution:
            raise ValueError(f"finite surface variable {term['slot']} is not grounded")
        return substitution[term["slot"]]
    if kind == "atom":
        return dict(term)
    if kind == "application":
        return {"kind": "application", "slot": term["slot"],
                "arguments": [_instantiate_finite_surface_term(argument, substitution)
                              for argument in term["arguments"]]}
    raise ValueError("unsupported finite ground term")


def _ground_finite_surface_term(term: dict, ground_atoms: dict[int, int]) -> dict:
    """Instantiate a finite surface term with distinct premise witnesses."""
    substitution = {slot: {"kind": "atom", "slot": atom}
                    for slot, atom in ground_atoms.items()}
    return _instantiate_finite_surface_term(term, substitution)


def _build_surface_shared_trace(rules: list[dict], message_routes: list[dict],
                                fact_slots: dict[str, int], term_slots: dict[str, int]) -> dict:
    """Build one finite honest schedule without claiming raw Tamarin semantics."""
    required_policy = {
        "Eq": fact_slots.get("Eq"),
        "In": fact_slots.get("In"),
        "Out": fact_slots.get("Out"),
        "true": term_slots.get("builtin:true"),
        "verify": term_slots.get("function:verify"),
        "sign": term_slots.get("function:sign"),
        "pk": term_slots.get("function:pk"),
    }
    missing = sorted(name for name, slot in required_policy.items() if slot is None)
    if missing:
        return {
            "status": "unsupported",
            "diagnostics": ["finite signature trace lacks symbols: " + ", ".join(missing)],
            "rule_count": 0,
            "initial_pool": [],
            "operations": [],
            "required_events": [],
        }

    substitution: dict[int, dict] = {}
    initial_pool: list[dict] = []
    for rule in rules:
        for premise in rule["premises"]:
            if premise["name"] != "Fr":
                continue
            if len(premise["arguments"]) != 1 or premise["arguments"][0]["kind"] != "variable":
                return {
                    "status": "unsupported",
                    "diagnostics": [f"{rule['name']} has a non-variable finite Fr premise"],
                    "rule_count": 0,
                    "initial_pool": [],
                    "operations": [],
                    "required_events": [],
                }
            slot = premise["arguments"][0]["slot"]
            substitution.setdefault(slot, {"kind": "atom", "slot": 1000000 + slot})
            initial_pool.append({
                "name": premise["name"],
                "persistent": premise["persistent"],
                "symbol_slot": premise["symbol_slot"],
                "arguments": [_instantiate_finite_surface_term(
                    argument, substitution) for argument in premise["arguments"]],
            })
    if not initial_pool or not message_routes:
        return {
            "status": "unsupported",
            "diagnostics": ["finite shared trace requires Fr premises and explicit message routes"],
            "rule_count": 0,
            "initial_pool": [],
            "operations": [],
            "required_events": [],
        }

    routes_by_sender: dict[int, list[tuple[int, dict]]] = {}
    for route_index, route in enumerate(message_routes):
        sender_index = route["raw_out_surface_path"][1]
        receiver_index = route["raw_in_surface_path"][1]
        if receiver_index <= sender_index:
            return {
                "status": "unsupported",
                "diagnostics": [f"message route {route_index} is not forward in the parsed rule order"],
                "rule_count": 0,
                "initial_pool": [],
                "operations": [],
                "required_events": [],
            }
        routes_by_sender.setdefault(sender_index, []).append((route_index, route))

    operations: list[dict] = []
    persistent_facts: list[dict] = []
    persistent_grounding: list[dict] = []

    def match_ground(pattern: dict, ground: dict, bindings: dict) -> bool:
        if pattern['kind'] == 'variable':
            slot = pattern['slot']
            if slot in bindings:
                return bindings[slot] == ground
            bindings[slot] = ground
            return True
        if pattern['kind'] != ground['kind'] or pattern['slot'] != ground['slot']:
            return False
        if pattern['kind'] == 'atom':
            return True
        left, right = pattern['arguments'], ground['arguments']
        return len(left) == len(right) and all(match_ground(a, b, bindings) for a, b in zip(left, right))

    unresolved_bindings: list[dict] = []
    for rule_index, rule in enumerate(rules):
        local = dict(substitution)
        for premise_index, premise in enumerate(rule['premises']):
            if not premise['persistent']:
                continue
            matches = []
            for fact in persistent_facts:
                if (fact['symbol_slot'] != premise['symbol_slot']
                        or len(fact['arguments']) != len(premise['arguments'])):
                    continue
                grounded = dict(local)
                if all(match_ground(a, b, grounded) for a, b in zip(premise['arguments'], fact['arguments'])):
                    matches.append((grounded, fact['origin']))
            if matches and all(candidate == matches[0][0] for candidate, _ in matches):
                local.update(matches[0][0])
                persistent_grounding.append({'rule_index': rule_index, 'premise_index': premise_index,
                                             'origin': matches[0][1]})
        for binding in rule["bindings"]:
            try:
                grounded = _instantiate_finite_surface_term(binding["term"], local)
            except ValueError:
                unresolved_bindings.append({
                    "rule": rule["name"], "name_slot": binding["name_slot"]
                })
                continue
            local[binding["name_slot"]] = grounded
            substitution[binding["name_slot"]] = grounded
        for conclusion_index, conclusion in enumerate(rule['conclusions']):
            if conclusion['persistent']:
                try:
                    arguments = [_instantiate_finite_surface_term(a, local) for a in conclusion['arguments']]
                except ValueError:
                    continue
                persistent_facts.append({'symbol_slot': conclusion['symbol_slot'], 'arguments': arguments,
                                         'origin': [rule_index, conclusion_index]})
        operations.append({"kind": "apply_rule", "rule_index": rule_index,
                           "rule_name": rule["name"]})
        for route_index, route in routes_by_sender.get(rule_index, []):
            conclusion_index = route["raw_out_surface_path"][3]
            output_fact = rule["conclusions"][conclusion_index]
            if (output_fact["name"] != "Out" or len(output_fact["arguments"]) != 1):
                raise ValueError("finite shared trace route does not identify a unary Out fact")
            try:
                message = _instantiate_finite_surface_term(output_fact["arguments"][0], local)
            except ValueError as error:
                return {
                    "status": "unsupported",
                    "diagnostics": [
                        f"message route {route_index} cannot be grounded for a finite shared trace: {error}"
                    ],
                    "rule_count": 0,
                    "initial_pool": [],
                    "operations": [],
                    "required_events": [],
                }
            operations.extend([
                {"kind": "enqueue_output", "output_symbol": required_policy["Out"],
                 "message": message, "route_index": route_index},
                {"kind": "deliver_packet", "input_symbol": required_policy["In"],
                 "queue_index": 0, "route_index": route_index},
            ])

    required_event_names = ["Event_AliceRunning", "Event_BobCommit"]
    if any(name not in fact_slots for name in required_event_names):
        return {
            "status": "unsupported",
            "diagnostics": ["finite shared trace lacks required signature events"],
            "rule_count": 0,
            "initial_pool": [],
            "operations": [],
            "required_events": [],
        }
    return {
        "status": "exported_unchecked",
        "rule_count": len(rules),
        "initial_pool": initial_pool,
        "operations": operations,
        "policy": {
            "equality_fact_symbol": required_policy["Eq"],
            "true_atom": required_policy["true"],
            "verify_symbol": required_policy["verify"],
            "sign_symbol": required_policy["sign"],
            "public_key_symbol": required_policy["pk"],
            "encryption_symbol": term_slots.get("function:aenc"),
            "decryption_symbol": term_slots.get("function:adec"),
        },
        "required_events": [{"name": name, "symbol_slot": fact_slots[name]}
                            for name in required_event_names],
        "unresolved_export_bindings": unresolved_bindings,
        "persistent_grounding": persistent_grounding,
        "refinement_proved": False,
        "boundary": (
            "One finite honest schedule over the parsed constructor rules. Fr witnesses are distinct "
            "ground atoms and Out/In routing is an explicit queue operation. Eq supports only the "
            "signature and configured asymmetric decryption equations. Public-key witness bindings "
            "come from prior ground persistent conclusions, not invented atom values. No official Tamarin freshness, "
            "adversary knowledge, restrictions, equational unification, search or MSR trace refinement."
        ),
    }


def _build_surface_crypto_guard_bridge(trace, term_slots, variable_slots, public_slots,
                                       key_slots, fresh_declarations, key_variables=None):
    """Automatic finite guard witness; not a protocol or source-state refinement."""
    def unsupported(reason):
        return {'status': 'unsupported', 'diagnostics': [reason], 'refinement_proved': False}

    if trace.get('status') != 'exported_unchecked':
        return unsupported('requires an exported shared trace')
    if trace['policy'].get('encryption_symbol') is None:
        return {'status': 'not_applicable', 'refinement_proved': False}
    pair = term_slots.get('function:pair')
    if pair is None:
        return unsupported('requires an explicit pair symbol')
    key_variables = key_variables if key_variables is not None else {
        'ltk_' + name: {'kind': 'privateKey', 'key': key} for name, key in key_slots.items()}
    key_projection = [{'surface_atom': 1000000 + variable_slots[name], 'key': list(row['key'])}
                      for name, row in key_variables.items()
                      if row['kind'] == 'privateKey' and name in variable_slots]
    atoms = [(term_slots["atom:'" + name + "'"], atom) for name, atom in public_slots.items()
             if "atom:'" + name + "'" in term_slots]
    atoms += [(1000000 + variable_slots[d['value_ref']], d['finite_witness_atom'])
              for d in fresh_declarations if d['value_ref'] in variable_slots]
    atoms = sorted(set(atoms))
    if (len({a for a, _ in atoms}) != len(atoms) or len({b for _, b in atoms}) != len(atoms)
            or len({r['surface_atom'] for r in key_projection}) != len(key_projection)
            or len({tuple(r['key']) for r in key_projection}) != len(key_projection)
            or {a for a, _ in atoms} & {r['surface_atom'] for r in key_projection}):
        return unsupported('ambiguous atom or key inverse mapping')
    return {'status': 'exported_unchecked', 'pair_symbol': pair,
            'key_projection': key_projection,
            'message_atom_projection': [{'surface_atom': a, 'target_atom': b} for a, b in atoms],
            'refinement_proved': False,
            'boundary': 'Round-trip-checked finite normalized guards on the existing shared pool only; '
                        'not typed state-machine, Python extraction or official Tamarin refinement.'}


def _render_surface_crypto_guard_bridge(bridge):
    if bridge.get('status') != 'exported_unchecked':
        return []

    def mapping(variable, pairs, fallback):
        return 'fun ' + variable + ' => ' + ''.join(
            f'if {variable} = {left} then {right} else ' for left, right in pairs) + fallback

    def key(row):
        return f"⟨{row['key'][0]}, {row['key'][1]}⟩"

    keys, atoms = bridge['key_projection'], bridge['message_atom_projection']
    return [
        'open SylphTRFormal.TamarinSurfaceSignatureBridge',
        'def raw_surface_crypto_guard_bridge : SignatureBridge := {',
        '  policy := raw_surface_shared_trace_policy',
        f"  pairSymbol := {bridge['pair_symbol']}",
        '  keyOfAtom := ' + mapping('atom', [(r['surface_atom'], 'some ' + key(r)) for r in keys], 'none'),
        '  surfaceKey := ' + mapping('key', [(key(r), 'some ' + str(r['surface_atom'])) for r in keys], 'none'),
        '  messageAtom := ' + mapping('atom', [(r['surface_atom'], r['target_atom']) for r in atoms], 'atom'),
        '  surfaceAtom := ' + mapping('atom', [(r['target_atom'], 'some ' + str(r['surface_atom'])) for r in atoms], 'none'),
        '}',
        'def raw_surface_crypto_trace_result : Option TraceState :=',
        '  runProjectedTrace raw_surface_crypto_guard_bridge raw_surface_shared_trace_rules',
        '    raw_surface_shared_trace_ops raw_surface_shared_trace_initial',
        'theorem raw_surface_crypto_trace_nonempty :',
        '    raw_surface_crypto_trace_result.isSome = true := by decide',
        '#print axioms raw_surface_crypto_trace_nonempty',
        'theorem raw_surface_crypto_trace_refinement (final : TraceState)',
        '    (accepted : raw_surface_crypto_trace_result = some final) :',
        '    runTrace raw_surface_shared_trace_policy raw_surface_shared_trace_rules',
        '      raw_surface_shared_trace_ops raw_surface_shared_trace_initial = some final :=',
        '  run_projected_trace_refinement raw_surface_crypto_guard_bridge raw_surface_shared_trace_rules',
        '    raw_surface_shared_trace_ops raw_surface_shared_trace_initial final accepted',
        '#print axioms raw_surface_crypto_trace_refinement',
    ]


def _build_surface_signature_bridge(trace: dict, term_slots: dict[str, int],
                                    variable_slots: dict[str, int],
                                    public_slots: dict[str, int],
                                    key_slots: dict[str, list[int]],
                                    fresh_declarations: list[dict],
                                    blocks: list[dict], key_variables=None) -> dict:
    """Expose the finite renaming from an actual signature term to typed Target.

    The bridge is intentionally available only for one canonical signature
    output whose key and every message atom can be tied to existing source
    slots.  Missing or ambiguous evidence returns ``unsupported`` rather than
    inventing a projection.
    """
    unsupported = lambda diagnostic: {
        "status": "unsupported",
        "diagnostics": [diagnostic],
        "refinement_proved": False,
    }
    if trace.get("status") != "exported_unchecked":
        return unsupported("finite signature bridge requires an exported shared trace")
    pair_symbol = term_slots.get("function:pair")
    sign_symbol = trace["policy"]["sign_symbol"]
    public_key_symbol = trace["policy"]["public_key_symbol"]
    if pair_symbol is None:
        return unsupported("finite signature bridge lacks the tuple constructor")
    if pair_symbol == sign_symbol:
        return unsupported("finite signature bridge requires distinct tuple and signature symbols")

    signatures = [operation["message"] for operation in trace["operations"]
                  if operation["kind"] == "enqueue_output"
                  and operation["message"].get("kind") == "application"
                  and operation["message"].get("slot") == sign_symbol
                  and len(operation["message"].get("arguments", [])) == 2]
    if len(signatures) != 1:
        return unsupported("finite signature bridge requires exactly one canonical signature output")
    signature = signatures[0]
    message, raw_key = signature["arguments"]
    if raw_key.get("kind") != "atom":
        return unsupported("finite signature bridge requires a ground private-key atom")
    key_atom = raw_key["slot"]
    key_variables = key_variables if key_variables is not None else {
        'ltk_' + name: {'kind': 'privateKey', 'key': key} for name, key in key_slots.items()}
    key_candidates = [list(row['key']) for name, row in key_variables.items()
                      if row['kind'] == 'privateKey' and name in variable_slots
                      and 1000000 + variable_slots[name] == key_atom]
    if len(key_candidates) != 1:
        return unsupported("finite signature key atom has no unique typed key identity")

    atom_projection: dict[int, int] = {}

    def add_projection(surface_atom: int, target_atom: int) -> bool:
        previous = atom_projection.get(surface_atom)
        if previous is not None and previous != target_atom:
            return False
        atom_projection[surface_atom] = target_atom
        return True

    for name, target_atom in public_slots.items():
        surface_atom = term_slots.get("atom:'" + name + "'")
        if surface_atom is not None and not add_projection(surface_atom, target_atom):
            return unsupported("finite signature bridge has conflicting public-atom projections")
    for declaration in fresh_declarations:
        ref = declaration["value_ref"]
        if ref in variable_slots and not add_projection(
                1000000 + variable_slots[ref], declaration["finite_witness_atom"]):
            return unsupported("finite signature bridge has conflicting fresh-atom projections")

    key = key_candidates[0]
    typed_candidates = []
    for block_index, block in enumerate(blocks):
        for instruction in block["target_instructions"]:
            expression = instruction.get("expression", {})
            if (instruction.get("kind") == "assign"
                    and expression.get("kind") == "binary"
                    and expression.get("symbol") == "sign"
                    and expression.get("right") == {"kind": "privateKey", "key": key}
                    and expression.get("left", {}).get("kind") == "ref"):
                typed_candidates.append((block_index, expression["left"]["slot"],
                                         instruction["slot"]))
    if len(typed_candidates) != 1:
        return unsupported("finite signature bridge requires one matching typed signature assignment")
    typed_block_index, typed_message_slot, typed_signature_slot = typed_candidates[0]
    typed_verify_candidates = []
    for block_index, block in enumerate(blocks):
        for instruction in block["target_instructions"]:
            if (instruction.get("kind") == "verifyBind"
                    and instruction.get("public_key") == {
                        "kind": "registeredPublic", "key": key}
                    and instruction.get("message", {}).get("kind") == "ref"
                    and instruction.get("message", {}).get("slot") == typed_message_slot
                    and instruction.get("signature", {}).get("kind") == "ref"):
                typed_verify_candidates.append((
                    block_index, instruction["slot"], instruction["signature"]["slot"]
                ))
    if len(typed_verify_candidates) != 1:
        return unsupported("finite signature bridge requires one matching typed verification block")
    typed_verify_block_index, typed_verified_slot, typed_verify_signature_slot = \
        typed_verify_candidates[0]

    def project(term: dict) -> dict:
        if term["kind"] == "atom":
            atom = term["slot"]
            if atom == key_atom:
                return {"kind": "privateKey", "key": key}
            if atom not in atom_projection:
                raise ValueError(f"surface message atom {atom} has no source projection")
            return {"kind": "atom", "slot": atom_projection[atom]}
        if term["kind"] != "application":
            raise ValueError("surface signature bridge supports ground constructor terms only")
        arguments = term["arguments"]
        if term["slot"] == pair_symbol and len(arguments) == 2:
            return {"kind": "binary", "symbol": "pair",
                    "left": project(arguments[0]), "right": project(arguments[1])}
        if term["slot"] == sign_symbol and len(arguments) == 2:
            return {"kind": "binary", "symbol": "sign",
                    "left": project(arguments[0]), "right": project(arguments[1])}
        if term["slot"] == public_key_symbol and len(arguments) == 1:
            return {"kind": "publicKey", "value": project(arguments[0])}
        raise ValueError("surface signature term uses a constructor outside the finite bridge")

    try:
        target_message = project(message)
        target_signature = project(signature)
        public_key = {"kind": "application", "slot": public_key_symbol,
                      "arguments": [{"kind": "atom", "slot": key_atom}]}
        target_public_key = project(public_key)
    except ValueError as error:
        return unsupported(str(error))
    return {
        "status": "exported_unchecked",
        "pair_symbol": pair_symbol,
        "signature_term": signature,
        "message_term": message,
        "public_key_term": public_key,
        "key_atom": key_atom,
        "key": key,
        "message_atom_projection": [
            {"surface_atom": surface, "target_atom": target}
            for surface, target in sorted(atom_projection.items())
        ],
        "target_message": target_message,
        "target_signature": target_signature,
        "target_public_key": target_public_key,
        "typed_block_index": typed_block_index,
        "typed_message_slot": typed_message_slot,
        "typed_signature_slot": typed_signature_slot,
        "typed_verify_block_index": typed_verify_block_index,
        "typed_verified_slot": typed_verified_slot,
        "typed_verify_signature_slot": typed_verify_signature_slot,
        "typed_initial_locals": [
            {"slot": declaration["source_slot"],
             "target": {"kind": "atom", "slot": declaration["finite_witness_atom"]}}
            for declaration in fresh_declarations
        ],
        "refinement_proved": False,
        "boundary": (
            "Round-trip-checked signature guards and their same-pool trace adapter only. "
            "The atom/key renaming and inverse are exported explicitly; Python extraction, official Tamarin "
            "terms/equations, MSR execution, adversary behavior and full trace refinement remain unproved."
        ),
    }


def _render_state_declarations(routes: list[dict]) -> list[str]:
    """Syntax witnesses plus typed-layout transport, not raw MSR semantics."""
    if not routes:
        return []
    lines = ["open SylphTRFormal.SignatureStateFrames",
             "inductive StateReference where",
             "  | publicAtom : Nat → StateReference",
             "  | freshVariable : Nat → StateReference",
             "  | boundVariable : Nat → StateReference", ""]
    for i, route in enumerate(routes):
        for side in ("source", "target"):
            header = route[side + "_header"]
            lines.append(f"def {side}_state_header_{i} : Header := "
                         f"⟨{header['state_id']}, {header['owner']}, {'true' if header['persistent'] else 'false'}⟩")
            fields = ", ".join(f".{f['kind']} {f['slot']}" for f in route[side + "_layout"])
            lines.append(f"def {side}_state_layout_{i} : List Field := [{fields}]")
            refs = ", ".join(f".{r['kind']} {r['slot']}" for r in route[side + "_references"])
            lines.append(f"def {side}_state_references_{i} : List StateReference := [{refs}]")
        for field in ("header", "layout", "references"):
            lines.append(f"theorem state_{field}_translation_{i} : target_state_{field}_{i} = source_state_{field}_{i} := by rfl")
        lines.extend([
            f"theorem state_capture_layout_{i} (s : State Message) :",
            f"    captureFrame target_state_header_{i} target_state_layout_{i} (encodeState s) =",
            f"      (captureFrame source_state_header_{i} source_state_layout_{i} s).map encodeFrame := by",
            f"  rw [state_header_translation_{i}, state_layout_translation_{i}]",
            f"  exact captureFrame_compilation source_state_header_{i} source_state_layout_{i} s",
            f"theorem state_restore_layout_{i} (frame : Frame Message) (s : State Message) :",
            f"    restoreFrame target_state_header_{i} target_state_layout_{i} (encodeFrame frame) (encodeState s) =",
            f"      (restoreFrame source_state_header_{i} source_state_layout_{i} frame s).map encodeState := by",
            f"  rw [state_header_translation_{i}, state_layout_translation_{i}]",
            f"  exact restoreFrame_compilation source_state_header_{i} source_state_layout_{i} frame s",
            f"#print axioms state_capture_layout_{i}", f"#print axioms state_restore_layout_{i}", ""])
    return lines


def _render_receive_declarations(receives: list[dict]) -> list[str]:
    """Render extracted source-message/actual-In shape equalities."""
    lines = []
    for i, receive in enumerate(receives):
        lines.extend([
            f"def source_receive_pattern_{i} : SourceExpr := {_lean_expr(receive['source_pattern'])}",
            f"def target_receive_pattern_{i} : TargetExpr := {_lean_expr(receive['target_pattern_actual'])}",
            f"theorem receive_pattern_translation_{i} :",
            f"    target_receive_pattern_{i} = compileExpr source_receive_pattern_{i} := by rfl",
            f"#print axioms receive_pattern_translation_{i}", ""])
    return lines


def _render_message_routes(routes: list[dict]) -> list[str]:
    """Render concrete declared-field/actual-Out/actual-In route checks."""
    if not routes:
        return []
    lines = ["open SylphTRFormal.SignatureHonestRouting SylphTRFormal.SignatureStateMachine", ""]
    for i, route in enumerate(routes):
        references = ", ".join(f".{r['kind']} {r['slot']}" for r in route["route_references"])
        lines.extend([
            f"def message_route_references_{i} : List RouteReference := [{references}]",
            f"def source_message_route_pattern_{i} : SourceExpr := {_lean_expr(route['source_pattern'])}",
            f"def target_message_send_pattern_{i} : TargetExpr := {_lean_expr(route['target_send_pattern_actual'])}",
            f"def target_message_receive_pattern_{i} : TargetExpr := {_lean_expr(route['target_receive_pattern_actual'])}",
            f"theorem message_route_source_references_{i} :",
            f"    sourceRoutePattern message_route_references_{i} = some source_message_route_pattern_{i} := by rfl",
            f"theorem message_route_send_translation_{i} :",
            f"    target_message_send_pattern_{i} = compileExpr source_message_route_pattern_{i} := by rfl",
            f"theorem message_route_receive_translation_{i} :",
            f"    target_message_receive_pattern_{i} = compileExpr source_message_route_pattern_{i} := by rfl",
            f"theorem message_route_actual_agreement_{i} :",
            f"    target_message_send_pattern_{i} = target_message_receive_pattern_{i} := by rfl",
            f"theorem message_route_enqueue_compilation_{i} (machine : Machine Message)",
            f"    (network : Network Message) :",
            f"    targetEnqueue message_route_references_{i} (encodeMachine machine) (encodeNetwork network) =",
            f"      (sourceEnqueue message_route_references_{i} machine network).map encodeNetwork := by",
            f"  exact enqueue_compilation message_route_references_{i} machine network",
            f"theorem message_route_observe_compilation_{i} (knowledge : Knowledge Message)",
            f"    (state : State Message) :",
            f"    (targetPacket message_route_references_{i} (encodeState state)).map",
            f"        (targetObservePacket (encodeKnowledge knowledge)) =",
            f"      (sourcePacket message_route_references_{i} state).map",
            f"        (fun packet => encodeKnowledge (sourceObservePacket knowledge packet)) := by",
            f"  exact observe_route_packet_compilation knowledge message_route_references_{i} state",
            f"#print axioms message_route_source_references_{i}",
            f"#print axioms message_route_send_translation_{i}",
            f"#print axioms message_route_receive_translation_{i}",
            f"#print axioms message_route_actual_agreement_{i}",
            f"#print axioms message_route_enqueue_compilation_{i}",
            f"#print axioms message_route_observe_compilation_{i}", ""])
    return lines


def _machine_segments(plan: dict, blocks: list[dict], routes: list[dict],
                      receives: list[dict], freshes: list[dict],
                      owners: dict[str, int]) -> list[dict]:
    """Normalize source order only within contiguous supported fragments.

    This does NOT recover MSR scheduling or rule atomicity. Initial states and
    every raw MSR boundary remain outside the finite machine witness. A single
    receive in a rule's leading premise region is normalized to ``enterRule``
    before state loads; this models finite ground input binding only.
    """
    block_at = {(b["step_id"], b["source_operation_indices"][0]): i for i, b in enumerate(blocks)}
    route_at = {(r["step_id"], r["operation_index"]): i for i, r in enumerate(routes)
                if r["kind"] != "initialize_state"}
    receive_at = {(r["step_id"], r["operation_index"]): i for i, r in enumerate(receives)}
    fresh_at = {(r["step_id"], r["operation_index"]): i for i, r in enumerate(freshes)}
    segments = []
    for step in plan["steps"]:
        items, indices = [], []

        def flush():
            kinds = {item["kind"] for item in items}
            if "state" in kinds or {"receive", "block"} <= kinds:
                normalized = [item["operation_index"] for item in items if item["kind"] == "receive"]
                segments.append({"step_id": step["step_id"], "role": step["role"],
                    "source_operation_indices": list(indices),
                    "source_items": [dict(item) for item in items],
                    "target_items": [dict(item) for item in items],
                    "normalized_input_operation_index": normalized[0] if normalized else None,
                    "raw_msr_refinement_proved": False,
                    "boundary": "Finite source-rule normalization with arbitrary encoded initial machine, fixed external policy/key contexts and symbolic frame selection. Ground input binding is explicit; raw In-fact provenance, adversary deduction, markers, role admission, freshness and MSR atomicity are not proved."})
            items.clear(); indices.clear()

        # Tamarin premises are simultaneous, even when the source action list
        # wrote a state premise before its network premise. Normalize only the
        # leading receive/state premise region, never operations after a local
        # computation or other boundary.
        prefix_end = 0
        ingress_kinds = {"receive_message", "consume_state", "read_persistent_state"}
        while (prefix_end < len(step["operations"])
               and step["operations"][prefix_end]["kind"] in ingress_kinds):
            prefix_end += 1
        receive_positions = [i for i in range(prefix_end)
                             if step["operations"][i]["kind"] == "receive_message"]
        if len(receive_positions) > 1:
            raise ValueError("finite machine supports at most one leading receive per rule")
        if receive_positions:
            receive_position = (step["step_id"], receive_positions[0])
            if receive_position not in receive_at:
                raise ValueError("leading receive has no independently extracted declaration")
            items.append({"kind": "receive", "receive_index": receive_at[receive_position],
                          "operation_index": receive_positions[0], "actor": owners[step["role"]]})
        for ingress_index in range(prefix_end):
            position = (step["step_id"], ingress_index)
            if position in route_at:
                items.append({"kind": "state", "route_index": route_at[position]})
                indices.append(ingress_index)

        index = prefix_end
        while index < len(step["operations"]):
            position = (step["step_id"], index)
            if position in block_at:
                block_index = block_at[position]
                covered = blocks[block_index]["source_operation_indices"]
                items.append({"kind": "block", "block_index": block_index})
                indices.extend(covered)
                index = covered[-1] + 1
            elif position in route_at:
                items.append({"kind": "state", "route_index": route_at[position]})
                indices.append(index)
                index += 1
            elif position in fresh_at:
                fresh_index = fresh_at[position]
                items.append({"kind": "fresh", "fresh_index": fresh_index,
                              "source_slot": freshes[fresh_index]["source_slot"],
                              "target_slot": freshes[fresh_index]["target_slot"],
                              "witness_atom": freshes[fresh_index]["finite_witness_atom"]})
                indices.append(index)
                index += 1
            else:
                flush()
                index += 1
        flush()
    return segments


def _link_message_route_segments(routes: list[dict], segments: list[dict]) -> None:
    """Bind a route only to uniquely adjacent finite sender/receiver segments."""
    for route in routes:
        sender = [i for i, segment in enumerate(segments)
                  if segment["step_id"] == route["sender_step_id"]
                  and segment["source_operation_indices"]
                  and max(segment["source_operation_indices"]) + 1 == route["sender_operation_index"]]
        receiver = [i for i, segment in enumerate(segments)
                    if segment["step_id"] == route["receiver_step_id"]
                    and segment["normalized_input_operation_index"] == route["receiver_operation_index"]]
        linked = len(sender) == 1 and len(receiver) == 1
        route["sender_segment_index"] = sender[0] if len(sender) == 1 else None
        route["receiver_segment_index"] = receiver[0] if len(receiver) == 1 else None
        route["honest_segment_linked"] = linked
        route["honest_segment_link_boundary"] = (None if linked else
            "finite sender or receiver segment is missing, non-adjacent, or ambiguous")


def _render_machine_segments(segments: list[dict], routes: list[dict]) -> list[str]:
    if not segments:
        return []
    lines = ["open SylphTRFormal.SignatureStateMachine", ""]
    for i, segment in enumerate(segments):
        for side, typ in (("source", "SourceOp"), ("target", "TargetOp")):
            operations = []
            for item in segment[side + "_items"]:
                if item["kind"] == "receive":
                    operation = f".enterRule {item['actor']} _input"
                    if side == "target":
                        operation = f".enterRule {item['actor']} (fun n => (_input n).map encode)"
                    operations.append(operation)
                    continue
                if item["kind"] == "block":
                    operations.append(f".block {side}_{item['block_index']}")
                    continue
                if item["kind"] == "fresh":
                    operations.append(
                        f".fresh {item[side + '_slot']} (.atom {item['witness_atom']})")
                    continue
                r = item["route_index"]
                route = routes[r]
                kind = ("save" if route["kind"] == "create_state" else "load") if side == "source" else route["target_operation"]
                literals = [ref["slot"] for ref in route[side + "_references"] if ref["kind"] == "publicAtom"]
                if kind == "save" and literals:
                    # Fixed literals are not local variables. Materialize
                    # them before capture, from each side's own references.
                    operations.append(".block [" + ", ".join(f".assign {slot} (.atom {slot})" for slot in literals) + "]")
                args = f"{side}_state_header_{r} {side}_state_layout_{r}"
                operations.append(f".save {args}" if kind == "save" else f".load (_frameIndices {r}) {args}")
                if kind == "load" and literals:
                    # A fixed literal in a premise is a match, not an
                    # assignment that could turn an incompatible frame valid.
                    operations.append(".block [" + ", ".join(f".requireEqual (.ref {slot}) (.atom {slot})" for slot in literals) + "]")
            lines.append(f"def {side}_machine_{i} (_frameIndices : Nat → Nat) "
                         f"(_input : Nat → Option Message) : List {typ} := [" + ",\n  ".join(operations) + "]")
        lines.extend([
            f"theorem machine_translation_{i} (frameIndices : Nat → Nat) (input : Nat → Option Message) :",
            f"    target_machine_{i} frameIndices input = (source_machine_{i} frameIndices input).map compileOp := by rfl",
            f"theorem machine_execution_{i} (frameIndices : Nat → Nat) (input : Nat → Option Message) (policy : AccessPolicy)",
            f"    (contexts : Nat → KeyContext) (m : Machine Message) :",
            f"    runTargetMachine policy contexts (target_machine_{i} frameIndices input) (encodeMachine m) =",
            f"      (runSourceMachine policy contexts (source_machine_{i} frameIndices input) m).map encodeMachine := by",
            f"  rw [machine_translation_{i}]",
            f"  exact run_machine_compilation policy contexts (source_machine_{i} frameIndices input) m",
            f"#print axioms machine_execution_{i}", ""])
    return lines


def _render_fresh_declarations(freshes: list[dict]) -> list[str]:
    if not freshes:
        return []
    lines = []
    for index, fresh in enumerate(freshes):
        lines.extend([
            f"def source_fresh_slot_{index} : Nat := {fresh['source_slot']}",
            f"def target_fresh_slot_{index} : Nat := {fresh['target_slot']}",
            f"theorem fresh_slot_translation_{index} : target_fresh_slot_{index} = source_fresh_slot_{index} := by rfl",
            "",
        ])
    return lines


def _render_verified_flow(flow: dict | None) -> list[str]:
    if not flow or not flow["operations"]:
        return []
    rendered = []
    for operation in flow["operations"]:
        kind = operation["kind"]
        if kind in {"verify", "restore", "emit"}:
            argument = operation["capability"] if kind in {"verify", "emit"} else operation["state_slot"]
            rendered.append(f".{kind} {argument}")
        elif kind == "save":
            caps = ", ".join(map(str, operation["capabilities"]))
            rendered.append(f".save {operation['state_slot']} [{caps}]")
        elif kind == "enterRule":
            rendered.append(".enterRule")
        else:
            raise ValueError("unsupported verified flow operation")
    ops = ",\n  ".join(rendered)
    q = "SylphTRFormal.VerifiedStateFlow"
    return [
        f"def verified_flow_ops : List {q}.Op := [{ops}]",
        f"example : ({q}.run verified_flow_ops {q}.empty).isSome = true := by decide",
        f"theorem verified_flow_observations_have_origin (final : {q}.State)",
        f"    (success : {q}.run verified_flow_ops {q}.empty = some final) :",
        f"    ∀ n, n ∈ final.observed → n ∈ final.origins :=",
        f"  {q}.observations_have_origin verified_flow_ops final success",
        "#print axioms verified_flow_observations_have_origin",
        "",
    ]


def _render_surface_scopes(rules: list[dict]) -> list[str]:
    """Render the parsed finite dependency graph for independent Lean checking."""
    if not rules:
        return []

    def numbers(values: list[int]) -> str:
        return ", ".join(str(value) for value in values)

    lines = ["open SylphTRFormal.TamarinSurfaceScope", ""]
    for index, rule in enumerate(rules):
        bindings = ", ".join(
            f"⟨{binding['name_slot']}, [{numbers(binding['dependency_slots'])}]⟩"
            for binding in rule["bindings"]
        )
        lines.extend([
            f"def raw_surface_scope_{index} : RuleScope := {{",
            f"  premiseBound := [{numbers(rule['premise_bound_slots'])}]",
            f"  bindings := [{bindings}]",
            f"  actionUses := [{numbers(rule['action_use_slots'])}]",
            f"  conclusionUses := [{numbers(rule['conclusion_use_slots'])}]",
            "}",
            f"example : scopeCheck raw_surface_scope_{index} = true := by decide",
            f"theorem raw_surface_scope_sound_{index} : ∃ available,",
            f"    extendBindings raw_surface_scope_{index}.premiseBound raw_surface_scope_{index}.bindings = some available ∧",
            f"      containsAll available (raw_surface_scope_{index}.actionUses ++ raw_surface_scope_{index}.conclusionUses) = true :=",
            f"  scope_check_sound raw_surface_scope_{index} (by decide)",
            f"#print axioms raw_surface_scope_sound_{index}",
            "",
        ])
    return lines


def _render_surface_substitutions(rules: list[dict]) -> list[str]:
    """Render concrete finite substitutions over independently parsed terms."""
    if not rules:
        return []

    def term(value: dict) -> str:
        kind = value["kind"]
        if kind == "variable":
            return f".variable {value['slot']}"
        if kind == "atom":
            return f".atom {value['slot']}"
        if kind == "application":
            arguments = value["arguments"]
            rendered = [term(argument) for argument in arguments]
            return {
                0: f".app0 {value['slot']}",
                1: f".app1 {value['slot']} ({rendered[0]})" if rendered else "",
                2: f".app2 {value['slot']} ({rendered[0]}) ({rendered[1]})" if len(rendered) >= 2 else "",
                3: f".app3 {value['slot']} ({rendered[0]}) ({rendered[1]}) ({rendered[2]})" if len(rendered) >= 3 else "",
            }[len(arguments)]
        raise ValueError("unsupported rendered surface term")

    lines = ["open SylphTRFormal.TamarinSurfaceSubstitution", ""]
    for index, rule in enumerate(rules):
        substitution = ", ".join(
            f"({row['variable_slot']}, .atom {row['ground_atom']})"
            for row in rule["initial_substitution"]
        )
        bindings = ", ".join(
            f"⟨{row['name_slot']}, {term(row['term'])}⟩" for row in rule["bindings"]
        )
        actions = ", ".join(term(value) for value in rule["action_terms"])
        conclusions = ", ".join(term(value) for value in rule["conclusion_terms"])
        lines.extend([
            f"def raw_surface_premise_substitution_{index} : Substitution := [{substitution}]",
            f"def raw_surface_rule_terms_{index} : RuleTerms := {{",
            f"  bindings := [{bindings}]",
            f"  actionTerms := [{actions}]",
            f"  conclusionTerms := [{conclusions}]",
            "}",
            f"example : (instantiateRule raw_surface_premise_substitution_{index} raw_surface_rule_terms_{index}).isSome = true := by decide",
            f"theorem raw_surface_substitution_sound_{index} : ∃ actions conclusions,",
            f"    instantiateRule raw_surface_premise_substitution_{index} raw_surface_rule_terms_{index} = some (actions, conclusions) :=",
            f"  instantiate_rule_sound raw_surface_premise_substitution_{index} raw_surface_rule_terms_{index} (by decide)",
            f"#print axioms raw_surface_substitution_sound_{index}",
            "",
        ])
    return lines


def _render_surface_rule_executions(rules: list[dict]) -> list[str]:
    """Render actual parsed facts into finite atomic rule executions."""
    if not rules:
        return []

    def term(value: dict) -> str:
        kind = value["kind"]
        if kind == "variable":
            return f".variable {value['slot']}"
        if kind == "atom":
            return f".atom {value['slot']}"
        if kind == "application":
            rendered = [term(argument) for argument in value["arguments"]]
            if len(rendered) == 0:
                return f".app0 {value['slot']}"
            if len(rendered) == 1:
                return f".app1 {value['slot']} ({rendered[0]})"
            if len(rendered) == 2:
                return f".app2 {value['slot']} ({rendered[0]}) ({rendered[1]})"
            if len(rendered) == 3:
                return (f".app3 {value['slot']} ({rendered[0]}) "
                        f"({rendered[1]}) ({rendered[2]})")
            raise ValueError("finite rule execution supports function arity at most three")
        raise ValueError("unsupported rendered rule-execution term")

    def fact(value: dict) -> str:
        arguments = ", ".join(term(argument) for argument in value["arguments"])
        persistent = "true" if value["persistent"] else "false"
        return f"⟨{persistent}, {value['symbol_slot']}, [{arguments}]⟩"

    lines = ["open SylphTRFormal.TamarinSurfaceRuleExecution", ""]
    for index, rule in enumerate(rules):
        premises = ", ".join(fact(value) for value in rule["premises"])
        bindings = ", ".join(
            f"⟨{row['name_slot']}, {term(row['term'])}⟩" for row in rule["bindings"]
        )
        actions = ", ".join(fact(value) for value in rule["actions"])
        conclusions = ", ".join(fact(value) for value in rule["conclusions"])
        initial_pool = ", ".join(fact(value) for value in rule["initial_pool"])
        lines.extend([
            f"def raw_surface_execution_rule_{index} : SurfaceRule := {{",
            f"  premises := [{premises}]",
            f"  bindings := [{bindings}]",
            f"  actions := [{actions}]",
            f"  conclusions := [{conclusions}]",
            "}",
            f"def raw_surface_initial_pool_{index} : FactPool := [{initial_pool}]",
            f"example : (executeRule raw_surface_initial_pool_{index} raw_surface_execution_rule_{index}).isSome = true := by decide",
            f"theorem raw_surface_rule_execution_sound_{index} : ∃ result,",
            f"    executeRule raw_surface_initial_pool_{index} raw_surface_execution_rule_{index} = some result :=",
            f"  execute_rule_sound raw_surface_initial_pool_{index} raw_surface_execution_rule_{index} (by decide)",
            f"#print axioms raw_surface_rule_execution_sound_{index}",
            "",
        ])
    return lines


def _render_surface_shared_trace(trace: dict, rules: list[dict]) -> list[str]:
    """Render one shared-pool signature trace from actual parsed rules."""
    if trace.get("status") != "exported_unchecked":
        return []

    def term(value: dict) -> str:
        kind = value["kind"]
        if kind == "atom":
            return f".atom {value['slot']}"
        if kind == "application":
            rendered = [term(argument) for argument in value["arguments"]]
            if len(rendered) == 0:
                return f".app0 {value['slot']}"
            if len(rendered) == 1:
                return f".app1 {value['slot']} ({rendered[0]})"
            if len(rendered) == 2:
                return f".app2 {value['slot']} ({rendered[0]}) ({rendered[1]})"
            if len(rendered) == 3:
                return (f".app3 {value['slot']} ({rendered[0]}) "
                        f"({rendered[1]}) ({rendered[2]})")
            raise ValueError("finite shared trace supports function arity at most three")
        raise ValueError("shared trace operations must be ground")

    def fact(value: dict) -> str:
        arguments = ", ".join(term(argument) for argument in value["arguments"])
        persistent = "true" if value["persistent"] else "false"
        return f"⟨{persistent}, {value['symbol_slot']}, [{arguments}]⟩"

    def operation(value: dict) -> str:
        if value["kind"] == "apply_rule":
            return f".applyRule {value['rule_index']}"
        if value["kind"] == "enqueue_output":
            return f".enqueueOutput {value['output_symbol']} ({term(value['message'])})"
        if value["kind"] == "deliver_packet":
            return f".deliverPacket {value['input_symbol']} {value['queue_index']}"
        raise ValueError("unsupported finite shared-trace operation")

    policy = trace["policy"]
    initial_pool = ", ".join(fact(value) for value in trace["initial_pool"])
    operations = ",\n  ".join(operation(value) for value in trace["operations"])
    rule_references = ", ".join(
        f"raw_surface_execution_rule_{index}" for index in range(len(rules))
    )
    lines = [
        "open SylphTRFormal.TamarinSurfaceTrace",
        "",
        "def raw_surface_shared_trace_policy : CryptoGuardPolicy := {",
        f"  equalityFactSymbol := {policy['equality_fact_symbol']}",
        f"  trueAtom := {policy['true_atom']}",
        f"  verifySymbol := {policy['verify_symbol']}",
        f"  signSymbol := {policy['sign_symbol']}",
        f"  publicKeySymbol := {policy['public_key_symbol']}",
        f"  encryptionSymbol := {'none' if policy.get('encryption_symbol') is None else 'some ' + str(policy['encryption_symbol'])}",
        f"  decryptionSymbol := {'none' if policy.get('decryption_symbol') is None else 'some ' + str(policy['decryption_symbol'])}",
        "}",
        f"def raw_surface_shared_trace_rules : List SurfaceRule := [{rule_references}]",
        f"def raw_surface_shared_trace_initial : TraceState := ⟨[{initial_pool}], [], []⟩",
        f"def raw_surface_shared_trace_ops : List TraceOp := [{operations}]",
        "example : (runTrace raw_surface_shared_trace_policy raw_surface_shared_trace_rules",
        "    raw_surface_shared_trace_ops raw_surface_shared_trace_initial).isSome = true := by decide",
        "theorem raw_surface_shared_trace_sound : ∃ final,",
        "    runTrace raw_surface_shared_trace_policy raw_surface_shared_trace_rules",
        "      raw_surface_shared_trace_ops raw_surface_shared_trace_initial = some final :=",
        "  run_trace_sound raw_surface_shared_trace_policy raw_surface_shared_trace_rules",
        "    raw_surface_shared_trace_ops raw_surface_shared_trace_initial (by decide)",
        "#print axioms raw_surface_shared_trace_sound",
    ]
    for index, event in enumerate(trace["required_events"]):
        lines.extend([
            f"example : (match runTrace raw_surface_shared_trace_policy raw_surface_shared_trace_rules",
            f"    raw_surface_shared_trace_ops raw_surface_shared_trace_initial with",
            f"  | none => false",
            f"  | some final => hasActionSymbol final {event['symbol_slot']}) = true := by decide",
        ])
    lines.append("")
    return lines


def _render_surface_signature_bridge(bridge: dict) -> list[str]:
    """Render the explicit finite atom/key projection and guard theorem."""
    if bridge.get("status") != "exported_unchecked":
        return []

    def ground(term: dict) -> str:
        if term["kind"] == "atom":
            return f".atom {term['slot']}"
        if term["kind"] == "application":
            arguments = [ground(argument) for argument in term["arguments"]]
            if len(arguments) == 0:
                return f".app0 {term['slot']}"
            if len(arguments) == 1:
                return f".app1 {term['slot']} ({arguments[0]})"
            if len(arguments) == 2:
                return f".app2 {term['slot']} ({arguments[0]}) ({arguments[1]})"
            if len(arguments) == 3:
                return (f".app3 {term['slot']} ({arguments[0]}) "
                        f"({arguments[1]}) ({arguments[2]})")
        raise ValueError("unsupported finite signature-bridge ground term")

    def target(term: dict) -> str:
        kind = term["kind"]
        if kind == "atom":
            return f".atom {term['slot']}"
        if kind == "privateKey":
            return f".privateKey ⟨{term['key'][0]}, {term['key'][1]}⟩"
        if kind == "publicKey":
            return f".publicKey ({target(term['value'])})"
        if kind == "binary":
            return (f".binary .{term['symbol']} ({target(term['left'])}) "
                    f"({target(term['right'])})")
        raise ValueError("unsupported finite signature-bridge target term")

    key = bridge["key"]
    key_projection = (
        f"fun atom => if atom = {bridge['key_atom']} then "
        f"some ⟨{key[0]}, {key[1]}⟩ else none"
    )
    message_projection = "fun atom => "
    for row in bridge["message_atom_projection"]:
        message_projection += (
            f"if atom = {row['surface_atom']} then {row['target_atom']} else "
        )
    message_projection += "atom"
    message_inverse = "fun atom => "
    for row in bridge["message_atom_projection"]:
        message_inverse += (
            f"if atom = {row['target_atom']} then some {row['surface_atom']} else "
        )
    message_inverse += "none"
    key_inverse = (
        f"fun key => if key = ⟨{key[0]}, {key[1]}⟩ then "
        f"some {bridge['key_atom']} else none"
    )
    def local_function(rows: list[dict]) -> str:
        result = "fun slot => "
        for row in rows:
            result += f"if slot = {row['slot']} then some ({target(row['target'])}) else "
        return result + "none"

    initial_locals = local_function(bridge["typed_initial_locals"])
    verify_initial_locals = local_function([
        *bridge["typed_initial_locals"],
        {"slot": bridge["typed_verify_signature_slot"],
         "target": bridge["target_signature"]},
    ])
    lines = [
        "open SylphTRFormal.TamarinSurfaceSignatureBridge",
        "",
        "def raw_surface_signature_bridge : SignatureBridge := {",
        "  policy := raw_surface_shared_trace_policy",
        f"  pairSymbol := {bridge['pair_symbol']}",
        f"  keyOfAtom := {key_projection}",
        f"  messageAtom := {message_projection}",
        f"  surfaceAtom := {message_inverse}",
        f"  surfaceKey := {key_inverse}",
        "}",
        f"def raw_surface_signature_message : GroundTerm := {ground(bridge['message_term'])}",
        f"def raw_surface_signature_term : GroundTerm := {ground(bridge['signature_term'])}",
        f"def raw_surface_signature_public_key : GroundTerm := {ground(bridge['public_key_term'])}",
        f"def raw_surface_signature_target_message : Target := {target(bridge['target_message'])}",
        f"def raw_surface_signature_target_signature : Target := {target(bridge['target_signature'])}",
        f"def raw_surface_signature_target_public_key : Target := {target(bridge['target_public_key'])}",
        "def raw_surface_signature_typed_context : KeyContext :=",
        f"  ⟨[⟨{key[0]}, {key[1]}⟩], [⟨{key[0]}, {key[1]}⟩]⟩",
        "def raw_surface_signature_typed_initial : State Target :=",
        f"  ⟨{initial_locals}, [], fun _ => false⟩",
        "def raw_surface_signature_typed_verify_initial : State Target :=",
        f"  ⟨{verify_initial_locals}, [], fun _ => false⟩",
        "example : checkedProjectGround raw_surface_signature_bridge raw_surface_signature_message =",
        "    some raw_surface_signature_target_message := by decide",
        "example : checkedProjectGround raw_surface_signature_bridge raw_surface_signature_term =",
        "    some raw_surface_signature_target_signature := by decide",
        "example : checkedProjectGround raw_surface_signature_bridge raw_surface_signature_public_key =",
        "    some raw_surface_signature_target_public_key := by decide",
        "example : surfaceSignatureGuard raw_surface_signature_bridge raw_surface_signature_term",
        "    raw_surface_signature_message raw_surface_signature_public_key = true := by decide",
        "example : projectedSignatureGuard raw_surface_signature_bridge raw_surface_signature_term",
        "    raw_surface_signature_message raw_surface_signature_public_key = true := by decide",
        "theorem raw_surface_signature_guard_refinement :",
        "    surfaceSignatureGuard raw_surface_signature_bridge raw_surface_signature_term",
        "        raw_surface_signature_message raw_surface_signature_public_key =",
        "      projectedSignatureGuard raw_surface_signature_bridge raw_surface_signature_term",
        "        raw_surface_signature_message raw_surface_signature_public_key := by",
        "  exact canonical_signature_guard_refinement raw_surface_signature_bridge",
        f"    raw_surface_signature_message {bridge['key_atom']} ⟨{key[0]}, {key[1]}⟩",
        "    raw_surface_signature_target_message (by decide) (by decide) (by decide)",
        "    (by decide) (by decide)",
        "#print axioms raw_surface_signature_guard_refinement",
        "def raw_surface_projected_trace_result : Option TraceState :=",
        "  runProjectedTrace raw_surface_signature_bridge raw_surface_shared_trace_rules",
        "    raw_surface_shared_trace_ops raw_surface_shared_trace_initial",
        "theorem raw_surface_projected_trace_nonempty :",
        "    raw_surface_projected_trace_result.isSome = true := by decide",
        "theorem raw_surface_projected_trace_refinement (final : TraceState)",
        "    (accepted : raw_surface_projected_trace_result = some final) :",
        "    runTrace raw_surface_shared_trace_policy raw_surface_shared_trace_rules",
        "      raw_surface_shared_trace_ops raw_surface_shared_trace_initial = some final :=",
        "  run_projected_trace_refinement raw_surface_signature_bridge raw_surface_shared_trace_rules",
        "    raw_surface_shared_trace_ops raw_surface_shared_trace_initial final accepted",
        "#print axioms raw_surface_projected_trace_refinement",
        "example : raw_surface_projected_trace_result =",
        "    runTrace raw_surface_shared_trace_policy raw_surface_shared_trace_rules",
        "      raw_surface_shared_trace_ops raw_surface_shared_trace_initial := by",
        "  cases result : raw_surface_projected_trace_result with",
        "  | none =>",
        "    have nonempty := raw_surface_projected_trace_nonempty",
        "    simp [result] at nonempty",
        "  | some final => exact (raw_surface_projected_trace_refinement final result).symm",
        "theorem raw_surface_signature_typed_block_correspondence :",
        f"    (runTarget raw_surface_signature_typed_context target_{bridge['typed_block_index']}",
        "      raw_surface_signature_typed_initial).map (fun final =>",
        f"        (final.locals {bridge['typed_message_slot']}, final.locals {bridge['typed_signature_slot']})) =",
        "      some (some raw_surface_signature_target_message,",
        "        some raw_surface_signature_target_signature) := by decide",
        "#print axioms raw_surface_signature_typed_block_correspondence",
        "theorem raw_surface_signature_typed_verification_correspondence :",
        f"    (runTarget raw_surface_signature_typed_context target_{bridge['typed_verify_block_index']}",
        "      raw_surface_signature_typed_verify_initial).map (fun final =>",
        f"        final.verified {bridge['typed_verified_slot']}) = some true := by decide",
        "#print axioms raw_surface_signature_typed_verification_correspondence",
        "",
    ]
    return lines


def _state_guard_bridge_name(signature_bridge, crypto_bridge):
    if (crypto_bridge or {}).get('status') == 'exported_unchecked':
        return 'raw_surface_crypto_guard_bridge'
    if (signature_bridge or {}).get('status') == 'exported_unchecked':
        return 'raw_surface_signature_bridge'
    return None


def render_lean_blocks(blocks: list[dict], state_declarations: list[dict] | None = None,
                       machine_segments: list[dict] | None = None,
                       receive_declarations: list[dict] | None = None,
                       message_routes: list[dict] | None = None,
                       fresh_declarations: list[dict] | None = None,
                       verified_flow_projection: dict | None = None,
                       surface_scope_rules: list[dict] | None = None,
                       surface_substitution_rules: list[dict] | None = None,
                       surface_rule_execution_rules: list[dict] | None = None,
                       surface_shared_trace: dict | None = None,
                       surface_signature_bridge: dict | None = None,
                       include_state_bridge: bool = False,
                       surface_crypto_guard_bridge: dict | None = None,
                       state_consumer_bridge: dict | None = None) -> str:
    """Only numeric/name-free normalized constructors enter Lean source."""
    state_guard = _state_guard_bridge_name(surface_signature_bridge, surface_crypto_guard_bridge)
    imports = ["import SignatureHonestRouting" if message_routes else "import SignatureStateMachine" if machine_segments else "import SignatureStateFrames" if state_declarations else "import SignatureBlock"]
    if verified_flow_projection and verified_flow_projection["operations"]:
        imports.append("import VerifiedStateFlow")
    if surface_scope_rules:
        imports.append("import TamarinSurfaceScope")
    if surface_substitution_rules:
        imports.append("import TamarinSurfaceSubstitution")
    if surface_rule_execution_rules:
        imports.append("import TamarinSurfaceRuleExecution")
    if surface_shared_trace and surface_shared_trace.get("status") == "exported_unchecked":
        imports.append("import TamarinSurfaceTrace")
    if surface_crypto_guard_bridge and surface_crypto_guard_bridge.get('status') == 'exported_unchecked':
        imports.append('import TamarinSurfaceSignatureBridge')
    if surface_signature_bridge and surface_signature_bridge.get("status") == "exported_unchecked":
        imports.append("import TamarinSurfaceSignatureBridge")
    if include_state_bridge and state_guard:
        imports.append("import TamarinSurfaceStateBridge")
    lines = imports + ["open SylphTRFormal.SignatureCryptoTerms SylphTRFormal.SignatureBlock", ""]
    for index, block in enumerate(blocks):
        for side, typ in (("source", "SourceInstruction"), ("target", "TargetInstruction")):
            items = []
            for instruction in block[side + "_instructions"]:
                kind = instruction["kind"]
                if kind == "assign":
                    items.append(f".assign {instruction['slot']} {_lean_expr(instruction['expression'])}")
                elif kind == "emit":
                    items.append(f".emit {instruction['label']} {_lean_expr(instruction['expression'])}")
                elif kind == "requireEqual":
                    items.append(f".requireEqual {_lean_expr(instruction['left'])} {_lean_expr(instruction['right'])}")
                elif kind == "verifyBind":
                    key = (f"⟨{instruction['key'][0]}, {instruction['key'][1]}⟩" if side == "source"
                           else _lean_expr(instruction["public_key"]))
                    items.append(f".verifyBind {instruction['slot']} {_lean_expr(instruction['message'])} {_lean_expr(instruction['signature'])} {key}")
                elif kind == "requireVerified":
                    items.append(f".requireVerified {instruction['slot']}")
                else:
                    raise ValueError("unsupported Lean instruction")
            lines.append(f"def {side}_{index} : List {typ} := [" + ",\n  ".join(items) + "]")
        lines.extend([
            f"theorem translation_{index} : target_{index} = source_{index}.map compileInstruction := by rfl",
            f"theorem execution_{index} (ctx : KeyContext) (s : State Message) :",
            f"    runTarget ctx target_{index} (encodeState s) = (runSource ctx source_{index} s).map encodeState := by",
            f"  rw [translation_{index}]",
            f"  exact run_compilation ctx source_{index} s",
            f"#print axioms execution_{index}", ""])
    lines.extend(_render_receive_declarations(receive_declarations or []))
    lines.extend(_render_message_routes(message_routes or []))
    lines.extend(_render_fresh_declarations(fresh_declarations or []))
    lines.extend(_render_state_declarations(state_declarations or []))
    lines.extend(_render_machine_segments(machine_segments or [], state_declarations or []))
    lines.extend(_render_verified_flow(verified_flow_projection))
    lines.extend(_render_surface_scopes(surface_scope_rules or []))
    lines.extend(_render_surface_substitutions(surface_substitution_rules or []))
    lines.extend(_render_surface_rule_executions(surface_rule_execution_rules or []))
    lines.extend(_render_surface_shared_trace(
        surface_shared_trace or {}, surface_rule_execution_rules or []))
    lines.extend(_render_surface_signature_bridge(surface_signature_bridge or {}))
    lines.extend(_render_surface_crypto_guard_bridge(surface_crypto_guard_bridge or {}))
    if include_state_bridge and state_guard:
        lines.extend(render_state_fact_schemas(build_state_fact_schemas(
            state_declarations or [], surface_rule_execution_rules or [], blocks, surface_shared_trace or {}),
            state_guard))
        if state_consumer_bridge:
            lines.extend(render_state_consumers(state_consumer_bridge, state_guard))
    return "\n".join(lines)


def _extract_receive_declarations(env, plan: dict, compiled: dict, slots: dict,
                                  public: dict, keys: dict) -> list[dict]:
    """Compare declared message packing with independently read actual In facts.

    The equality is later checked by Lean. It is deliberately weaker than raw
    network/MSR refinement: it says only that the extracted ground constructor
    pattern is the compilation of the declared source message pattern.
    """
    receives = []

    def value(ref: str) -> dict:
        return {"kind": "atom" if ref in public else "ref", "slot": slots[ref]}

    def pack(arguments: list[dict], *, target: bool) -> dict:
        if not arguments:
            raise ValueError("receive message has no fields")
        result = arguments[-1]
        for argument in reversed(arguments[:-1]):
            result = ({"kind": "binary", "symbol": "pair", "left": argument, "right": result}
                      if target else {"kind": "pair", "left": argument, "right": result})
        return result

    for step in plan["steps"]:
        rules = [(i, unit) for i, unit in enumerate(compiled["codegen_units"])
                 if unit.get("kind") == "rule" and unit.get("name") == "Step_" + step["step_id"]]
        if len(rules) != 1:
            raise ValueError("receive declaration has missing or ambiguous actual rule")
        unit_index, rule = rules[0]
        receive_ops = [(i, op) for i, op in enumerate(step["operations"])
                       if op["kind"] == "receive_message"]
        if not receive_ops:
            continue
        actual_facts = [(i, fact) for i, fact in enumerate(rule["premises"])
                        if fact["name"] == "In"]
        if len(receive_ops) != 1 or len(actual_facts) != 1:
            raise ValueError("finite receive extraction requires exactly one source receive and one actual In fact per rule")
        operation_index, operation = receive_ops[0]
        fact_index, fact = actual_facts[0]
        if fact.get("persistent", False) or len(fact["arguments"]) != 1:
            raise ValueError("actual In fact must be linear with exactly one packed argument")
        message = env.messages[operation["message_id"]]
        fields = list(message.get('receive_fields', message['fields']))
        source_pattern = pack([value(ref) for ref in fields], target=False)
        source_encoding = pack([value(ref) for ref in fields], target=True)
        actual_pattern = parse_target_term(fact["arguments"][0], slots, public, keys, _key_variables(env, rule, keys))
        receives.append({
            "step_id": step["step_id"], "operation_index": operation_index,
            "message_id": operation["message_id"], "source_fields": fields,
            "source_pattern": source_pattern,
            "target_pattern_source_encoding": source_encoding,
            "target_pattern_actual": actual_pattern,
            "actual_fact_path": ["codegen_units", unit_index, "premises", fact_index],
            "actual_arguments": list(fact["arguments"]),
            "raw_input_refinement_proved": False,
            "boundary": "Constructor-pattern equality only; raw In-fact matching, adversary deduction, message provenance and MSR rule substitution remain unproved.",
        })
    return receives


def _extract_fresh_declarations(env, plan: dict, compiled: dict, slots: dict) -> list[dict]:
    """Bind source fresh operations to independently read actual Fr facts.

    Each declaration receives a distinct concrete atom solely for the finite
    Lean executability witness. This is not a proof of nominal freshness,
    uniqueness across traces, or Tamarin's global Fr semantics.
    """
    declarations = []
    for step in plan["steps"]:
        rules = [(unit_index, unit) for unit_index, unit in enumerate(compiled["codegen_units"])
                 if unit.get("kind") == "rule" and unit.get("name") == "Step_" + step["step_id"]]
        if len(rules) != 1:
            raise ValueError("fresh declaration has missing or ambiguous actual rule")
        unit_index, rule = rules[0]
        for operation_index, operation in enumerate(step["operations"]):
            if operation["kind"] != "fresh_value":
                continue
            ref = operation["value_ref"]
            matches = [(fact_index, fact) for fact_index, fact in enumerate(rule["premises"])
                       if fact["name"] == "Fr" and fact.get("persistent", False) is False
                       and fact["arguments"] == ["~" + ref]]
            if len(matches) != 1:
                raise ValueError("fresh operation has missing or ambiguous actual Fr fact")
            fact_index, fact = matches[0]
            declaration_index = len(declarations)
            declarations.append({
                "step_id": step["step_id"], "operation_index": operation_index,
                "value_ref": ref, "source_slot": slots[ref], "target_slot": slots[ref],
                "finite_witness_atom": 1000000 + declaration_index,
                "actual_fact_path": ["codegen_units", unit_index, "premises", fact_index],
                "actual_arguments": list(fact["arguments"]),
                "global_freshness_refinement_proved": False,
                "boundary": "Exact Fr-reference extraction plus a distinct finite witness atom only; nominal freshness, cross-trace uniqueness, substitution and raw MSR Fr semantics remain unproved.",
            })
    return declarations


def _extract_message_routes(env, plan: dict, compiled: dict, slots: dict,
                            public: dict, keys: dict,
                            surface_crosscheck: dict, *, route_limits=None) -> list[dict]:
    """Independently join each complete declared route to actual Out/In facts.

    Partial development fixtures may intentionally contain only one endpoint;
    those cannot establish an honest route and are omitted rather than
    fabricated. Ambiguous endpoints still fail closed.
    """
    actual_rules = {}
    for unit_index, unit in enumerate(compiled["codegen_units"]):
        if unit.get("kind") == "rule" and unit.get("name", "").startswith("Step_"):
            step_id = unit["name"][len("Step_"):]
            actual_rules.setdefault(step_id, []).append((unit_index, unit))
    surface_rules = {
        rule["name"]: (rule_index, rule)
        for rule_index, rule in enumerate(surface_crosscheck["rules"])
    }

    def value(ref: str) -> dict:
        return {"kind": "atom" if ref in public else "ref", "slot": slots[ref]}

    def pack(arguments: list[dict], *, target: bool) -> dict:
        if not arguments:
            raise ValueError("message route has no fields")
        result = arguments[-1]
        for argument in reversed(arguments[:-1]):
            result = ({"kind": "binary", "symbol": "pair", "left": argument, "right": result}
                      if target else {"kind": "pair", "left": argument, "right": result})
        return result

    sends, receives = {}, {}
    for step in plan["steps"]:
        for operation_index, operation in enumerate(step["operations"]):
            if operation["kind"] == "send_message":
                sends.setdefault(operation["message_id"], []).append((step, operation_index))
            elif operation["kind"] == "receive_message":
                receives.setdefault(operation["message_id"], []).append((step, operation_index))

    routes = []
    for message_id, message in env.messages.items():
        send_count = len(sends.get(message_id, []))
        receive_count = len(receives.get(message_id, []))
        if send_count > 1 or receive_count > 1:
            raise ValueError("finite message route requires exactly one sender and receiver operation")
        if send_count != 1 or receive_count != 1:
            continue
        receiver_fields = message.get('receive_fields', message['fields'])
        if receiver_fields != message['fields']:
            limit = {'message_id': message_id, 'sender_fields': list(message['fields']),
                     'receiver_fields': list(receiver_fields), 'status': 'unsupported',
                     'reason': 'this development honest-route equality has no receiver-local substitution theorem; the input pattern is retained separately',
                     'proof_authority': 'none'}
            if route_limits is None:
                raise ValueError('unsupported receiver-local honest route: ' + message_id)
            route_limits.append(limit)
            continue
        sender, sender_operation_index = sends[message_id][0]
        receiver, receiver_operation_index = receives[message_id][0]
        if sender["role"] != message["sender"] or receiver["role"] != message["receiver"]:
            raise ValueError("message route role differs from declared sender or receiver")

        def actual(step: dict, fact_name: str, section: str):
            rules = actual_rules.get(step["step_id"], [])
            if len(rules) != 1:
                raise ValueError("message route has missing or ambiguous actual rule")
            unit_index, rule = rules[0]
            facts = [(fact_index, fact) for fact_index, fact in enumerate(rule[section])
                     if fact["name"] == fact_name]
            if len(facts) != 1:
                raise ValueError("message route has missing or ambiguous actual network fact")
            fact_index, fact = facts[0]
            if fact.get("persistent", False) or len(fact["arguments"]) != 1:
                raise ValueError("actual network fact must be linear with exactly one packed argument")
            rule_name = rule["name"]
            if rule_name not in surface_rules:
                raise ValueError("message route has no crosschecked raw surface rule")
            surface_rule_index, surface_rule = surface_rules[rule_name]
            surface_fact = surface_rule[section][fact_index]
            if surface_fact.get("persistent", False) or len(surface_fact["arguments"]) != 1:
                raise ValueError("raw surface network fact must be linear with exactly one packed argument")
            return (
                fact,
                surface_fact,
                ["codegen_units", unit_index, section, fact_index],
                ["rules", surface_rule_index, section, fact_index],
                dict(surface_fact["source_span"]),
            )

        out_fact, raw_out_fact, out_path, raw_out_path, raw_out_span = actual(
            sender, "Out", "conclusions"
        )
        in_fact, raw_in_fact, in_path, raw_in_path, raw_in_span = actual(
            receiver, "In", "premises"
        )
        fields = list(message["fields"])
        source_pattern = pack([value(ref) for ref in fields], target=False)
        source_encoding = pack([value(ref) for ref in fields], target=True)
        routes.append({
            "message_id": message_id, "source_fields": fields,
            "declared_sender": message["sender"], "declared_receiver": message["receiver"],
            "sender_step_id": sender["step_id"], "sender_operation_index": sender_operation_index,
            "receiver_step_id": receiver["step_id"], "receiver_operation_index": receiver_operation_index,
            "source_pattern": source_pattern, "target_pattern_source_encoding": source_encoding,
            "target_send_pattern_actual": parse_target_term(raw_out_fact["arguments"][0], slots, public, keys,
                _key_variables(env, actual_rules[sender['step_id']][0][1], keys)),
            "target_receive_pattern_actual": parse_target_term(raw_in_fact["arguments"][0], slots, public, keys,
                _key_variables(env, actual_rules[receiver['step_id']][0][1], keys)),
            "route_references": [{"kind": "publicAtom" if ref in public else "local", "slot": slots[ref]}
                                 for ref in fields],
            "actual_out_fact_path": out_path, "actual_out_arguments": list(out_fact["arguments"]),
            "actual_in_fact_path": in_path, "actual_in_arguments": list(in_fact["arguments"]),
            "raw_out_surface_path": raw_out_path, "raw_out_source_span": raw_out_span,
            "raw_in_surface_path": raw_in_path, "raw_in_source_span": raw_in_span,
            "raw_out_arguments": list(raw_out_fact["arguments"]),
            "raw_in_arguments": list(raw_in_fact["arguments"]),
            "raw_surface_crosschecked": True,
            "raw_network_refinement_proved": False,
            "boundary": "Final .spthy fact spelling and span are independently parsed and crosschecked. Honest constructor-route equality only; Tamarin parser refinement, attacker deduction, interception, replay, substitutions and raw In/Out MSR behavior remain unproved.",
        })
    return routes


def _extract_state_declarations(env, plan: dict, compiled: dict, slots: dict, owners: dict) -> list[dict]:
    """Read target fact arguments independently; never reuse expected facts.

    Types are looked up in the input symbol table, NOT inferred as proof from
    target constants. A verified-shaped field remains an unproved raw marker
    normalization boundary even when the declaration equality is checked.
    """
    state_slots = {name: i for i, name in enumerate(env.states)}
    routes, occurrences = [], {}

    def layout(refs):
        return [{"kind": "verified" if env.values[ref].kind == "Verified" else "message", "slot": slots[ref]}
                for ref in refs]

    def target_reference(term):
        if term.startswith("'") and term.endswith("'") and term[1:-1] in env.public_values:
            ref, kind = term[1:-1], "publicAtom"
        elif re.fullmatch(r"~[A-Za-z_][A-Za-z0-9_]*", term) and term[1:] in slots:
            ref, kind = term[1:], "freshVariable"
        elif term in slots:
            ref, kind = term, "boundVariable"
        else:
            raise ValueError("unsupported actual state field reference")
        return ref, {"kind": kind, "slot": slots[ref]}

    def add(state_id, kind, step_id, operation_index, rule_name, section, fresh):
        state = env.states[state_id]
        rules = [(i, u) for i, u in enumerate(compiled["codegen_units"])
                 if u.get("kind") == "rule" and u.get("name") == rule_name]
        if len(rules) != 1:
            raise ValueError("state declaration has missing or ambiguous actual rule")
        unit_index, rule = rules[0]
        matches = [(i, f) for i, f in enumerate(rule[section]) if f["name"] == "State_" + state_id]
        occurrence_key = (rule_name, section, state_id)
        occurrence = occurrences.get(occurrence_key, 0)
        if occurrence >= len(matches):
            raise ValueError("state declaration has missing actual fact occurrence")
        occurrences[occurrence_key] = occurrence + 1
        fact_index, fact = matches[occurrence]
        actual_args = fact["arguments"]
        if not actual_args or actual_args[0] not in {"'" + owner + "'" for owner in owners}:
            raise ValueError("unsupported actual state owner")
        if type(fact["persistent"]) is not bool:
            raise ValueError("actual state persistence must be boolean")
        parsed = [target_reference(arg) for arg in actual_args[1:]]
        source_refs = [{"kind": "publicAtom" if ref in env.public_values else
                       "freshVariable" if ref in fresh else "boundVariable", "slot": slots[ref]}
                      for ref in state["fields"]]
        routes.append({"step_id": step_id, "operation_index": operation_index, "kind": kind, "state_id": state_id,
            "target_operation": "save" if section == "conclusions" else "load",
            "actual_fact_path": ["codegen_units", unit_index, section, fact_index],
            "actual_arguments": list(actual_args),
            "source_header": {"state_id": state_slots[state_id], "owner": owners[state["owner"]], "persistent": state["persistent"]},
            "target_header": {"state_id": state_slots[fact["name"][len("State_"):]],
                              "owner": owners[actual_args[0][1:-1]], "persistent": fact["persistent"]},
            "source_layout": layout(state["fields"]), "target_layout": layout([ref for ref, _ in parsed]),
            "source_references": source_refs, "target_references": [term for _, term in parsed],
            "execution_refinement_proved": False,
            "boundary": "Declaration/slot equality only; raw state terms, verified markers, constant materialization, freshness, initialization, access and linear consumption are not encoded execution proofs."})

    for step in plan["steps"]:
        fresh = {op["value_ref"] for op in step["operations"] if op["kind"] == "fresh_value"}
        for index, op in enumerate(step["operations"]):
            if op["kind"] in {"create_state", "consume_state", "read_persistent_state"}:
                add(op["state_id"], op["kind"], step["step_id"], index, "Step_" + step["step_id"],
                    "conclusions" if op["kind"] == "create_state" else "premises", fresh)
    for state_id, state in env.states.items():
        if state["initial"]:
            fresh = {ref for ref in state["fields"] if ref not in env.public_values and
                     not any(ref in refs for refs in env.initial_values.values())}
            add(state_id, "initialize_state", None, None, "SetupState_" + state_id, "conclusions", fresh)
    return routes


def _link_state_guard_routes(event_guard_links: list[dict], state_declarations: list[dict]) -> None:
    """Bind state-carried verification guards to an independently read fact.

    This proves only the finite extracted layout/slot connection used by the
    Lean machine.  It intentionally does not claim that a raw Tamarin term
    named ``verified_auth`` has an authenticated type.
    """
    for link in event_guard_links:
        if link["producer_kind"] not in {"consume_state", "read_persistent_state"}:
            continue
        matches = [(index, route) for index, route in enumerate(state_declarations)
                   if route["step_id"] == link["step_id"]
                   and route["operation_index"] == link["producer_operation_index"]
                   and route["kind"] == link["producer_kind"]
                   and route["state_id"] == link["producer_state_id"]]
        if len(matches) != 1:
            raise ValueError("verified state guard has missing or ambiguous actual state route")
        route_index, route = matches[0]
        if route["target_operation"] != "load":
            raise ValueError("verified state guard is not backed by an actual state premise")
        expected = {"kind": "verified", "slot": link["guard_slot"]}
        source_positions = [i for i, item in enumerate(route["source_layout"]) if item == expected]
        target_positions = [i for i, item in enumerate(route["target_layout"]) if item == expected]
        if source_positions != target_positions or len(source_positions) != 1:
            raise ValueError("verified state guard slot is absent, duplicated, or reordered")
        position = source_positions[0]
        if route["target_references"][position]["slot"] != link["guard_slot"]:
            raise ValueError("verified state guard target reference differs from the source capability")
        link["state_guard_route_index"] = route_index
        link["actual_state_fact_path"] = list(route["actual_fact_path"])
        link["state_route_refinement_proved"] = False


def _extract_verified_flow(plan: dict, env, compiled: dict, blocks: list[dict],
                           state_declarations: list[dict], event_guard_links: list[dict],
                           slots: dict[str, int]) -> dict:
    """Project the actual checked plan into the finite provenance policy."""
    block_ops = {(block["step_id"], operation_index): block_index
                 for block_index, block in enumerate(blocks)
                 for operation_index in block["source_operation_indices"]}
    state_ops = {(route["step_id"], route["operation_index"]): route_index
                 for route_index, route in enumerate(state_declarations)
                 if route["step_id"] is not None}
    guard_ops = {}
    for link_index, link in enumerate(event_guard_links):
        guard_ops.setdefault((link["step_id"], link["operation_index"], link["guard_ref"]), []).append(link_index)
    actual_rules = {}
    for unit_index, unit in enumerate(compiled["codegen_units"]):
        if unit.get("kind") == "rule" and unit.get("name", "").startswith("Step_"):
            actual_rules.setdefault(unit["name"][len("Step_"):], []).append((unit_index, unit))

    operations, boundaries = [], []
    previous_relevant_step = None
    for step in plan["steps"]:
        step_rows = []
        for operation_index, operation in enumerate(step["operations"]):
            position = (step["step_id"], operation_index)
            kind = operation["kind"]
            if kind == "verify_registered_signature":
                output = operation["output_ref"]
                if env.values[output].kind != "Verified" or position not in block_ops:
                    continue
                rules = actual_rules.get(step["step_id"], [])
                if len(rules) != 1:
                    raise ValueError("verified flow has missing or ambiguous actual producer rule")
                unit_index, rule = rules[0]
                guards = [(action_index, action) for action_index, action in enumerate(rule["actions"])
                          if action["name"] == "Eq" and action["arguments"] == [output, "true"]
                          and not action.get("persistent", False)]
                if len(guards) != 1:
                    raise ValueError("verified flow producer has missing or ambiguous actual successful Eq guard")
                action_index, guard = guards[0]
                step_rows.append({"kind": "verify", "capability": slots[output],
                                  "step_id": step["step_id"], "operation_index": operation_index,
                                  "block_index": block_ops[position],
                                  "actual_eq_action_path": ["codegen_units", unit_index, "actions", action_index],
                                  "actual_eq_arguments": list(guard["arguments"])})
            elif kind in {"create_state", "consume_state", "read_persistent_state"}:
                verified = [slots[ref] for ref in env.states[operation["state_id"]]["fields"]
                            if env.values[ref].kind == "Verified"]
                if not verified:
                    continue
                if position not in state_ops:
                    raise ValueError("verified flow has no independently extracted state route")
                route_index = state_ops[position]
                route = state_declarations[route_index]
                if kind == "create_state":
                    step_rows.append({"kind": "save", "state_slot": route["source_header"]["state_id"],
                                      "capabilities": verified, "step_id": step["step_id"],
                                      "operation_index": operation_index, "state_route_index": route_index,
                                      "actual_state_fact_path": list(route["actual_fact_path"])})
                else:
                    step_rows.append({"kind": "restore", "state_slot": route["source_header"]["state_id"],
                                      "capabilities": verified, "step_id": step["step_id"],
                                      "operation_index": operation_index, "state_route_index": route_index,
                                      "actual_state_fact_path": list(route["actual_fact_path"])})
            elif kind in _EMIT:
                event = env.events[operation["event_id"]]
                for ref in event["guard_verified"]:
                    links = guard_ops.get((step["step_id"], operation_index, ref), [])
                    if len(links) != 1:
                        boundaries.append({"step_id": step["step_id"],
                                           "operation_index": operation_index,
                                           "event_id": operation["event_id"],
                                           "guard_ref": ref,
                                           "reason": "guarded event is outside a uniquely checked finite block/state link"})
                        continue
                    link = event_guard_links[links[0]]
                    step_rows.append({"kind": "emit", "capability": slots[ref],
                                      "step_id": step["step_id"], "operation_index": operation_index,
                                      "event_guard_link_index": links[0],
                                      "actual_event_path": list(link["actual_event_path"]),
                                      "actual_event_arguments": list(link["actual_event_arguments"])})
        if step_rows:
            if previous_relevant_step is not None and previous_relevant_step != step["step_id"]:
                operations.append({"kind": "enterRule", "after_step_id": previous_relevant_step,
                                   "before_step_id": step["step_id"]})
            operations.extend(step_rows)
            previous_relevant_step = step["step_id"]
    return {
        "operations": operations,
        "projection_complete": not boundaries,
        "boundary_operations": boundaries,
        "raw_tamarin_refinement_proved": False,
        "boundary": "Concrete projection of checked plan blocks, state routes and event guards into the finite provenance policy; raw verify/Eq/restriction/State MSR semantics remain unproved.",
    }


def export_lean_blocks(requirement: dict, plan: dict, compiled: dict) -> dict[str, Any]:
    env = validate_requirement_environment(requirement)
    elaborate_semantic_action_plan(plan, env)
    surface_crosscheck = crosscheck_codegen_surface(compiled)
    check = check_event_compilation(env, plan, compiled)
    if not check["passed"]:
        raise ValueError("compilation evidence rejected: " + str(check["violations"]))
    slots = {name: i for i, name in enumerate(env.values)}
    public = {name: slots[name] for name in env.public_values}
    owners = {name: i for i, name in enumerate(env.roles)}
    keys = {name: [owners[row["owner"]], i] for i, (name, row) in enumerate(env.keys.items())
            if row["kind"] in {"signing_private", "decryption_private"}}
    event_slots = {name: i for i, name in enumerate(env.events)}
    event_arities = {name: len(row["arguments"]) for name, row in env.events.items()}
    blocks, boundaries, event_guard_links, transcript_bindings = [], [], [], []
    surface_key_variables = {}
    count = 0

    def value(ref):
        return {"kind": "atom" if ref in public else "ref", "slot": slots[ref]}

    def pack(arguments, target=False):
        if not arguments:
            raise ValueError("unsupported empty event argument vector")
        result = arguments[-1]
        for argument in reversed(arguments[:-1]):
            result = {"kind": "binary", "symbol": "pair", "left": argument, "right": result} if target else {
                "kind": "pair", "left": argument, "right": result}
        return result

    for step in plan["steps"]:
        pending_source, pending_target, indices = [], [], []
        local_verified = {}
        rules = [(unit_index, unit)
                 for unit_index, unit in enumerate(compiled["codegen_units"])
                 if unit.get("kind") == "rule"
                 and unit.get("name") == "Step_" + step["step_id"]]
        if len(rules) != 1:
            raise ValueError("compilation evidence has missing or ambiguous step rule")
        unit_index, rule = rules[0]
        key_variables = _key_variables(env, rule, keys)
        for name, identity in key_variables.items():
            if name in surface_key_variables and surface_key_variables[name] != identity:
                raise ValueError('key variable has different identities across finite surface rules')
            surface_key_variables[name] = identity
        # Order is a serialization check, NOT a claim of distinct Tamarin times:
        # all action facts in a single MSR rule share its trace position.
        actual_event_positions = [(action_index, action)
                                  for action_index, action in enumerate(rule["actions"])
                                  if action["name"] not in {
                                      "Eq", "Event_HostStepReached_" + step["step_id"]}]
        actual_events = [action for _, action in actual_event_positions]
        expected_events = ["Event_" + op["event_id"] for op in step["operations"] if op["kind"] in _EMIT]
        if [a["name"] for a in actual_events] != expected_events:
            raise ValueError("event sequence/multiplicity differs from source operations")
        event_cursor = 0
        fresh = {op["value_ref"] for op in step["operations"] if op["kind"] == "fresh_value"}

        def rendered_ref(ref):
            return "~" + ref if ref in fresh else "'" + ref + "'" if ref in public else ref

        def flush():
            if indices:
                blocks.append({"step_id": step["step_id"], "source_operation_indices": list(indices),
                    "source_instructions": list(pending_source), "target_instructions": list(pending_target)})
                indices.clear(); pending_source.clear(); pending_target.clear()
            local_verified.clear()

        for index, op in enumerate(step["operations"]):
            count += 1
            kind = op["kind"]
            if kind not in _SUPPORTED:
                flush()
                boundaries.append({"step_id": step["step_id"], "operation_index": index, "kind": kind,
                    "reason": "outside extracted local block fragment; not proved or omitted from full-protocol accounting"})
                if kind in {"consume_state", "read_persistent_state"}:
                    # Tamarin rule premises are simultaneous. Finite machine
                    # execution places this actual state load before the next
                    # local block, so only this operation's verified cells may
                    # be consumed by a later guarded event in the same rule.
                    local_verified.update({
                        ref: index for ref in env.states[op["state_id"]]["fields"]
                        if env.values[ref].kind == "Verified"
                    })
                continue
            if kind in _EMIT:
                event_id = op["event_id"]
                action_index, action = actual_event_positions[event_cursor]
                event_cursor += 1
                arguments = env.events[event_id]["arguments"]
                if len(action["arguments"]) != len(arguments):
                    raise ValueError("event argument arity differs from source declaration")
                required = env.events[event_id]["guard_verified"]
                unresolved = [ref for ref in required if ref not in local_verified]
                if unresolved:
                    flush()
                    boundaries.append({"step_id": step["step_id"], "operation_index": index, "kind": kind,
                        "event_id": event_id, "unresolved_verified_refs": unresolved,
                        "reason": "event verification dependency crosses an unproved local-block boundary"})
                    continue
                for ref in required:
                    producer_index = local_verified[ref]
                    producer = step["operations"][producer_index]
                    producer_kind = producer["kind"]
                    actual_eq_arguments = None
                    producer_state_id = None
                    if producer_kind == "verify_registered_signature":
                        guards = [a for a in rule["actions"] if a["name"] == "Eq"
                            and a["arguments"] == [ref, "true"] and not a.get("persistent", False)]
                        if not guards:
                            raise ValueError("event verification dependency has no actual successful Eq guard")
                        actual_ref = guards[0]["arguments"][0]
                        actual_eq_arguments = list(guards[0]["arguments"])
                    elif producer_kind in {"consume_state", "read_persistent_state"}:
                        # No new Eq action is expected here. The capability is
                        # admitted only through the independently extracted
                        # state premise and is linked to that route below.
                        actual_ref = ref
                        producer_state_id = producer["state_id"]
                    else:
                        raise ValueError("event verification dependency has unsupported provenance")
                    pending_source.append({"kind": "requireVerified", "slot": slots[ref]})
                    pending_target.append({"kind": "requireVerified", "slot": slots[actual_ref]})
                    event_guard_links.append({"step_id": step["step_id"], "operation_index": index,
                        "event_id": event_id, "guard_ref": ref, "guard_slot": slots[ref],
                        "producer_operation_index": producer_index,
                        "producer_kind": producer_kind, "producer_state_id": producer_state_id,
                        "actual_eq_arguments": actual_eq_arguments,
                        "actual_event_path": ["codegen_units", unit_index, "actions", action_index],
                        "actual_event_arguments": list(action["arguments"]),
                        "block_index": len(blocks), "normalization_proved": False})
                source = {"kind": "emit", "label": event_slots[event_id],
                    "expression": pack([value(ref) for ref in arguments])}
                target = {"kind": "emit", "label": event_slots[event_id],
                    "expression": pack([parse_target_term(term, slots, public, keys, key_variables) for term in action["arguments"]], True)}
                pending_source.append(source); pending_target.append(target); indices.append(index)
                continue
            if kind == "compare_bound_field":
                expected = [rendered_ref(op["left_ref"]), rendered_ref(op["right_ref"])]
                guards = [a for a in rule["actions"] if a["name"] == "Eq" and a["arguments"] == expected]
                if not guards:
                    raise ValueError("compilation evidence missing explicit comparison guard")
                # Repeated equal guards are idempotent; their placement among
                # simultaneous MSR actions is not a sequential guard proof.
                pending_source.append({"kind": "requireEqual", "left": value(op["left_ref"]), "right": value(op["right_ref"])})
                pending_target.append({"kind": "requireEqual",
                    "left": parse_target_term(guards[0]["arguments"][0], slots, public, keys, key_variables),
                    "right": parse_target_term(guards[0]["arguments"][1], slots, public, keys, key_variables)})
                indices.append(index)
                continue
            if kind == "verify_registered_signature":
                if "public_key_ref" in op:
                    flush()
                    boundaries.append({"step_id": step["step_id"], "operation_index": index, "kind": kind,
                        "reason": "network-advertised public key equality needs a separate normalization proof"})
                    continue
                public_key = env.keys[op["key_ref"]]
                candidates = [name for name, row in env.keys.items()
                    if row["kind"] == "signing_private" and row["owner"] == public_key["owner"]]
                private = public_key.get("paired_with")
                if private is None and len(candidates) == 1:
                    private = candidates[0]
                if private not in keys:
                    raise ValueError("compilation evidence has no unambiguous verification key pair")
                bindings = [b for b in rule["let_bindings"] if b["name"] == op["output_ref"]]
                if len(bindings) != 1:
                    raise ValueError("compilation evidence has ambiguous verification binding")
                try:
                    actual = parse_target_term(bindings[0]["term"], slots, public, keys, key_variables)
                except ValueError as exc:
                    flush()
                    boundaries.append({"step_id": step["step_id"], "operation_index": index, "kind": kind, "reason": str(exc)})
                    continue
                if actual["kind"] != "verification":
                    raise ValueError("compilation evidence verification binding is not verify")
                pending_source.append({"kind": "verifyBind", "slot": slots[op["output_ref"]],
                    "message": value(op["message_ref"]), "signature": value(op["signature_ref"]), "key": keys[private]})
                pending_target.append({"kind": "verifyBind", "slot": slots[op["output_ref"]],
                    "message": actual["message"], "signature": actual["signature"], "public_key": actual["public_key"]})
                indices.append(index)
                local_verified[op["output_ref"]] = index
                continue
            output = op["output_ref"]
            if kind in _TRANSCRIPT:
                components = op["components"] if kind == "build_transcript" else [
                    op["transcript_ref"], op["identity_ref" if kind == "bind_identity" else "context_ref"]]
                if len(components) < 2:
                    raise ValueError("unsupported transcript arity")
                expression = pack([value(ref) for ref in components])
            elif kind == "build_pair":
                expression = {"kind": "pair", "left": value(op["left_ref"]), "right": value(op["right_ref"])}
            elif kind == "project_pair":
                expression = {"kind": "project", "first": op["index"] == 0, "value": value(op["pair_ref"])}
            else:
                key_id = env.keys[op["key_ref"]]["paired_with"] if kind == "encrypt_registered" else op["key_ref"]
                expression = {"kind": {"sign_registered": "sign", "encrypt_registered": "encrypt", "decrypt_owned": "decrypt"}[kind],
                    "value": value(op["ciphertext_ref"] if kind == "decrypt_owned" else op["message_ref"]), "key": keys[key_id]}
            bindings = [b for b in rule["let_bindings"] if b["name"] == output]
            if len(bindings) != 1:
                raise ValueError("compilation evidence has ambiguous binding")
            try:
                target = parse_target_term(bindings[0]["term"], slots, public, keys, key_variables)
            except ValueError as exc:
                flush()
                boundaries.append({"step_id": step["step_id"], "operation_index": index, "kind": kind, "reason": str(exc)})
                continue
            if kind in _TRANSCRIPT:
                transcript_bindings.append({"step_id": step["step_id"], "operation_index": index, "kind": kind,
                    "output_ref": output, "source_components": list(components), "actual_term": bindings[0]["term"],
                    "block_index": len(blocks), "instruction_index": len(pending_target),
                    "tamarin_normalization_proved": False})
            pending_source.append({"kind": "assign", "slot": slots[output], "expression": expression})
            pending_target.append({"kind": "assign", "slot": slots[output], "expression": target})
            local_verified.pop(output, None)
            indices.append(index)
        flush()
    receive_declarations = _extract_receive_declarations(env, plan, compiled, slots, public, keys)
    fresh_declarations = _extract_fresh_declarations(env, plan, compiled, slots)
    message_route_limits = []
    message_routes = _extract_message_routes(
        env, plan, compiled, slots, public, keys, surface_crosscheck, route_limits=message_route_limits
    )
    state_declarations = _extract_state_declarations(env, plan, compiled, slots, owners)
    _link_state_guard_routes(event_guard_links, state_declarations)
    verified_flow_projection = _extract_verified_flow(
        plan, env, compiled, blocks, state_declarations, event_guard_links, slots)
    machine_segments = _machine_segments(
        plan, blocks, state_declarations, receive_declarations, fresh_declarations, owners)
    _link_message_route_segments(message_routes, machine_segments)
    finite_input_positions = {(segment["step_id"], segment["normalized_input_operation_index"])
                              for segment in machine_segments
                              if segment["normalized_input_operation_index"] is not None}
    for boundary in boundaries:
        if boundary["kind"] == "receive_message":
            boundary["finite_input_binding_only"] = (
                boundary["step_id"], boundary["operation_index"]) in finite_input_positions
    surface_variable_names = sorted({
        name
        for rule in surface_crosscheck["variable_source_audit"]
        for name in (
            rule["premise_bound_variables"]
            + rule["action_uses"]
            + rule["conclusion_uses"]
            + [binding["name"] for binding in rule["let_bindings"]]
            + [dependency for binding in rule["let_bindings"]
               for dependency in binding["dependencies"]]
        )
    })
    surface_variable_slots = {
        name: index for index, name in enumerate(surface_variable_names)
    }
    surface_scope_rules = [{
        "name": rule["name"],
        "premise_bound_slots": [surface_variable_slots[name]
                                  for name in rule["premise_bound_variables"]],
        "bindings": [{
            "name_slot": surface_variable_slots[binding["name"]],
            "dependency_slots": [surface_variable_slots[name]
                                   for name in binding["dependencies"]],
        } for binding in rule["let_bindings"]],
        "action_use_slots": [surface_variable_slots[name]
                              for name in rule["action_uses"]],
        "conclusion_use_slots": [surface_variable_slots[name]
                                  for name in rule["conclusion_uses"]],
    } for rule in surface_crosscheck["variable_source_audit"]]
    parsed_term_rules = []
    surface_symbol_names: set[str] = set()
    surface_fact_names: set[str] = set()
    audit_by_name = {row["name"]: row for row in surface_crosscheck["variable_source_audit"]}
    for rule in surface_crosscheck["rules"]:
        binding_terms = [{"name": binding["name"], "term": parse_surface_term(binding["term"])}
                         for binding in rule["let_bindings"]]
        parsed_facts = {section: [{
            "name": fact["name"],
            "persistent": fact["persistent"],
            "arguments": [parse_surface_term(argument) for argument in fact["arguments"]],
        } for fact in rule[section]] for section in ("premises", "actions", "conclusions")}
        action_terms = [term for fact in parsed_facts["actions"] for term in fact["arguments"]]
        conclusion_terms = [term for fact in parsed_facts["conclusions"]
                            for term in fact["arguments"]]
        for row in binding_terms:
            surface_symbol_names.update(_surface_symbol_names(row["term"]))
        for section in ("premises", "actions", "conclusions"):
            for fact in parsed_facts[section]:
                surface_fact_names.add(fact["name"])
                for term in fact["arguments"]:
                    surface_symbol_names.update(_surface_symbol_names(term))
        parsed_term_rules.append({
            "name": rule["name"], "bindings": binding_terms,
            "action_terms": action_terms, "conclusion_terms": conclusion_terms,
            "premise_bound_variables": audit_by_name[rule["name"]]["premise_bound_variables"],
            **parsed_facts,
        })
    surface_term_symbol_slots = {
        name: index for index, name in enumerate(sorted(surface_symbol_names))
    }
    surface_fact_symbol_slots = {
        name: index for index, name in enumerate(sorted(surface_fact_names))
    }
    surface_substitution_rules = [{
        "name": rule["name"],
        "initial_substitution": [{
            "variable_slot": surface_variable_slots[name],
            "ground_atom": 1000000 + surface_variable_slots[name],
        } for name in rule["premise_bound_variables"]],
        "bindings": [{
            "name_slot": surface_variable_slots[binding["name"]],
            "term": _finite_surface_term(binding["term"], surface_variable_slots,
                                         surface_term_symbol_slots),
        } for binding in rule["bindings"]],
        "action_terms": [_finite_surface_term(term, surface_variable_slots,
                                               surface_term_symbol_slots)
                         for term in rule["action_terms"]],
        "conclusion_terms": [_finite_surface_term(term, surface_variable_slots,
                                                   surface_term_symbol_slots)
                             for term in rule["conclusion_terms"]],
    } for rule in parsed_term_rules]

    def finite_fact(fact: dict) -> dict:
        return {
            "name": fact["name"],
            "persistent": fact["persistent"],
            "symbol_slot": surface_fact_symbol_slots[fact["name"]],
            "arguments": [_finite_surface_term(term, surface_variable_slots,
                                                  surface_term_symbol_slots)
                          for term in fact["arguments"]],
        }

    surface_rule_execution_rules = []
    for rule in parsed_term_rules:
        initial_substitution = {
            surface_variable_slots[name]: 1000000 + surface_variable_slots[name]
            for name in rule["premise_bound_variables"]
        }
        premises = [finite_fact(fact) for fact in rule["premises"]]
        surface_rule_execution_rules.append({
            "name": rule["name"],
            "premises": premises,
            "initial_pool": [{
                **{key: value for key, value in fact.items() if key != "arguments"},
                "arguments": [_ground_finite_surface_term(term, initial_substitution)
                              for term in fact["arguments"]],
            } for fact in premises],
            "bindings": [{
                "name_slot": surface_variable_slots[binding["name"]],
                "term": _finite_surface_term(binding["term"], surface_variable_slots,
                                             surface_term_symbol_slots),
            } for binding in rule["bindings"]],
            "actions": [finite_fact(fact) for fact in rule["actions"]],
            "conclusions": [finite_fact(fact) for fact in rule["conclusions"]],
        })
    surface_shared_trace = _build_surface_shared_trace(
        surface_rule_execution_rules, message_routes,
        surface_fact_symbol_slots, surface_term_symbol_slots)
    surface_signature_bridge = _build_surface_signature_bridge(
        surface_shared_trace, surface_term_symbol_slots, surface_variable_slots,
        public, keys, fresh_declarations, blocks, surface_key_variables)
    surface_state_bridge = build_state_fact_schemas(
        state_declarations, surface_rule_execution_rules, blocks, surface_shared_trace)
    surface_crypto_guard_bridge = _build_surface_crypto_guard_bridge(
        surface_shared_trace, surface_term_symbol_slots, surface_variable_slots,
        public, keys, fresh_declarations, surface_key_variables)
    surface_state_bridge['guard_bridge'] = _state_guard_bridge_name(
        surface_signature_bridge, surface_crypto_guard_bridge)
    state_consumer_bridge = build_state_consumers(
        surface_state_bridge, state_declarations, surface_rule_execution_rules,
        machine_segments, blocks, env.states, event_slots, owners)
    lean = render_lean_blocks(
        blocks, state_declarations, machine_segments, receive_declarations,
        message_routes, fresh_declarations, verified_flow_projection,
        surface_scope_rules, surface_substitution_rules, surface_rule_execution_rules,
        surface_shared_trace, surface_signature_bridge, include_state_bridge=True,
        surface_crypto_guard_bridge=surface_crypto_guard_bridge,
        state_consumer_bridge=state_consumer_bridge)
    report = {"schema_version": "sylph-tr.lean-block-export/1.16", "status": "exported_unchecked" if blocks or state_declarations or receive_declarations or message_routes or fresh_declarations else "unsupported",
        "lean_executed": False, "full_refinement_proved": False, "certification_unlocked": False,
        "source_operation_count": count, "covered_operation_count": sum(len(b["source_operation_indices"]) for b in blocks),
        "exported_instruction_count": sum(len(b["source_instructions"]) for b in blocks),
        "blocks": blocks, "boundary_operations": boundaries, "value_slots": slots, "public_atom_slots": public, "key_slots": keys,
        "event_slots": event_slots, "event_arities": event_arities,
        "state_consumer_bridge": state_consumer_bridge,
        "event_guard_links": event_guard_links,
        "verified_flow_projection": verified_flow_projection,
        "transcript_bindings": transcript_bindings,
        "receive_declarations": receive_declarations, "receive_declaration_count": len(receive_declarations),
        "fresh_declarations": fresh_declarations, "fresh_declaration_count": len(fresh_declarations),
        "message_routes": message_routes, "message_route_count": len(message_routes),
        'message_route_limits': message_route_limits,
        "tamarin_surface_crosscheck": surface_crosscheck,
        "tamarin_surface_crosschecked": surface_crosscheck["crosschecked"],
        "surface_variable_slots": surface_variable_slots,
        "surface_scope_rules": surface_scope_rules,
        "surface_scope_rule_count": len(surface_scope_rules),
        "surface_term_symbol_slots": surface_term_symbol_slots,
        "surface_substitution_rules": surface_substitution_rules,
        "surface_substitution_rule_count": len(surface_substitution_rules),
        "surface_fact_symbol_slots": surface_fact_symbol_slots,
        "surface_rule_execution_rules": surface_rule_execution_rules,
        "surface_rule_execution_rule_count": len(surface_rule_execution_rules),
        "surface_rule_execution_refinement_proved": False,
        "surface_rule_execution_boundary": (
            "Finite deterministic constructor matching with exact fact headers, linear consumption, "
            "persistent reuse and atomic conclusion insertion; no proof against Tamarin unification, "
            "equational theories, built-in Fr/In/Out behavior, multiset scheduling or traces."
        ),
        "surface_shared_trace": surface_shared_trace,
        "surface_shared_trace_refinement_proved": False,
        "surface_signature_bridge": surface_signature_bridge,
        "surface_crypto_guard_bridge": surface_crypto_guard_bridge,
        "surface_signature_bridge_refinement_proved": False,
        "state_declarations": state_declarations, "state_declaration_count": len(state_declarations),
        "surface_state_bridge": surface_state_bridge,
        "machine_segments": machine_segments, "machine_segment_count": len(machine_segments),
        "finite_machine_operation_count": sum(len(set(
            segment["source_operation_indices"] +
            ([segment["normalized_input_operation_index"]]
             if segment["normalized_input_operation_index"] is not None else [])))
            for segment in machine_segments),
        "machine_load_semantics": "ground-bound-slot-matching; scope and raw MSR normalization remain unproved",
        "state_slots": {name: i for i, name in enumerate(env.states)}, "owner_slots": owners,
        "model_sha256": check["model_sha256"], "requirement_sha256": check["requirement_sha256"], "plan_sha256": check["plan_sha256"],
        "compiled_evidence_sha256": check["compiled_evidence_sha256"], "compilation_check_sha256": check["report_sha256"],
        "lean_source": lean, "lean_source_sha256": text_sha256(lean),
        "boundary": "The final .spthy rule surface is independently parsed and crosschecked against codegen_units, but that implementation check is not a proof of refinement to Tamarin's parser or MSR semantics. Extraction, key/variable abstractions, arity-indexed event packing and normalization from guarded Tamarin terms are not proved; each exported block starts from an independent encoded source state. N-ary tuple syntax is normalized to right-associated pairs while preserving explicit nesting; probes support this convention but are not full parser/MSR refinement. Event order is serialization order, not distinct Tamarin timestamps; rule actions are simultaneous. Assignment and explicit-guard placement are source-order normalizations, not proved MSR execution order. Verified flags abstract successful verify bindings plus Eq(output,true). Event guard_verified consumers are exported only with a prior extracted verification in the same block; actual MSR storage, guard normalization and cross-rule provenance remain unproved. Network-advertised key normalization remains a boundary. Receive declarations independently compare declared message packing with extracted In terms. Message routes independently compare declared fields with actual Out and In terms and expose finite honest route references. Finite rule execution checks exact fact headers, repeated-variable consistency, linear consumption, persistent reuse and atomic conclusion insertion for constructor-only ground witnesses. It remains deterministic and non-backtracking across premise choices and is not proved equivalent to Tamarin matching, equational unification, built-in Fr/In/Out behavior, multiset scheduling or traces. Finite machine segments normalize a single leading receive before adjacent state premises and local blocks, with explicit ground binding, literal materialization/matching and symbolic frame selection. Raw In/Out provenance, adversary deduction, replay and full MSR substitution remain unproved, and network operations remain full-protocol boundaries. No raw MSR composition, initial-state validity or complete execution is claimed."}
    return {**report, "report_sha256": canonical_sha256(report)}

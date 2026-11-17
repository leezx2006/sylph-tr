"""Opt-in certificates for explicitly delimited signature compilation fragments.

Python extraction and Tamarin semantics remain outside the proved kernel.
The adapter never changes production acceptance or awards a security verdict.
"""
from __future__ import annotations

from copy import deepcopy
import json
from typing import Any

from sylph_tr.compiler.semantic_action_elaboration import elaborate_semantic_action_plan
from sylph_tr.compiler.semantic_action_scheduling import (
    _canonicalize_state_input_order, _split_leading_sends_before_receive,
)
from sylph_tr.generation.planning.semantic_action_plan import compile_semantic_action_plan
from sylph_tr.hashing import canonical_sha256, text_sha256
from sylph_tr.requirements.semantic_action_environment import validate_requirement_environment
from sylph_tr.verification.lean_block_export import export_lean_blocks


def _step_bytes(step: dict) -> list[int]:
    # Compare full role/body bytes in Lean; a digest is not a semantic witness.
    return list(json.dumps(step, sort_keys=True, ensure_ascii=True,
                           separators=(",", ":")).encode("utf-8"))


def prepare_signature_certificate(requirement: dict, plan: dict,
                                  compiled: dict) -> dict[str, Any]:
    """Bind freshly checked inputs and independently extracted target fragments.

    No Lean process is run here. Equality with a fresh compilation is a Python
    integrity check, not a theorem about that compiler or its text parser.
    """
    if requirement.get("translation_profile", {}).get("profile_id") != "signed-authentication-v1":
        raise ValueError("an explicit signed-authentication-v1 profile is required")
    env = validate_requirement_environment(requirement)
    fresh = compile_semantic_action_plan(plan, env)
    if compiled != fresh["compiled_protocol"]:
        raise ValueError("compiled output differs from this exact plan and environment")
    extracted = export_lean_blocks(requirement, plan, compiled)
    expanded, phase = _split_leading_sends_before_receive(plan["steps"])
    normalized, state_order = _canonicalize_state_input_order(expanded)
    transitions = fresh["typed_action_ir"]["transitions"]
    normalized_by_id = {row["step_id"]: row for row in normalized}
    ids = {row["step_id"]: i for i, row in enumerate(normalized)}
    scheduled = []
    for row in transitions:
        original = normalized_by_id[row["step_id"]]
        if row["role"] != original["role"] or row["operations"] != original["operations"]:
            raise ValueError("unsupported operation-changing scheduler transformation")
        scheduled.append(original)
    schedule = fresh["typed_action_ir"]["deterministic_schedule"]
    observations: list[dict] = []
    elaborate_semantic_action_plan(plan, env, _observations=observations)
    operations = {canonical_sha256(op): op
                  for row in normalized for op in row["operations"]}
    requests = []
    for observed in observations:
        actor, op = observed["role"], operations[observed["operation_sha256"]]
        if op["kind"] in {"sign_registered", "verify_registered_signature"}:
            requests.append({"actor": actor, "scope": observed["before_scope"],
                             "operation": deepcopy(op)})
    payload = {
        "profile_id": "signed-authentication-v1",
        "environment": deepcopy(dict(env.normalized)),
        "authentication_order": list((env.semantic_relations or {}).get("authentications", {})),
        "typed_requests": requests,
        "schedule": {
            "source": [{"id": ids[row["step_id"]], "body": _step_bytes(row)} for row in normalized],
            "output": [{"id": ids[row["step_id"]], "body": _step_bytes(row)} for row in scheduled],
            "order": [ids[row["step_id"]] for row in scheduled],
            "edges": [[ids[edge["from"]], ids[edge["to"]]] for edge in schedule["edges"]],
            "raw_phase_expansion": phase,
            "raw_state_input_reordering": state_order,
        },
        "blocks": deepcopy(extracted["blocks"]),
        "segments": deepcopy(extracted["machine_segments"]),
        "states": deepcopy(extracted["state_declarations"]),
        "value_slots": extracted["value_slots"],
        "owner_slots": extracted["owner_slots"],
        "boundary_operations": deepcopy(extracted["boundary_operations"]),
    }
    # The older extractor reuses numeric key lists in multiple expressions.
    # A JSON certificate is a value tree: editing target evidence must never
    # silently edit the source side through an in-memory shared reference.
    payload = json.loads(json.dumps(payload, ensure_ascii=True))
    return {
        "schema_version": "sylph-tr.signature-result-certificate/1.0",
        "status": "prepared_unchecked", "lean_executed": False,
        "proof_scope": "signature_checks_and_parametric_normalized_fragments",
        "full_refinement_proved": False, "certification_unlocked": False,
        "source_plan_sha256": canonical_sha256(plan),
        "requirement_sha256": canonical_sha256(env.normalized),
        "model_sha256": text_sha256(compiled["model_spthy"]),
        "compiled_evidence_sha256": canonical_sha256(compiled),
        "payload": payload, "payload_sha256": canonical_sha256(payload),
        "coverage": {
            "raw_normalization_proved": False,
            "dependency_extraction_proved": False,
            "network_semantics_proved": False,
            "python_extraction_proved": False,
            "full_tamarin_refinement_proved": False,
        },
    }


def _nat(value: int) -> str:
    if type(value) is not int or value < 0:
        raise ValueError("certificate constructors require natural numbers")
    return str(value)


def _nums(values: list[int]) -> str:
    return "[" + ", ".join(_nat(x) for x in values) + "]"


def _option(value: int | None) -> str:
    return "none" if value is None else f"(some {_nat(value)})"


def _expr(row: dict) -> str:
    kind = row["kind"]
    if kind in {"ref", "atom"}:
        return f"(.{kind} {_nat(row['slot'])})"
    if kind in {"privateKey", "registeredPublic"}:
        owner, key = row["key"]
        return f"(.{kind} ⟨{_nat(owner)}, {_nat(key)}⟩)"
    if kind == "sign":
        owner, key = row["key"]
        return f"(.sign {_expr(row['value'])} ⟨{_nat(owner)}, {_nat(key)}⟩)"
    if kind in {"pair", "binary"}:
        symbol = "pair" if kind == "pair" else row["symbol"]
        if symbol not in {"pair", "sign"}:
            raise ValueError("unsupported signature certificate symbol")
        prefix = ".pair" if kind == "pair" else f".binary .{symbol}"
        return f"({prefix} {_expr(row['left'])} {_expr(row['right'])})"
    raise ValueError(f"unsupported signature certificate expression: {kind}")


def _instructions(rows: list[dict], side: str) -> str:
    result = []
    for row in rows:
        kind = row["kind"]
        if kind == "assign":
            result.append(f".assign {_nat(row['slot'])} {_expr(row['expression'])}")
        elif kind == "emit":
            result.append(f".emit {_nat(row['label'])} {_expr(row['expression'])}")
        elif kind == "requireVerified":
            result.append(f".requireVerified {_nat(row['slot'])}")
        elif kind == "requireEqual":
            result.append(f".requireEqual {_expr(row['left'])} {_expr(row['right'])}")
        elif kind == "verifyBind":
            key = (f"⟨{_nat(row['key'][0])}, {_nat(row['key'][1])}⟩"
                   if side == "source" else _expr(row["public_key"]))
            result.append(f".verifyBind {_nat(row['slot'])} {_expr(row['message'])} {_expr(row['signature'])} {key}")
        else:
            raise ValueError(f"unsupported signature certificate instruction: {kind}")
    return "[" + ",\n  ".join(result) + "]"


def _program(payload: dict, segment: dict, side: str) -> str:
    result = []
    for item in segment[side + "_items"]:
        kind = item["kind"]
        if kind == "block":
            block = payload["blocks"][item["block_index"]]
            result.append(".block " + _instructions(block[side + "_instructions"], side))
        elif kind == "receive":
            result.append(f".enterRule {_nat(item['actor'])} {_nat(item['receive_index'])}")
        elif kind == "fresh":
            result.append(f".fresh {_nat(item[side + '_slot'])} (.atom {_nat(item['witness_atom'])})")
        elif kind == "state":
            state = payload["states"][item["route_index"]]
            header = state[side + "_header"]
            if type(header["persistent"]) is not bool:
                raise ValueError("state persistence must be boolean")
            h = f"⟨{_nat(header['state_id'])}, {_nat(header['owner'])}, {str(header['persistent']).lower()}⟩"
            fields = []
            for field in state[side + "_layout"]:
                if field["kind"] != "message":
                    raise ValueError("signed-v1 does not certify stored verification capabilities")
                fields.append(f".message {_nat(field['slot'])}")
            layout = "[" + ", ".join(fields) + "]"
            operation = ("save" if state["kind"] == "create_state" else "load") if side == "source" else state["target_operation"]
            literals = [ref["slot"] for ref in state[side + "_references"] if ref["kind"] == "publicAtom"]
            if operation == "save" and literals:
                result.append(".block [" + ", ".join(f".assign {_nat(slot)} (.atom {_nat(slot)})" for slot in literals) + "]")
            if operation == "save":
                result.append(f".save {h} {layout}")
            elif operation == "load":
                result.append(f".load {_nat(item['route_index'])} {h} {layout}")
                if literals:
                    result.append(".block [" + ", ".join(f".requireEqual (.ref {_nat(slot)}) (.atom {_nat(slot)})" for slot in literals) + "]")
            else:
                raise ValueError("unsupported state operation")
        else:
            raise ValueError(f"unsupported normalized segment item: {kind}")
    return "[" + ",\n  ".join(result) + "]"


def _type(row: dict, owners: dict, keys: dict) -> str:
    atoms = {"Agent": "agent", "SessionId": "sessionId", "Nonce": "nonce",
             "Challenge": "challenge", "Request": "request", "Payload": "payload", "Transcript": "transcript"}
    kind = row["kind"]
    if kind in atoms:
        return f"(.atom .{atoms[kind]})"
    if kind == "Signature":
        key = keys[row["key_ref"]] if row.get("key_ref") is not None else None
        return f"(.signature {_nat(owners[row['signer']])} {_type(row['message_type'], owners, keys)} {_option(key)})"
    if kind == "Verified":
        return f"(.verified {_type(row['message_type'], owners, keys)})"
    raise ValueError(f"unsupported signed-v1 type: {kind}")


def _typed_declarations(payload: dict) -> list[str]:
    env = payload["environment"]
    values, owners = payload["value_slots"], payload["owner_slots"]
    keys = {row["id"]: i for i, row in enumerate(env["keys"])}
    lines = ["namespace Typed", "open SylphTRFormal.TypedSignatureConstruction",
             "private def types : Nat → Option Ty"]
    for row in env["values"]:
        lines.append(f"  | {_nat(values[row['id']])} => some {_type(row['type'], owners, keys)}")
    lines += ["  | _ => none", "private def keys : Nat → Option KeySpec"]
    for row in env["keys"]:
        owner = _nat(owners[row["owner"]])
        if row["kind"] == "signing_private":
            spec = f".signingPrivate {owner}"
        elif row["kind"] == "verification_public":
            private = row.get("paired_with") or next(k["id"] for k in env["keys"] if k["kind"] == "signing_private" and k["owner"] == row["owner"])
            trust = row["trust_source"]
            if trust not in {"initial", "registered", "certificate", "network"}:
                raise ValueError("unsupported key trust source")
            spec = f".verificationPublic {owner} {_nat(keys[private])} .{trust}"
        else:
            raise ValueError("unsupported signature key kind")
        lines.append(f"  | {_nat(keys[row['id']])} => some ({spec})")
    lines.append("  | _ => none")
    auth = []
    relations = env.get("semantic_relations", {}).get("authentications", {})
    order = payload["authentication_order"]
    if len(order) != len(relations) or set(order) != set(relations):
        raise ValueError("unsupported authentication order")
    for output in order:
        row = relations[output]
        if row["kind"] != "signature":
            raise ValueError("unsupported authentication relation kind")
        auth.append("⟨" + ", ".join(_nat(n) for n in [owners[row["producer_role"]], owners[row["verifier_role"]], values[row["message_ref"]], values[row["evidence_ref"]], values[output]]) + "⟩")
    lines.append("private def environment : Env := ⟨types, keys, [" + ", ".join(auth) + "]⟩")
    for index, item in enumerate(payload["typed_requests"]):
        op, actor = item["operation"], owners[item["actor"]]
        scope = _nums([values[ref] for ref in item["scope"]])
        row = next(k for k in env["keys"] if k["id"] == op["key_ref"])
        if op["kind"] == "sign_registered":
            request = "⟨" + ", ".join(_nat(n) for n in [keys[op["key_ref"]], values[op["message_ref"]], values[op["output_ref"]]]) + "⟩"
            private = op["key_ref"]
            checker = "checkSign"
        elif op["kind"] == "verify_registered_signature":
            request = "⟨" + ", ".join(_nat(n) for n in [keys[op["key_ref"]], values[op["message_ref"]], values[op["signature_ref"]], values[op["output_ref"]]]) + ", " + _option(values[op["public_key_ref"]] if op.get("public_key_ref") is not None else None) + "⟩"
            private = row.get("paired_with") or next(k["id"] for k in env["keys"] if k["kind"] == "signing_private" and k["owner"] == row["owner"])
            checker = "checkVerify"
        else:
            raise ValueError("unsupported typed signature operation")
        lines.append(f"theorem checked_{index} : {checker} environment {_nat(actor)} {scope} {request} = .ok ⟨{_nat(owners[row['owner']])}, {_nat(keys[private])}⟩ := by rfl")
    lines += ["#print axioms checkSign_spec", "#print axioms checkVerify_spec", "end Typed"]
    return lines


def render_signature_certificate(payload: dict) -> str:
    """Render only closed numeric constructors and universally quantified proofs.

    The target instruction expressions and state headers come from the actual
    compiler output extractor. Segment boundaries/order are explicitly a
    source-order normalization, not an interpretation of Tamarin scheduling.
    """
    if payload["profile_id"] != "signed-authentication-v1":
        raise ValueError("unsupported certificate profile")
    lines = ["import TypedSignatureConstruction", "import SemanticScheduleCertificate",
             "import SignatureCompilationCertificate", "set_option maxRecDepth 8192",
             "set_option maxHeartbeats 8000000", "namespace ResultCertificate"]
    lines += _typed_declarations(payload)
    lines += ["namespace Schedule", "open SylphTRFormal.SemanticScheduleCertificate"]
    schedule = payload["schedule"]
    for side in ("source", "output"):
        rows = [f"⟨{_nat(row['id'])}, {_nums(row['body'])}⟩" for row in schedule[side]]
        lines.append(f"private def {side} : List Step := [" + ",\n  ".join(rows) + "]")
    edges = [f"⟨{_nat(a)}, {_nat(b)}⟩" for a, b in schedule["edges"]]
    lines += ["private def edges : List Edge := [" + ", ".join(edges) + "]",
              f"private def cert : Certificate := ⟨{_nums(schedule['order'])}, false, false⟩",
              "theorem accepted : check source output edges cert = true := by decide",
              "theorem sound : Sound source output edges cert := check_sound source output edges cert accepted",
              "#print axioms sound", "end Schedule", "namespace Compilation",
              "open SylphTRFormal.SignatureCryptoTerms SylphTRFormal.SignatureBlock",
              "open SylphTRFormal.SignatureStateMachine SylphTRFormal.SignatureCompilationCertificate"]
    programs = list(payload["segments"])
    # Some real plans contain pure blocks outside state/receive segments. Check
    # all of them explicitly, including those already covered within a segment.
    programs.extend({"source_items": [{"kind": "block", "block_index": i}],
                     "target_items": [{"kind": "block", "block_index": i}]}
                    for i in range(len(payload["blocks"])))
    for index, segment in enumerate(programs):
        for side, typ in (("source", "SourceProgramOp"), ("target", "TargetProgramOp")):
            lines.append(f"private def {side}_{index} : List {typ} := {_program(payload, segment, side)}")
        lines += [f"theorem checked_{index} : checkProgram source_{index} target_{index} = true := by decide",
                  f"theorem execution_{index} (policy : AccessPolicy) (contexts : Nat → KeyContext)",
                  "    (inputs : Nat → Nat → Option Message) (indices : Nat → Nat) (initial : Machine Message) :",
                  f"    runTargetMachine policy contexts (target_{index}.map (interpretTarget (fun i n => (inputs i n).map encode) indices)) (encodeMachine initial) =",
                  f"    (runSourceMachine policy contexts (source_{index}.map (interpretSource inputs indices)) initial).map encodeMachine :=",
                  f"  checked_program_execution checked_{index} policy contexts inputs indices initial",
                  f"#print axioms execution_{index}"]
    lines += ["end Compilation", "end ResultCertificate", ""]
    return "\n".join(lines)

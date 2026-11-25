"""Replay saved development evidence through an isolated Lean block build."""
import argparse
from copy import deepcopy
import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import tempfile

from sylph_tr.verification.lean_development import LeanDevelopmentTool
from sylph_tr.verification.lean_development_batch import NegativeControlBatch
from sylph_tr.verification.lean_development_build import restore_build, seal_build
from sylph_tr.verification.lean_block_export import export_lean_blocks, render_lean_blocks, write_lean_witness


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--evidence", type=Path, action="append", default=[])
    parser.add_argument("--lake", type=str, help="Host-selected Lake entry; default uses shared discovery")
    parser.add_argument("--lean", type=Path, help="Legacy native Lean path; requires sibling lake")
    parser.add_argument("--negative-control", action="store_true")
    parser.add_argument("--prepare-only", action="store_true")
    parser.add_argument("--output-root", type=Path)
    args = parser.parse_args()
    root = Path(__file__).resolve().parents[2]
    if not args.prepare_only and not args.evidence:
        raise ValueError("provide evidence or --prepare-only")
    output = Path(tempfile.mkdtemp(prefix="lean-bridge-", dir=args.output_root))
    build = output / "build"
    build.mkdir()
    selected_lake = args.lake
    if args.lean is not None:
        if selected_lake:
            raise ValueError("provide --lake or legacy --lean, not both")
        selected_lake = str(args.lean.with_name("lake.exe" if args.lean.suffix == ".exe" else "lake"))
    tool = LeanDevelopmentTool(lake_path=selected_lake)

    def save(path, value):
        path.write_text(json.dumps(value, ensure_ascii=False, indent=2), encoding="utf-8")

    def run(*command):
        result = tool.run(command, search_path=build)
        return {"command": result.args, "return_code": result.returncode,
                "stdout": result.stdout, "stderr": result.stderr, "execution": result.execution}

    prepared = os.environ.get("SYLPH_TR_LEAN_DEVELOPMENT_BUILD")
    if prepared and not args.prepare_only:
        summary = restore_build(root, prepared, output, tool)
    else:
        summary = {"development_only": True, "full_refinement_proved": False, "certification_unlocked": False,
                   "model_calls": 0, "tamarin_calls": 0, "builds": [], "cases": [],
                   "lean_transport_sha256": hashlib.sha256(tool.path.read_bytes()).hexdigest(), "source_sha256": {}}
        summary["lean_version"] = run("--version")
        for relative in ["src/sylph_tr/verification/lean_block_export.py",
                         "src/sylph_tr/verification/surface_state_bridge_export.py",
                         "src/sylph_tr/verification/tamarin_surface_parser.py",
                         "tools/evaluation/run_lean_block_bridge.py"]:
            source = root / relative
            shutil.copyfile(source, build / source.name)
            summary["source_sha256"][relative] = hashlib.sha256(source.read_bytes()).hexdigest()
        for module in ["TamarinSurfaceScope", "TamarinSurfaceSubstitution", "TamarinSurfaceRuleExecution", "TamarinSurfaceTrace", "VerifiedStateFlow", "SignatureCryptoTerms", "SignatureBlock", "SignatureStateFrames", "SignatureStateMatching", "SignatureStateMachine", "SignatureHonestRouting", "TamarinSurfaceSignatureBridge", "TamarinSurfaceStateBridge"]:
            source = root / "formal/experimental" / (module + ".lean")
            shutil.copyfile(source, build / source.name)
            summary["source_sha256"][source.name] = hashlib.sha256(source.read_bytes()).hexdigest()
            check = run("-o", build / (module + ".olean"), build / source.name)
            summary["builds"].append(check)
            save(output / "summary.json", summary)
            if check["return_code"] != 0:
                raise RuntimeError(f"Lean dependency build failed: {output}")
        tests = root / "formal/experimental/SignatureBlockTests.lean"
        shutil.copyfile(tests, build / tests.name)
        summary["source_sha256"][tests.name] = hashlib.sha256(tests.read_bytes()).hexdigest()
        summary["formal_tests"] = run(build / tests.name)
        save(output / "summary.json", summary)
        if summary["formal_tests"]["return_code"] != 0:
            raise RuntimeError(f"Lean formal regression failed: {output}")
        tests = root / "formal/experimental/SignatureStateFramesTests.lean"
        shutil.copyfile(tests, build / tests.name)
        summary["source_sha256"][tests.name] = hashlib.sha256(tests.read_bytes()).hexdigest()
        summary["state_frame_tests"] = run(build / tests.name)
        save(output / "summary.json", summary)
        if summary["state_frame_tests"]["return_code"] != 0:
            raise RuntimeError(f"Lean state-frame regression failed: {output}")
        tests = root / "formal/experimental/SignatureStateMatchingTests.lean"
        shutil.copyfile(tests, build / tests.name)
        summary["source_sha256"][tests.name] = hashlib.sha256(tests.read_bytes()).hexdigest()
        summary["state_matching_tests"] = run(build / tests.name)
        save(output / "summary.json", summary)
        if summary["state_matching_tests"]["return_code"] != 0:
            raise RuntimeError(f"Lean state-matching regression failed: {output}")
        tests = root / "formal/experimental/SignatureStateMachineTests.lean"
        shutil.copyfile(tests, build / tests.name)
        summary["source_sha256"][tests.name] = hashlib.sha256(tests.read_bytes()).hexdigest()
        summary["state_machine_tests"] = run(build / tests.name)
        save(output / "summary.json", summary)
        if summary["state_machine_tests"]["return_code"] != 0:
            raise RuntimeError(f"Lean state-machine regression failed: {output}")
        tests = root / "formal/experimental/SignatureHonestRoutingTests.lean"
        shutil.copyfile(tests, build / tests.name)
        summary["source_sha256"][tests.name] = hashlib.sha256(tests.read_bytes()).hexdigest()
        summary["honest_routing_tests"] = run(build / tests.name)
        save(output / "summary.json", summary)
        if summary["honest_routing_tests"]["return_code"] != 0:
            raise RuntimeError(f"Lean honest-routing regression failed: {output}")
        tests = root / "formal/experimental/VerifiedStateFlowTests.lean"
        shutil.copyfile(tests, build / tests.name)
        summary["source_sha256"][tests.name] = hashlib.sha256(tests.read_bytes()).hexdigest()
        summary["verified_flow_tests"] = run(build / tests.name)
        save(output / "summary.json", summary)
        if summary["verified_flow_tests"]["return_code"] != 0:
            raise RuntimeError(f"Lean verified-flow regression failed: {output}")
        tests = root / "formal/experimental/TamarinSurfaceScopeTests.lean"
        shutil.copyfile(tests, build / tests.name)
        summary["source_sha256"][tests.name] = hashlib.sha256(tests.read_bytes()).hexdigest()
        summary["surface_scope_tests"] = run(build / tests.name)
        save(output / "summary.json", summary)
        if summary["surface_scope_tests"]["return_code"] != 0:
            raise RuntimeError(f"Lean Tamarin-surface scope regression failed: {output}")
        tests = root / "formal/experimental/TamarinSurfaceSubstitutionTests.lean"
        shutil.copyfile(tests, build / tests.name)
        summary["source_sha256"][tests.name] = hashlib.sha256(tests.read_bytes()).hexdigest()
        summary["surface_substitution_tests"] = run(build / tests.name)
        save(output / "summary.json", summary)
        if summary["surface_substitution_tests"]["return_code"] != 0:
            raise RuntimeError(f"Lean Tamarin-surface substitution regression failed: {output}")
        tests = root / "formal/experimental/TamarinSurfaceRuleExecutionTests.lean"
        shutil.copyfile(tests, build / tests.name)
        summary["source_sha256"][tests.name] = hashlib.sha256(tests.read_bytes()).hexdigest()
        summary["surface_rule_execution_tests"] = run(build / tests.name)
        save(output / "summary.json", summary)
        if summary["surface_rule_execution_tests"]["return_code"] != 0:
            raise RuntimeError(f"Lean Tamarin-surface rule execution regression failed: {output}")
        tests = root / "formal/experimental/TamarinSurfaceTraceTests.lean"
        shutil.copyfile(tests, build / tests.name)
        summary["source_sha256"][tests.name] = hashlib.sha256(tests.read_bytes()).hexdigest()
        summary["surface_trace_tests"] = run(build / tests.name)
        save(output / "summary.json", summary)
        if summary["surface_trace_tests"]["return_code"] != 0:
            raise RuntimeError(f"Lean Tamarin-surface trace regression failed: {output}")
        tests = root / "formal/experimental/TamarinSurfaceSignatureBridgeTests.lean"
        shutil.copyfile(tests, build / tests.name)
        summary["source_sha256"][tests.name] = hashlib.sha256(tests.read_bytes()).hexdigest()
        summary["surface_signature_bridge_tests"] = run(build / tests.name)
        save(output / "summary.json", summary)
        if summary["surface_signature_bridge_tests"]["return_code"] != 0:
            raise RuntimeError(f"Lean Tamarin-surface signature bridge regression failed: {output}")
        tests = root / "formal/experimental/TamarinSurfaceStateBridgeTests.lean"
        shutil.copyfile(tests, build / tests.name)
        summary["source_sha256"][tests.name] = hashlib.sha256(tests.read_bytes()).hexdigest()
        summary["surface_state_bridge_tests"] = run(build / tests.name)
        save(output / "summary.json", summary)
        if summary["surface_state_bridge_tests"]["return_code"] != 0:
            raise RuntimeError(f"Lean Tamarin-surface state bridge regression failed: {output}")
    if args.prepare_only:
        save(output / "summary.json", summary)
        seal_build(root, output, summary, tool)
        print(output, flush=True)
        return
    for index, path in enumerate(args.evidence):
        negatives = NegativeControlBatch(tool, build)
        folder = output / str(index)
        folder.mkdir()
        evidence = json.loads(path.read_text(encoding="utf-8"))
        save(folder / "input.json", evidence)
        exported = export_lean_blocks(evidence["requirement_environment"], evidence["semantic_action_plan"], evidence["compiled_protocol"])
        save(folder / "export.json", exported)
        witness = folder / "Witness.lean"
        write_lean_witness(witness, exported["lean_source"])
        check = run(witness)
        route_count = len(exported["message_routes"])
        candidate_raw_tamarin_surface_checked = (
            exported.get("tamarin_surface_crosschecked") is True
            and exported["tamarin_surface_crosscheck"].get("crosschecked") is True
            and exported["tamarin_surface_crosscheck"].get("variable_source_audit_passed") is True
            and exported["tamarin_surface_crosscheck"].get("model_sha256") == exported["model_sha256"]
            and all(route.get("raw_surface_crosschecked") is True
                    for route in exported["message_routes"])
        )
        candidate_finite_adversary_checked = (
            route_count > 0
            and candidate_raw_tamarin_surface_checked
            and summary["honest_routing_tests"]["return_code"] == 0
            and check["return_code"] == 0
            and check["stdout"].count("message_route_enqueue_compilation_") == route_count
            and check["stdout"].count("message_route_observe_compilation_") == route_count
        )
        surface_scope_count = len(exported["surface_scope_rules"])
        candidate_surface_scope_checked = (
            surface_scope_count > 0
            and summary["surface_scope_tests"]["return_code"] == 0
            and check["return_code"] == 0
            and check["stdout"].count("raw_surface_scope_sound_") == surface_scope_count
        )
        surface_substitution_count = len(exported["surface_substitution_rules"])
        candidate_surface_substitution_checked = (
            surface_substitution_count > 0
            and summary["surface_substitution_tests"]["return_code"] == 0
            and check["return_code"] == 0
            and check["stdout"].count("raw_surface_substitution_sound_") == surface_substitution_count
        )
        surface_rule_execution_count = len(exported["surface_rule_execution_rules"])
        candidate_surface_rule_execution_checked = (
            surface_rule_execution_count > 0
            and summary["surface_rule_execution_tests"]["return_code"] == 0
            and check["return_code"] == 0
            and check["stdout"].count("raw_surface_rule_execution_sound_") == surface_rule_execution_count
        )
        surface_shared_trace_required = (
            exported["surface_shared_trace"].get("status") == "exported_unchecked"
        )
        candidate_surface_shared_trace_checked = (
            surface_shared_trace_required
            and summary["surface_trace_tests"]["return_code"] == 0
            and check["return_code"] == 0
            and check["stdout"].count("raw_surface_shared_trace_sound") == 1
        )
        surface_signature_bridge_required = (
            exported["surface_signature_bridge"].get("status") == "exported_unchecked"
        )
        crypto_guard_required = exported['surface_crypto_guard_bridge']['status'] == 'exported_unchecked'
        crypto_guard_checked = (
            crypto_guard_required and check['return_code'] == 0
            and summary['surface_signature_bridge_tests']['return_code'] == 0
            and check['stdout'].count('raw_surface_crypto_trace_nonempty') == 1
            and check['stdout'].count('raw_surface_crypto_trace_refinement') == 1)
        candidate_surface_signature_bridge_checked = (
            surface_signature_bridge_required
            and summary["surface_signature_bridge_tests"]["return_code"] == 0
            and check["return_code"] == 0
            and check["stdout"].count("raw_surface_signature_guard_refinement") == 1
            and check["stdout"].count("raw_surface_projected_trace_refinement") == 1
        )
        row = {"source_path": str(path.resolve()), "source_file_sha256": hashlib.sha256(path.read_bytes()).hexdigest(),
               "export_report_sha256": exported["report_sha256"], "blocks": len(exported["blocks"]),
               "covered_operations": exported["covered_operation_count"], "boundary_operations": len(exported["boundary_operations"]),
               "lean": check, "candidate_block_proofs_checked": bool(exported["blocks"]) and check["return_code"] == 0,
               "state_declarations": len(exported["state_declarations"]),
               "receive_declarations": len(exported["receive_declarations"]),
               "receive_negative_controls": [],
               "candidate_receive_declarations_checked": bool(exported["receive_declarations"]) and check["return_code"] == 0,
               "fresh_declarations": len(exported["fresh_declarations"]), "fresh_negative_controls": [],
               "candidate_fresh_declarations_checked": bool(exported["fresh_declarations"]) and check["return_code"] == 0,
               "message_routes": len(exported["message_routes"]), "message_route_negative_controls": [],
               "candidate_message_routes_checked": bool(exported["message_routes"]) and check["return_code"] == 0,
               "candidate_raw_tamarin_surface_checked": candidate_raw_tamarin_surface_checked,
               "raw_tamarin_surface_boundary": "Independent finite-subset parser and codegen crosscheck only; no refinement proof to Tamarin's parser or MSR semantics.",
               "surface_scope_rules": surface_scope_count,
               "candidate_surface_scope_checked": candidate_surface_scope_checked,
               "surface_scope_negative_controls": [],
               "surface_substitution_rules": surface_substitution_count,
               "candidate_surface_substitution_checked": candidate_surface_substitution_checked,
               "surface_substitution_negative_controls": [],
               "surface_rule_execution_rules": surface_rule_execution_count,
               "candidate_surface_rule_execution_checked": candidate_surface_rule_execution_checked,
               "surface_rule_execution_negative_controls": [],
               "surface_rule_execution_refinement_proved": exported["surface_rule_execution_refinement_proved"],
               "surface_rule_execution_boundary": exported["surface_rule_execution_boundary"],
               "surface_shared_trace_required": surface_shared_trace_required,
               "candidate_surface_shared_trace_checked": candidate_surface_shared_trace_checked,
               "surface_shared_trace_refinement_proved": exported["surface_shared_trace_refinement_proved"],
               "surface_shared_trace_boundary": exported["surface_shared_trace"].get("boundary"),
               "surface_shared_trace_negative_controls": [],
               "surface_signature_bridge_required": surface_signature_bridge_required,
               "surface_crypto_guard_bridge_required": crypto_guard_required,
               "candidate_surface_crypto_guard_bridge_checked": crypto_guard_checked,
               "surface_state_bridge_required": bool(exported['surface_state_bridge'].get('guard_bridge')) and bool(exported["state_declarations"]),
               "candidate_surface_state_bridge_checked": (
                   bool(exported['surface_state_bridge'].get('guard_bridge'))
                   and exported["surface_state_bridge"]["status"] == "exported_unchecked"
                   and check["return_code"] == 0
                   and check["stdout"].count("raw_state_projection_nonempty_") ==
                       len(exported["surface_state_bridge"]["schemas"])),
               "surface_state_bridge_schema_count": len(exported["surface_state_bridge"]["schemas"]),
               "candidate_surface_state_source_checked": (
                   bool(exported['surface_state_bridge'].get('guard_bridge'))
                   and exported['surface_state_bridge']['status'] == 'exported_unchecked'
                   and bool(exported['surface_state_bridge']['schemas'])
                   and check['return_code'] == 0
                   and all(check['stdout'].count(f"'raw_state_source_{kind}_{i}'") == 1
                           for i in range(len(exported['surface_state_bridge']['schemas']))
                           for kind in ('nonempty', 'roundtrip'))),
               "candidate_surface_signature_bridge_checked": candidate_surface_signature_bridge_checked,
               "state_consumer_count": len(exported['state_consumer_bridge']['consumers']),
               "state_consumer_unsupported": exported['state_consumer_bridge']['unsupported_segments'],
               "candidate_state_consumers_checked": (
                   bool(exported['surface_state_bridge'].get('guard_bridge'))
                   and bool(exported['state_consumer_bridge']['consumers'])
                   and check['return_code'] == 0
                   and all(check['stdout'].count(f"'state_consumer_{kind}_{i}'") == 1
                           for i in range(len(exported['state_consumer_bridge']['consumers']))
                           for kind in ('nonempty', 'events', 'pool', 'correspondence'))),
               "surface_signature_bridge_refinement_proved": exported["surface_signature_bridge_refinement_proved"],
               "surface_signature_bridge_boundary": exported["surface_signature_bridge"].get("boundary"),
               "surface_signature_bridge_negative_controls": [],
               "candidate_finite_adversary_checked": candidate_finite_adversary_checked,
               "finite_adversary_boundary": "Finite indexed scheduling, copy-replay and bounded constructor deduction only; no Tamarin raw In/Out refinement, least-fixed-point DY closure or unbounded traces.",
               "machine_segments": len(exported["machine_segments"]), "machine_negative_controls": [],
               "candidate_machine_segments_checked": bool(exported["machine_segments"]) and check["return_code"] == 0,
               "candidate_state_declarations_checked": bool(exported["state_declarations"]) and check["return_code"] == 0,
               "verified_flow_operations": len(exported["verified_flow_projection"]["operations"]),
               "verified_flow_negative_control": None,
               "negative_controls": [], "guard_negative_controls": [], "state_negative_controls": [],
               "transcript_bindings": len(exported["transcript_bindings"]), "transcript_negative_controls": []}
        if args.negative_control and exported["blocks"]:
            row["negative_controls"] = []
            for block_index in range(len(exported["blocks"])):
                changed = deepcopy(exported["blocks"])
                instruction = changed[block_index]["target_instructions"][-1]
                field = {"requireEqual": "right", "verifyBind": "message"}.get(instruction["kind"], "expression")
                instruction[field] = {"kind": "atom", "slot": 987654321}
                negative = folder / f"Negative-{block_index}.lean"
                write_lean_witness(negative, render_lean_blocks(changed, exported["state_declarations"], exported["machine_segments"], exported["receive_declarations"], exported["message_routes"], exported["fresh_declarations"]))
                failure = negatives.enqueue(negative)
                row["negative_controls"].append({"block_index": block_index,
                    "instruction_kind": instruction["kind"], "changed_field": field,
                    "changed": "last actual target instruction operand replaced by a public atom",
                    "source_sha256": hashlib.sha256(negative.read_bytes()).hexdigest(), "lean": failure,
                    "mismatch_rejected": negatives.expect(failure, "Tactic `rfl` failed")})
        if args.negative_control:
            for scope_index in range(surface_scope_count):
                changed = deepcopy(exported["surface_scope_rules"])
                changed[scope_index]["conclusion_use_slots"].append(987654321)
                negative = folder / f"Negative-SurfaceScope-{scope_index}.lean"
                write_lean_witness(negative, render_lean_blocks(
                    exported["blocks"], exported["state_declarations"],
                    exported["machine_segments"], exported["receive_declarations"],
                    exported["message_routes"], exported["fresh_declarations"],
                    exported["verified_flow_projection"], changed))
                failure = negatives.enqueue(negative)
                row["surface_scope_negative_controls"].append({
                    "surface_scope_index": scope_index,
                    "changed": "append an unavailable variable slot to conclusion uses",
                    "source_sha256": hashlib.sha256(negative.read_bytes()).hexdigest(),
                    "lean": failure,
                    "mismatch_rejected": negatives.expect(failure),
                })
            for substitution_index in range(surface_substitution_count):
                changed = deepcopy(exported["surface_substitution_rules"])
                changed[substitution_index]["conclusion_terms"].append(
                    {"kind": "variable", "slot": 987654321})
                negative = folder / f"Negative-SurfaceSubstitution-{substitution_index}.lean"
                write_lean_witness(negative, render_lean_blocks(
                    exported["blocks"], exported["state_declarations"],
                    exported["machine_segments"], exported["receive_declarations"],
                    exported["message_routes"], exported["fresh_declarations"],
                    exported["verified_flow_projection"], exported["surface_scope_rules"],
                    changed))
                failure = negatives.enqueue(negative)
                row["surface_substitution_negative_controls"].append({
                    "surface_substitution_index": substitution_index,
                    "changed": "append an unbound raw conclusion term",
                    "source_sha256": hashlib.sha256(negative.read_bytes()).hexdigest(),
                    "lean": failure,
                    "mismatch_rejected": negatives.expect(failure),
                })
            for execution_index in range(surface_rule_execution_count):
                changed = deepcopy(exported["surface_rule_execution_rules"])
                changed[execution_index]["premises"].append({
                    "name": "negative_unavailable",
                    "persistent": False,
                    "symbol_slot": 987654321,
                    "arguments": [],
                })
                negative = folder / f"Negative-SurfaceRuleExecution-{execution_index}.lean"
                write_lean_witness(negative, render_lean_blocks(
                    exported["blocks"], exported["state_declarations"],
                    exported["machine_segments"], exported["receive_declarations"],
                    exported["message_routes"], exported["fresh_declarations"],
                    exported["verified_flow_projection"], exported["surface_scope_rules"],
                    exported["surface_substitution_rules"], changed))
                failure = negatives.enqueue(negative)
                row["surface_rule_execution_negative_controls"].append({
                    "surface_rule_execution_index": execution_index,
                    "changed": "append a premise absent from the initial finite fact pool",
                    "source_sha256": hashlib.sha256(negative.read_bytes()).hexdigest(),
                    "lean": failure,
                    "mismatch_rejected": negatives.expect(failure),
                })
            if surface_shared_trace_required:
                changed = deepcopy(exported["surface_shared_trace"])
                deliver_index = next(index for index, operation in enumerate(changed["operations"])
                                     if operation["kind"] == "deliver_packet")
                removed = changed["operations"].pop(deliver_index)
                negative = folder / "Negative-SurfaceSharedTrace-missing-delivery.lean"
                write_lean_witness(negative, render_lean_blocks(
                    exported["blocks"], exported["state_declarations"],
                    exported["machine_segments"], exported["receive_declarations"],
                    exported["message_routes"], exported["fresh_declarations"],
                    exported["verified_flow_projection"], exported["surface_scope_rules"],
                    exported["surface_substitution_rules"],
                    exported["surface_rule_execution_rules"], changed))
                failure = negatives.enqueue(negative)
                row["surface_shared_trace_negative_controls"].append({
                    "changed": f"remove delivery for route {removed['route_index']}",
                    "source_sha256": hashlib.sha256(negative.read_bytes()).hexdigest(),
                    "lean": failure,
                    "mismatch_rejected": negatives.expect(failure),
                })
                changed = deepcopy(exported["surface_shared_trace"])
                enqueue = next(operation for operation in changed["operations"]
                               if operation["kind"] == "enqueue_output")
                enqueue["message"] = {"kind": "atom", "slot": 987654321}
                negative = folder / "Negative-SurfaceSharedTrace-wrong-output.lean"
                write_lean_witness(negative, render_lean_blocks(
                    exported["blocks"], exported["state_declarations"],
                    exported["machine_segments"], exported["receive_declarations"],
                    exported["message_routes"], exported["fresh_declarations"],
                    exported["verified_flow_projection"], exported["surface_scope_rules"],
                    exported["surface_substitution_rules"],
                    exported["surface_rule_execution_rules"], changed))
                failure = negatives.enqueue(negative)
                row["surface_shared_trace_negative_controls"].append({
                    "changed": "replace the first expected Out message with a different ground atom",
                    "source_sha256": hashlib.sha256(negative.read_bytes()).hexdigest(),
                    "lean": failure,
                    "mismatch_rejected": negatives.expect(failure),
                })

                changed_trace = deepcopy(exported["surface_shared_trace"])
                changed_rules = deepcopy(exported["surface_rule_execution_rules"])
                sign_symbol = changed_trace["policy"]["sign_symbol"]
                signature_bindings = [binding for rule in changed_rules
                                      for binding in rule["bindings"]
                                      if binding["term"].get("kind") == "application"
                                      and binding["term"].get("slot") == sign_symbol]
                if len(signature_bindings) != 1:
                    raise RuntimeError("shared signature trace must expose one signing binding")
                signature_bindings[0]["term"]["arguments"][0] = {
                    "kind": "atom", "slot": 987654321,
                }
                signature_enqueues = [operation for operation in changed_trace["operations"]
                                      if operation["kind"] == "enqueue_output"
                                      and operation["message"].get("kind") == "application"
                                      and operation["message"].get("slot") == sign_symbol]
                if len(signature_enqueues) != 1:
                    raise RuntimeError("shared signature trace must route one generated signature")
                signature_enqueues[0]["message"]["arguments"][0] = {
                    "kind": "atom", "slot": 987654321,
                }
                negative = folder / "Negative-SurfaceSharedTrace-wrong-transcript-signature.lean"
                write_lean_witness(negative, render_lean_blocks(
                    exported["blocks"], exported["state_declarations"],
                    exported["machine_segments"], exported["receive_declarations"],
                    exported["message_routes"], exported["fresh_declarations"],
                    exported["verified_flow_projection"], exported["surface_scope_rules"],
                    exported["surface_substitution_rules"], changed_rules, changed_trace))
                failure = negatives.enqueue(negative)
                row["surface_shared_trace_negative_controls"].append({
                    "changed": "sign and deliver a different transcript while Bob verifies the required transcript",
                    "source_sha256": hashlib.sha256(negative.read_bytes()).hexdigest(),
                    "lean": failure,
                    "mismatch_rejected": negatives.expect(failure),
                })
            if surface_signature_bridge_required:
                changed = deepcopy(exported["surface_signature_bridge"])
                changed["message_atom_projection"][0]["target_atom"] += 987654321
                negative = folder / "Negative-SurfaceSignatureBridge-atom-projection.lean"
                write_lean_witness(negative, render_lean_blocks(
                    exported["blocks"], exported["state_declarations"],
                    exported["machine_segments"], exported["receive_declarations"],
                    exported["message_routes"], exported["fresh_declarations"],
                    exported["verified_flow_projection"], exported["surface_scope_rules"],
                    exported["surface_substitution_rules"],
                    exported["surface_rule_execution_rules"],
                    exported["surface_shared_trace"], changed))
                failure = negatives.enqueue(negative)
                row["surface_signature_bridge_negative_controls"].append({
                    "changed": "change one explicit surface-to-typed message atom projection",
                    "source_sha256": hashlib.sha256(negative.read_bytes()).hexdigest(),
                    "lean": failure,
                    "mismatch_rejected": negatives.expect(failure),
                })
        if args.negative_control and exported["blocks"]:
            # Retain the original field for consumers of earlier development runs.
            row["negative_control"] = row["negative_controls"][0]
            row["guard_negative_controls"] = []
            for block_index, block in enumerate(exported["blocks"]):
                for instruction_index, instruction in enumerate(block["target_instructions"]):
                    if instruction["kind"] != "requireVerified":
                        continue
                    changed = deepcopy(exported["blocks"])
                    del changed[block_index]["target_instructions"][instruction_index]
                    negative = folder / f"Negative-guard-{block_index}-{instruction_index}.lean"
                    write_lean_witness(negative, render_lean_blocks(changed, exported["state_declarations"], exported["machine_segments"], exported["receive_declarations"], exported["message_routes"], exported["fresh_declarations"]))
                    failure = negatives.enqueue(negative)
                    row["guard_negative_controls"].append({"block_index": block_index,
                        "instruction_index": instruction_index, "changed": "remove actual target requireVerified only",
                        "source_sha256": hashlib.sha256(negative.read_bytes()).hexdigest(), "lean": failure,
                        "mismatch_rejected": negatives.expect(failure, "Tactic `rfl` failed")})
        if args.negative_control:
            flow = exported["verified_flow_projection"]
            if any(operation["kind"] == "emit" for operation in flow["operations"]):
                changed_flow = deepcopy(flow)
                verify_index = next((i for i, operation in enumerate(changed_flow["operations"])
                                     if operation["kind"] == "verify"), None)
                if verify_index is None:
                    raise ValueError("guarded verified flow has no verification origin")
                del changed_flow["operations"][verify_index]
                negative = folder / "Negative-verified-flow.lean"
                write_lean_witness(negative, render_lean_blocks(
                    exported["blocks"], exported["state_declarations"], exported["machine_segments"],
                    exported["receive_declarations"], exported["message_routes"],
                    exported["fresh_declarations"], changed_flow))
                failure = negatives.enqueue(negative)
                row["verified_flow_negative_control"] = {
                    "changed": "remove the verification origin from the concrete projected flow",
                    "source_sha256": hashlib.sha256(negative.read_bytes()).hexdigest(), "lean": failure,
                    "mismatch_rejected": negatives.expect(failure, "Tactic `decide` proved that the proposition")}
            for binding_index, binding in enumerate(exported["transcript_bindings"]):
                changed = deepcopy(exported["blocks"])
                expression = changed[binding["block_index"]]["target_instructions"][binding["instruction_index"]]["expression"]
                if expression.get("kind") != "binary" or expression.get("symbol") != "pair":
                    raise ValueError("transcript witness does not point to an actual pair assignment")
                if expression["left"] != expression["right"]:
                    expression["left"], expression["right"] = expression["right"], expression["left"]
                else:
                    expression["right"] = {"kind": "atom", "slot": len(exported["value_slots"]) + 1}
                negative = folder / f"Negative-transcript-{binding_index}.lean"
                write_lean_witness(negative, render_lean_blocks(changed, exported["state_declarations"], exported["machine_segments"], exported["receive_declarations"], exported["message_routes"], exported["fresh_declarations"]))
                failure = negatives.enqueue(negative)
                row["transcript_negative_controls"].append({"binding_index": binding_index,
                    "block_index": binding["block_index"], "instruction_index": binding["instruction_index"],
                    "changed": "swap target tuple operands, or replace one repeated operand only",
                    "source_sha256": hashlib.sha256(negative.read_bytes()).hexdigest(), "lean": failure,
                    "mismatch_rejected": negatives.expect(failure, "Tactic `rfl` failed")})
            for route_index in range(len(exported["state_declarations"])):
                for field in ["owner", "field_layout", "reference_origin"]:
                    changed = deepcopy(exported["state_declarations"])
                    route = changed[route_index]
                    if field == "owner":
                        route["target_header"]["owner"] += 1
                    elif field == "field_layout":
                        fields = route["target_layout"]
                        if len(fields) > 1 and fields[0] != fields[1]:
                            fields[0], fields[1] = fields[1], fields[0]
                        else:
                            fields.append({"kind": "verified", "slot": 987654321})
                    else:
                        refs = route["target_references"]
                        if refs:
                            refs[0]["kind"] = "boundVariable" if refs[0]["kind"] != "boundVariable" else "freshVariable"
                        else:
                            refs.append({"kind": "boundVariable", "slot": 987654321})
                    negative = folder / f"Negative-state-{route_index}-{field}.lean"
                    write_lean_witness(negative, render_lean_blocks(exported["blocks"], changed, exported["machine_segments"], exported["receive_declarations"], exported["message_routes"], exported["fresh_declarations"]))
                    failure = negatives.enqueue(negative)
                    row["state_negative_controls"].append({"state_declaration_index": route_index, "changed_field": field,
                        "source_sha256": hashlib.sha256(negative.read_bytes()).hexdigest(), "lean": failure,
                        "mismatch_rejected": negatives.expect(failure, "Tactic `rfl` failed")})
            for segment_index, segment in enumerate(exported["machine_segments"]):
                changed = deepcopy(exported["machine_segments"])
                items = changed[segment_index]["target_items"]
                removed = next((i for i, item in enumerate(items) if item["kind"] == "state"), None)
                if removed is None:
                    removed = next(i for i, item in enumerate(items) if item["kind"] == "receive")
                removed_kind = items[removed]["kind"]
                del items[removed]
                negative = folder / f"Negative-machine-{segment_index}.lean"
                write_lean_witness(negative, render_lean_blocks(exported["blocks"], exported["state_declarations"], changed, exported["receive_declarations"], exported["message_routes"], exported["fresh_declarations"]))
                failure = negatives.enqueue(negative)
                row["machine_negative_controls"].append({"segment_index": segment_index,
                    "changed": f"remove one target {removed_kind} operation from the finite segment only",
                    "source_sha256": hashlib.sha256(negative.read_bytes()).hexdigest(), "lean": failure,
                    "mismatch_rejected": negatives.expect(failure, "Tactic `rfl` failed")})
            for receive_index in range(len(exported["receive_declarations"])):
                changed = deepcopy(exported["receive_declarations"])
                changed[receive_index]["target_pattern_actual"] = {"kind": "atom", "slot": 987654321}
                negative = folder / f"Negative-receive-{receive_index}.lean"
                write_lean_witness(negative, render_lean_blocks(exported["blocks"], exported["state_declarations"],
                                                                 exported["machine_segments"], changed, exported["message_routes"], exported["fresh_declarations"]))
                failure = negatives.enqueue(negative)
                row["receive_negative_controls"].append({"receive_declaration_index": receive_index,
                    "changed": "replace independently extracted actual In pattern with a different atom",
                    "source_sha256": hashlib.sha256(negative.read_bytes()).hexdigest(), "lean": failure,
                    "mismatch_rejected": negatives.expect(failure, "Tactic `rfl` failed")})
            for fresh_index in range(len(exported["fresh_declarations"])):
                changed = deepcopy(exported["fresh_declarations"])
                changed[fresh_index]["target_slot"] += 1
                negative = folder / f"Negative-fresh-{fresh_index}.lean"
                write_lean_witness(negative, render_lean_blocks(
                    exported["blocks"], exported["state_declarations"], exported["machine_segments"],
                    exported["receive_declarations"], exported["message_routes"], changed))
                failure = negatives.enqueue(negative)
                row["fresh_negative_controls"].append({"fresh_declaration_index": fresh_index,
                    "changed": "replace independently extracted actual Fr slot with a different slot",
                    "source_sha256": hashlib.sha256(negative.read_bytes()).hexdigest(), "lean": failure,
                    "mismatch_rejected": negatives.expect(failure, "Tactic `rfl` failed")})
            for route_index in range(len(exported["message_routes"])):
                changed = deepcopy(exported["message_routes"])
                changed[route_index]["target_send_pattern_actual"] = {"kind": "atom", "slot": 987654321}
                negative = folder / f"Negative-message-route-{route_index}.lean"
                write_lean_witness(negative, render_lean_blocks(exported["blocks"], exported["state_declarations"],
                                                                 exported["machine_segments"], exported["receive_declarations"], changed, exported["fresh_declarations"]))
                failure = negatives.enqueue(negative)
                row["message_route_negative_controls"].append({"message_route_index": route_index,
                    "changed": "replace independently extracted actual Out pattern with a different atom",
                    "source_sha256": hashlib.sha256(negative.read_bytes()).hexdigest(), "lean": failure,
                    "mismatch_rejected": negatives.expect(failure, "Tactic `rfl` failed")})
        negatives.finish(row)
        summary["cases"].append(row)
        save(output / "summary.json", summary)
        print(json.dumps({k: row[k] for k in ["blocks", "covered_operations", "boundary_operations", "candidate_block_proofs_checked"]}), flush=True)
    print(output, flush=True)
    if any(not (row["candidate_block_proofs_checked"] or row["candidate_state_declarations_checked"])
           or not row["candidate_raw_tamarin_surface_checked"]
           or not row["candidate_surface_scope_checked"]
           or not row["candidate_surface_substitution_checked"]
           or not row["candidate_surface_rule_execution_checked"]
           or (row["surface_shared_trace_required"] and not row["candidate_surface_shared_trace_checked"])
           or (row["surface_signature_bridge_required"] and not row["candidate_surface_signature_bridge_checked"])
           or (row['surface_crypto_guard_bridge_required'] and not row['candidate_surface_crypto_guard_bridge_checked'])
           or (row["surface_state_bridge_required"] and not row["candidate_surface_state_bridge_checked"])
           or (row["surface_state_bridge_required"] and not row["candidate_surface_state_source_checked"])
           or (row["state_consumer_count"] and not row["candidate_state_consumers_checked"])
           or (row["message_routes"] and not row["candidate_finite_adversary_checked"])
           or (args.negative_control and
           (not all(control["mismatch_rejected"] for control in row["negative_controls"] + row["guard_negative_controls"] + row["state_negative_controls"] + row["transcript_negative_controls"] + row["machine_negative_controls"] + row["receive_negative_controls"] + row["fresh_negative_controls"] + row["message_route_negative_controls"] + row["surface_scope_negative_controls"] + row["surface_substitution_negative_controls"] + row["surface_rule_execution_negative_controls"] + row["surface_shared_trace_negative_controls"] + row["surface_signature_bridge_negative_controls"])
            or (row["verified_flow_negative_control"] is not None and not row["verified_flow_negative_control"]["mismatch_rejected"]))) for row in summary["cases"]):
        raise SystemExit(1)


if __name__ == "__main__":
    main()

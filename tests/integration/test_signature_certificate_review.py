"""Independent review regressions for literal-state semantics and block coverage."""
import os
import subprocess

from sylph_tr.generation.planning.semantic_action_plan import compile_semantic_action_plan

from test_signature_result_certificate import ROOT, api, check_payload, fixture, kernel


def test_public_state_literal_is_materialized_before_the_frame_is_saved(kernel, tmp_path):
    # Break caught: treating a fixed target state atom as an unbound runtime
    # variable makes the normalized fresh/save segment spuriously fail.
    requirement, plan, _ = fixture()
    requirement["states"][0]["fields"].append("alice_id")
    compiled = compile_semantic_action_plan(plan, requirement)["compiled_protocol"]
    payload = api().prepare_signature_certificate(requirement, plan, compiled)["payload"]
    source = api().render_signature_certificate(payload)
    source += """
namespace ResultCertificate.Compilation
open SylphTRFormal.SignatureCryptoTerms SylphTRFormal.SignatureBlock
open SylphTRFormal.SignatureStateMachine SylphTRFormal.SignatureCompilationCertificate
private def initiallyEmptyBob : Machine Message :=
  ⟨⟨fun _ => none, [], fun _ => false⟩, [], 1⟩
example : (runSourceMachine (fun _ => [1]) (fun _ => ⟨[], []⟩)
    (source_0.map (interpretSource (fun _ _ => none) (fun _ => 0))) initiallyEmptyBob).map
    (fun result => result.pool.length) = some 1 := by decide
end ResultCertificate.Compilation
"""
    path = tmp_path / "PublicStateLiteral.lean"
    path.write_text(source, encoding="utf-8", newline="\n")
    checked = subprocess.run(
        [str(kernel["lean_executable"]), str(path)], cwd=ROOT / "formal",
        env={**os.environ, "LEAN_PATH": str(kernel["build_dir"])},
        capture_output=True, text=True, encoding="utf-8", timeout=60,
    )
    assert checked.returncode == 0, checked.stdout + checked.stderr


def test_a_block_outside_machine_segments_is_still_kernel_checked(kernel, tmp_path):
    # Break caught: the extractor can return a pure local block without a
    # state/receive segment. Every such block still needs a compilation check.
    requirement, plan, _ = fixture()
    requirement["values"].append({
        "id": "extra_transcript", "type": {"kind": "Transcript"},
        "creator": None, "public": False,
    })
    requirement["semantic_relations"]["transcripts"]["extra_transcript"] = ["alice_id", "bob_id"]
    plan["steps"].append({
        "step_id": "ExtraComputation", "role": "Bob", "operations": [
            {"kind": "build_transcript", "output_ref": "extra_transcript",
             "components": ["alice_id", "bob_id"]},
        ],
    })
    compiled = compile_semantic_action_plan(plan, requirement)["compiled_protocol"]
    payload = api().prepare_signature_certificate(requirement, plan, compiled)["payload"]
    valid = check_payload(payload, kernel, tmp_path / "UncorruptedExtraBlock.lean")
    assert valid.returncode == 0, valid.stdout + valid.stderr
    block = next(row for row in payload["blocks"] if row["step_id"] == "ExtraComputation")
    block["target_instructions"][0]["expression"]["left"]["slot"] = 99
    rejected = check_payload(payload, kernel, tmp_path / "CorruptedExtraBlock.lean")
    assert rejected.returncode != 0, "kernel accepted corruption in an unreferenced local block"
    assert "error:" in rejected.stdout + rejected.stderr

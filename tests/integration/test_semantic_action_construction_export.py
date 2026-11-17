"""Finite correspondence witnesses must use the real elaborator's observations."""
from copy import deepcopy
from importlib import import_module, util
import json
from pathlib import Path
import shutil
import subprocess

import pytest

from sylph_tr.hashing import canonical_sha256, text_sha256


ROOT = Path(__file__).resolve().parents[2]


def fixture(*, bounded_profile=True):
    base = ROOT / "examples" / "bounded-signature-v1" / "normal"
    plan = json.loads((base / "plan.json").read_text(encoding="utf-8"))
    env = json.loads((base / "requirement.json").read_text(encoding="utf-8"))
    if not bounded_profile:
        # Explicit generic-elaborator fixture, not a certified v1 profile case.
        # Production/export code never removes or bypasses a supplied profile.
        env.pop("translation_profile")
    return plan, env


def exporter():
    name = "sylph_tr.verification.semantic_action_construction_export"
    assert util.find_spec(name) is not None, "the finite construction witness exporter is missing"
    return import_module(name).export_construction_trace


def test_real_scheduled_trace_is_exported_without_awarding_proof_authority():
    plan, env = fixture()
    original = deepcopy((plan, env))
    result = exporter()(plan, env)
    assert result["status"] == "exported_unchecked"
    assert result["python_outcome"] == "accepted"
    assert result["operation_count"] == 14
    assert result["lean_executed"] is False
    assert result["full_refinement_proved"] is False
    assert result["certification_unlocked"] is False
    assert result["source_plan_sha256"] == canonical_sha256(plan)
    assert result["lean_source_sha256"] == text_sha256(result["lean_source"])
    bob = [x for x in result["observations"] if x["step_id"] == "BobAccept"]
    # The real scheduler changes the source's consume/receive order.
    assert bob[0]["operation"]["kind"] == "receive_message"
    assert bob[1]["operation"]["kind"] == "consume_state"
    assert "challenge" not in bob[0]["before_scope"]
    assert "challenge" in bob[1]["after_scope"]
    assert bob[1]["after_states"]["PendingChallenge"] is False
    assert bob[3]["before_verified"] == []
    assert bob[3]["after_verified"] == ["verified_auth"]
    assert (plan, env) == original


def test_early_commit_exports_actual_rejection_and_only_successful_prefix_states():
    plan, env = fixture()
    ops = plan["steps"][2]["operations"]
    ops[3], ops[4] = ops[4], ops[3]
    result = exporter()(plan, env)
    assert result["python_outcome"] == "rejected"
    assert result["diagnostic"]["code"] == "event.commit_before_verification"
    last = result["observations"][-1]
    assert last["operation"]["kind"] == "emit_commit"
    assert last["checked"] is False
    assert "after_scope" not in last
    assert last["before_verified"] == []
    assert result["model_sha256"] is None


def test_network_verified_shape_does_not_become_authentication_provenance():
    plan, env = fixture(bounded_profile=False)
    for value in env["values"]:
        if value["id"] == "verified_auth":
            value["public"] = True
    env["messages"][1]["fields"].append("verified_auth")
    plan["steps"][2]["operations"].pop(3)
    result = exporter()(plan, env)
    assert result["diagnostic"]["code"] == "event.commit_before_verification"
    last = result["observations"][-1]
    assert "verified_auth" in last["before_scope"]
    assert "verified_auth" not in last["before_verified"]


def test_trusted_state_transfers_verified_capability_across_a_scope_reset():
    plan, env = fixture(bounded_profile=False)
    env["states"].append({
        "id": "VerifiedPending", "owner": "Bob", "access_roles": ["Bob"],
        "persistent": False, "initial": False,
        "fields": ["challenge", "auth_transcript", "verified_auth"],
    })
    accept = plan["steps"][2]
    accept["operations"] = accept["operations"][:4] + [
        {"kind": "create_state", "state_id": "VerifiedPending"}
    ]
    plan["steps"].append({
        "step_id": "BobFinalize", "role": "Bob", "operations": [
            {"kind": "consume_state", "state_id": "VerifiedPending"},
            {"kind": "emit_commit", "event_id": "BobCommit"},
            {"kind": "terminate"},
        ],
    })
    result = exporter()(plan, env)
    assert result["python_outcome"] == "accepted"
    consume = next(o for o in result["observations"] if o["step_id"] == "BobFinalize")
    assert consume["before_verified"] == []
    assert consume["after_verified"] == ["verified_auth"]
    assert consume["after_states"]["VerifiedPending"] is False


def test_unknown_or_out_of_fragment_operations_are_explicitly_unsupported():
    plan, env = fixture()
    plan["steps"][2]["operations"].insert(0, {"kind": "invent_authentication"})
    with pytest.raises(ValueError, match="unsupported.*invent_authentication"):
        exporter()(plan, env)


def test_source_changes_change_the_bound_witness_identity():
    plan, env = fixture()
    first = exporter()(plan, env)
    plan["steps"][0]["step_id"] = "BobChallengeRenamed"
    second = exporter()(plan, env)
    assert first["source_plan_sha256"] != second["source_plan_sha256"]
    assert first["lean_source_sha256"] != second["lean_source_sha256"]


def test_supplied_bounded_profile_is_never_bypassed_for_verified_network_values():
    plan, env = fixture()
    for value in env["values"]:
        if value["id"] == "verified_auth":
            value["public"] = True
    with pytest.raises(ValueError, match="profile.type"):
        exporter()(plan, env)


def test_unmodeled_key_guard_failure_is_not_presented_as_a_lean_guard_witness():
    plan, env = fixture(bounded_profile=False)
    plan["steps"][1]["operations"][2]["key_ref"] = "alice_pk"
    with pytest.raises(ValueError, match="unsupported.*capability.private_key_owner"):
        exporter()(plan, env)


@pytest.fixture(scope="module")
def lean_lake():
    lake = shutil.which("lake")
    if lake is None:
        pytest.skip("Lean Lake is required for the explicit finite correspondence check")
    build = subprocess.run(
        [lake, "build", "SylphTRFormal.SemanticActionConstruction"],
        cwd=ROOT / "formal", capture_output=True, text=True, encoding="utf-8", timeout=60,
    )
    assert build.returncode == 0, build.stdout + build.stderr
    return lake


def test_real_lean_replay_and_wrong_expected_capability_negative_control(tmp_path, lean_lake):
    lake = lean_lake
    plan, env = fixture()
    result = exporter()(plan, env)
    path = tmp_path / "Witness.lean"
    path.write_text(result["lean_source"], encoding="utf-8", newline="\n")
    command = [lake, "env", "lean", str(path)]
    checked = subprocess.run(command, cwd=ROOT / "formal", capture_output=True,
                             text=True, encoding="utf-8", timeout=60)
    assert checked.returncode == 0, checked.stdout + checked.stderr
    lines = result["lean_source"].splitlines()
    index = next(i for i, line in enumerate(lines)
                 if line.startswith("example : ") and ' ["verified_auth"] ' in line)
    lines[index] = lines[index].replace(' ["verified_auth"] ', " [] ")
    path.write_text("\n".join(lines) + "\n", encoding="utf-8", newline="\n")
    rejected = subprocess.run(command, cwd=ROOT / "formal", capture_output=True,
                              text=True, encoding="utf-8", timeout=60)
    assert rejected.returncode != 0
    assert "decide" in rejected.stdout and "false" in rejected.stdout


@pytest.mark.parametrize("public", [False, True])
def test_optional_verification_key_scope_is_replayed(tmp_path, lean_lake, public):
    plan, env = fixture(bounded_profile=False)
    env["values"].append({
        "id": "advertised_pk", "type": {"kind": "VerificationKey", "owner": "Alice", "key_ref": "alice_sk"},
        "creator": None, "public": public,
    })
    plan["steps"][2]["operations"][3]["public_key_ref"] = "advertised_pk"
    result = exporter()(plan, env)
    if public:
        assert result["python_outcome"] == "accepted"
    else:
        assert result["diagnostic"]["code"] == "scope.unbound_value"
    witness = tmp_path / "PublicKeyScope.lean"
    witness.write_text(result["lean_source"], encoding="utf-8", newline="\n")
    checked = subprocess.run([lean_lake, "env", "lean", str(witness)], cwd=ROOT / "formal",
                             capture_output=True, text=True, encoding="utf-8", timeout=60)
    assert checked.returncode == 0, checked.stdout + checked.stderr


def test_state_fields_report_first_failure_in_declared_order(tmp_path, lean_lake):
    plan, env = fixture(bounded_profile=False)
    for value in env["values"]:
        if value["id"] == "verified_auth":
            value["public"] = True
    env["states"][0]["fields"] = ["verified_auth", "challenge"]
    ops = plan["steps"][0]["operations"]
    ops[0], ops[1] = ops[1], ops[0]
    result = exporter()(plan, env)
    assert result["diagnostic"]["code"] == "capability.unverified_state_write"
    assert "challenge" not in result["observations"][-1]["before_scope"]
    witness = tmp_path / "FieldOrder.lean"
    witness.write_text(result["lean_source"], encoding="utf-8", newline="\n")
    checked = subprocess.run([lean_lake, "env", "lean", str(witness)], cwd=ROOT / "formal",
                             capture_output=True, text=True, encoding="utf-8", timeout=60)
    assert checked.returncode == 0, checked.stdout + checked.stderr

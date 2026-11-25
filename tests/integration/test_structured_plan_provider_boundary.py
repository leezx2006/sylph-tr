"""Real request construction, with only the external process replaced.

These fixtures are public, handwritten, and independent of catalog/oracle data.
The replacement emits bytes, not a provider result: production schema writing,
prompt construction, response decoding, validation, retry, and ledger all run.
No model, verifier, or running service is invoked.
"""

from copy import deepcopy
import json
from pathlib import Path
import subprocess
import sys
from types import SimpleNamespace

import pytest

from sylph_tr.benchmark.codex_cli_provider import CodexCliProvider
from sylph_tr.benchmark.paired_generation_entry import build_pair_packets, generate_plan_once
from sylph_tr.generation.json_schema import validate_json_schema
from sylph_tr.generation.requirement_semantic_plan import (
    REQUIREMENT_SEMANTIC_PLAN_VERSION,
    requirement_semantic_plan_contract,
)
from sylph_tr.generation.semantic_action_plan import (
    REQUIREMENT_ENVIRONMENT_VERSION,
    SEMANTIC_ACTION_PLAN_VERSION,
    SEMANTIC_ACTION_PLAN_PATCH_VERSION,
    SemanticActionError,
    compile_semantic_action_plan,
    semantic_action_plan_contract,
    semantic_action_plan_patch_contract,
)
from sylph_tr.generation.signature_goal_search import SIGNATURE_GOAL_VERSION, signature_goal_contract
from sylph_tr.hashing import canonical_sha256


def public_fixture():
    transcript = {"kind": "Transcript"}
    env = {
        "schema_version": REQUIREMENT_ENVIRONMENT_VERSION, "protocol_id": "PublicChallenge",
        "roles": [{"id": "Alice", "initial_values": []}, {"id": "Bob", "initial_values": []}],
        "values": [
            {"id": "alice", "type": {"kind": "Agent"}, "creator": None, "public": True},
            {"id": "bob", "type": {"kind": "Agent"}, "creator": None, "public": True},
            {"id": "nonce", "type": {"kind": "Challenge"}, "creator": "Bob", "public": False},
            {"id": "transcript", "type": transcript, "creator": None, "public": False},
            {"id": "sig", "type": {"kind": "Signature", "signer": "Alice", "message_type": transcript}, "creator": None, "public": False},
            {"id": "verified", "type": {"kind": "Verified", "message_type": transcript}, "creator": None, "public": False},
        ],
        "keys": [
            {"id": "alice_sk", "kind": "signing_private", "owner": "Alice", "owners": [], "trust_source": "initial"},
            {"id": "alice_pk", "kind": "verification_public", "owner": "Alice", "owners": [], "trust_source": "registered"},
        ],
        "messages": [
            {"id": "Challenge", "sender": "Bob", "receiver": "Alice", "fields": ["nonce"]},
            {"id": "Response", "sender": "Alice", "receiver": "Bob", "fields": ["sig"]},
        ],
        "states": [{"id": "Pending", "owner": "Bob", "access_roles": ["Bob"], "persistent": False, "initial": False, "fields": ["nonce"]}],
        "events": [
            {"id": "Running", "kind": "running", "arguments": ["alice", "bob", "nonce", "transcript"], "guard_verified": []},
            {"id": "Commit", "kind": "commit", "arguments": ["alice", "bob", "nonce", "transcript"], "guard_verified": ["verified"]},
        ],
        "security_goals": [{"id": "PRIVATE_GOAL_SENTINEL", "kind": "injective_agreement", "running_event": "Running", "commit_event": "Commit", "secret_ref": None}],
    }
    plan = {
        "schema_version": SEMANTIC_ACTION_PLAN_VERSION, "protocol_id": "PublicChallenge",
        "steps": [
            {"step_id": "Issue", "role": "Bob", "operations": [
                {"kind": "fresh_value", "value_ref": "nonce"},
                {"kind": "create_state", "state_id": "Pending"},
                {"kind": "send_message", "message_id": "Challenge"},
            ]},
            {"step_id": "Sign", "role": "Alice", "operations": [
                {"kind": "receive_message", "message_id": "Challenge"},
                {"kind": "build_transcript", "output_ref": "transcript", "components": ["alice", "bob", "nonce"]},
                {"kind": "sign_registered", "key_ref": "alice_sk", "message_ref": "transcript", "output_ref": "sig"},
                {"kind": "emit_running", "event_id": "Running"},
                {"kind": "send_message", "message_id": "Response"},
            ]},
            {"step_id": "Accept", "role": "Bob", "operations": [
                {"kind": "consume_state", "state_id": "Pending"},
                {"kind": "receive_message", "message_id": "Response"},
                {"kind": "build_transcript", "output_ref": "transcript", "components": ["alice", "bob", "nonce"]},
                {"kind": "verify_registered_signature", "key_ref": "alice_pk", "message_ref": "transcript", "signature_ref": "sig", "output_ref": "verified"},
                {"kind": "emit_commit", "event_id": "Commit"},
                {"kind": "terminate"},
            ]},
        ],
    }
    return env, plan


def requirement_plan():
    result = {
        "schema_version": REQUIREMENT_SEMANTIC_PLAN_VERSION, "protocol_id": "PublicChallenge",
        "roles": [{"role_id": "Alice"}, {"role_id": "Bob"}],
        "base_values": [{"value_id": "request", "kind": "request", "source": "public", "source_role": None}],
        "transcripts": [], "authentications": [], "dh_exchanges": [], "hash_bindings": [],
        "shared_keys": [], "behavior_constraints": [],
        "atomic_groups": [dict(group_id='SendAtomic',role='Alice',operations=[dict(kind='send_message',ref='Request')]),
                          dict(group_id='ReceiveAtomic',role='Bob',operations=[dict(kind='receive_message',ref='Request')])],
        "messages": [{"message_id": "Request", "sender": "Alice", "receiver": "Bob", "fields": ["request"]}],
        "states": [], "security_intents": [{"goal_id": "Executable", "kind": "exists_trace"}],
        "threat_assumptions": ["Public active network."], "modeling_abstractions": ["Public request only."],
    }
    from current_requirements import source_message_occurrences
    result['behavior_constraints']=source_message_occurrences(result['messages'])
    result['threat_model']=dict(network='active_dolev_yao',compromises=[])
    return result


def goal():
    return {
        "schema_version": SIGNATURE_GOAL_VERSION, "protocol_id": "PublicChallenge",
        "signer": "Alice", "verifier": "Bob", "inputs": [], "agreement_fields": [],
        "trusted_key_source": "registered", "signing_key_available": True,
        "key_initialization": "repeatable",
        "commit_order": "after_verification", "anonymity_required": False,
        "unavailable_verifier_fields": [], "injective": True, "freshness_allowed": True,
        "before_challenge": [], "confirmation_required": False, "max_messages": 3,
        "threat_model": {"network": "active", "signing_keys": "uncompromised"},
    }


def capture_external(tmp_path, monkeypatch, responses):
    """Replace only the external CLI; read the schema file actually passed to it."""
    captures = []

    def external(command, **kwargs):
        index = len(captures)
        assert index < len(responses), "unexpected external dispatch"
        captures.append({
            "schema": json.loads(Path(command[command.index("--output-schema") + 1]).read_text(encoding="utf-8")),
            "prompt": json.loads(kwargs["input"].split("\n", 1)[1]),
            "cwd": command[command.index("-C") + 1],
        })
        response = responses[index]
        Path(command[command.index("--output-last-message") + 1]).write_text(
            response if isinstance(response, str) else json.dumps(response), encoding="utf-8")
        return subprocess.CompletedProcess(command, 0,
            '{"type":"turn.completed","usage":{"input_tokens":10,"output_tokens":4}}\n', "")

    monkeypatch.setattr("sylph_tr.benchmark.codex_cli_provider._run_cancellable_cli", external)
    return CodexCliProvider(Path(sys.executable), tmp_path / "provider"), captures


def test_paired_generation_sends_role_safe_schema_without_hidden_material(tmp_path, monkeypatch):
    env, plan = public_fixture()
    task = {
        "schema_version": "sylph-tr.public-paired-task/1.0", "task_id": "public_fixture",
        "protocol_id": "PublicChallenge", "task_mode": "model_existing",
        "natural_language": "Bob challenges Alice, who signs their identities and the challenge. Bob verifies once.",
        "interface_notes": "Running records signing and Commit records successful verification.",
        "identifiers": {key: [row["id"] for row in env[key]] for key in ("roles", "values", "keys", "messages", "states", "events")},
        "state_kinds": {"Pending": "linear"},
    }
    packets = build_pair_packets(task, approved_public_sha256=canonical_sha256(task), environment=env)
    provider, captures = capture_external(tmp_path, monkeypatch, [{"result": plan}, {"result": plan}])
    # This host-only packet must never be implicitly injected into model messages.
    provider._model_call_context.retrieval_payload = {"audit_private": "HOST_AUDIT_SENTINEL"}
    results = [generate_plan_once(provider, packets[arm], timeout_seconds=30) for arm in ("A", "B")]
    assert all(row["plan"] == plan for row in results)
    for capture in captures:
        assert "result_json" not in capture["schema"]["properties"]
        assert validate_json_schema({"result": plan}, capture["schema"])["passed"]
        wrong_role = deepcopy(plan)
        wrong_role["steps"][1]["role"] = "Bob"
        assert not validate_json_schema({"result": wrong_role}, capture["schema"])["passed"]
        material = json.dumps(capture)
        for hidden in ("PRIVATE_GOAL_SENTINEL", "HOST_AUDIT_SENTINEL", "property_ast", "reference_model"):
            assert hidden not in material
    payloads = [json.loads(row["prompt"]["messages"][0]["content"]) for row in captures]
    assert payloads[0]["atomic_guidance"] == []
    assert payloads[1]["atomic_guidance"]
    records = provider._model_ledger_snapshot("unbound")["model_call_records"]
    assert [row["host_schema_sha256"] for row in records] == [canonical_sha256(packets["A"]["response_schema"])] * 2
    assert [row["transport_schema_sha256"] for row in records] == [canonical_sha256(row["schema"]) for row in captures]
    compiled = compile_semantic_action_plan(results[0]["plan"], env)
    assert compiled["compiled_protocol"]["local_derivability"]["passed"] is True


@pytest.mark.parametrize("optional", [False, True])
def test_requirement_request_keeps_optional_fields_absent_or_present_without_null_rewrite(tmp_path, monkeypatch, optional):
    plan = requirement_plan()
    if optional:
        plan.update({"pairs": [], "pair_projections": [], "encryptions": []})
    schema = requirement_semantic_plan_contract("PublicChallenge")
    assert validate_json_schema(plan, schema)["passed"]
    provider, captures = capture_external(tmp_path, monkeypatch, [{"result": plan}])
    result = provider.call_once(messages=[{"role": "user", "content": "Model a public request from Alice to Bob."}], response_schema=schema, timeout_seconds=30)
    assert result == plan
    assert ("pairs" in result) is optional
    assert "result_json" not in captures[0]["schema"]["properties"]
    assert validate_json_schema({"result": result}, captures[0]["schema"])["passed"]
    invalid = deepcopy(plan)
    invalid["pairs"] = None
    assert not validate_json_schema({"result": invalid}, captures[0]["schema"])["passed"]


def test_format_retry_preserves_structured_schema_and_original_public_request(tmp_path, monkeypatch):
    env, plan = public_fixture()
    schema = semantic_action_plan_contract(env)
    provider, captures = capture_external(tmp_path, monkeypatch, ["{", {"result": plan}])
    messages = [{"role": "user", "content": json.dumps({"public_task_id": "public_fixture", "allowed_step": "Sign"})}]
    original = deepcopy(messages)
    result = provider.call_json(messages=messages, response_schema=schema, timeout_seconds=30)
    assert result == plan
    assert messages == original
    assert len(captures) == 2
    assert captures[0]["schema"] == captures[1]["schema"]
    assert "result_json" not in captures[1]["schema"]["properties"]
    assert captures[1]["prompt"]["messages"][:-1] == original
    feedback = json.loads(captures[1]["prompt"]["messages"][-1]["content"])["response_format_feedback"]
    assert feedback["authority"] == "format_only_host_validation_still_required"
    records = provider._model_ledger_snapshot("unbound")["model_call_records"]
    assert records[1]["format_retry_of"] == records[0]["call_id"]


def test_role_patch_and_signature_goal_keep_their_structured_contracts(tmp_path, monkeypatch):
    env, plan = public_fixture()
    patch = {"schema_version": SEMANTIC_ACTION_PLAN_PATCH_VERSION, "protocol_id": "PublicChallenge", "step_id": "Sign", "operations": plan["steps"][1]["operations"]}
    schemas = [semantic_action_plan_patch_contract(env, failed_step_id="Sign", role="Alice"), signature_goal_contract("PublicChallenge")]
    values = [patch, goal()]
    provider, captures = capture_external(tmp_path, monkeypatch, [{"result": value} for value in values])
    for value, schema in zip(values, schemas):
        assert provider.call_once(messages=[{"role": "user", "content": "Use the public contract."}], response_schema=schema, timeout_seconds=30) == value
    for value, capture in zip(values, captures):
        assert "result_json" not in capture["schema"]["properties"]
        assert validate_json_schema({"result": value}, capture["schema"])["passed"]
    invalid_patch = deepcopy(patch)
    invalid_patch["operations"][2]["key_ref"] = "alice_pk"
    assert not validate_json_schema({"result": invalid_patch}, captures[0]["schema"])["passed"]
    assert captures[0]["prompt"]["provider_contract"]["host_validator_authoritative"] is True


@pytest.mark.parametrize("mutation", ["public_signing_key", "unauthorized_role", "unknown_field"])
def test_invalid_structured_response_is_rejected_before_return_without_format_retry(tmp_path, monkeypatch, mutation):
    env, plan = public_fixture()
    if mutation == "public_signing_key":
        plan["steps"][1]["operations"][2]["key_ref"] = "alice_pk"
    elif mutation == "unauthorized_role":
        plan["steps"][1]["role"] = "Bob"
    else:
        plan["untrusted_success"] = True
    provider, captures = capture_external(tmp_path, monkeypatch, [{"result": plan}])
    with pytest.raises((ValueError, RuntimeError), match="structured response transport rejected"):
        provider.call_json(messages=[], response_schema=semantic_action_plan_contract(env), timeout_seconds=30)
    assert len(captures) == 1
    assert not validate_json_schema({"result": plan}, captures[0]["schema"])["passed"]


def test_host_only_uniqueness_is_still_checked_and_is_not_transport_recovery(tmp_path, monkeypatch):
    plan = requirement_plan()
    plan["messages"][0]["fields"] = ["request", "request"]
    provider, captures = capture_external(tmp_path, monkeypatch, [{"result": plan}])
    schema = requirement_semantic_plan_contract("PublicChallenge")
    with pytest.raises((ValueError, RuntimeError), match="structured response host rejected"):
        provider.call_json(messages=[], response_schema=schema, timeout_seconds=30)
    assert len(captures) == 1
    assert validate_json_schema({"result": plan}, captures[0]["schema"])["passed"]
    assert not validate_json_schema(plan, schema)["passed"]


def test_structured_plan_still_requires_full_semantic_validation(tmp_path, monkeypatch):
    env, plan = public_fixture()
    # Each operation is structurally allowed for Alice, but she never learns nonce.
    plan["steps"][1]["operations"].pop(0)
    schema = semantic_action_plan_contract(env)
    provider, captures = capture_external(tmp_path, monkeypatch, [{"result": plan}])
    received = provider.call_once(messages=[], response_schema=schema, timeout_seconds=30)
    assert validate_json_schema({"result": received}, captures[0]["schema"])["passed"]
    with pytest.raises(SemanticActionError):
        compile_semantic_action_plan(received, env)


@pytest.mark.parametrize("stage", ["semantic_action_plan", "requirement_semantic_plan", "semantic_action_step_patch"])
def test_server_dispatch_preserves_stage_schema_response_and_evidence(tmp_path, monkeypatch, stage):
    from sylph_tr.benchmark.server import BenchmarkApiRuntime
    from sylph_tr.runtime.workflow.task_runtime import BoundedTaskExecutor

    env, plan = public_fixture()
    if stage == "requirement_semantic_plan":
        expected, schema = requirement_plan(), requirement_semantic_plan_contract("PublicChallenge")
    elif stage == "semantic_action_step_patch":
        expected = {"schema_version": SEMANTIC_ACTION_PLAN_PATCH_VERSION, "protocol_id": "PublicChallenge", "step_id": "Sign", "operations": plan["steps"][1]["operations"]}
        schema = semantic_action_plan_patch_contract(env, failed_step_id="Sign", role="Alice")
    else:
        expected, schema = plan, semantic_action_plan_contract(env)
    provider, captures = capture_external(tmp_path, monkeypatch, [{"result": expected}])
    # Exercise the real server dispatch without the constructor's corpus loaders,
    # queue workers, service startup or historical workflow recovery side effects.
    runtime = object.__new__(BenchmarkApiRuntime)
    runtime._task_executor = BoundedTaskExecutor(max_workers=1, max_queue=0)
    runtime._security = SimpleNamespace(max_model_calls_per_workflow=4)
    runtime.codex_reasoning_effort = "low"
    runtime._model_call_ledgers = {}
    runtime._model_call_context = SimpleNamespace(
        provider="codex_app_cli", codex_provider=provider, workflow_id="public-server-fixture",
        model_call_budget=4, reasoning_effort="low", purpose=stage, node=stage,
        retrieval_payload={"private_audit": "SERVER_AUDIT_SENTINEL"},
    )
    messages = [{"role": "user", "content": json.dumps({"public_task": "PublicChallenge", "stage": stage})}]
    try:
        response = runtime._call_generation_chat(
            messages=messages, model="gpt-5.6-sol", temperature=0.0, max_tokens=4000,
            timeout_seconds=30, response_schema=schema, schema_name=stage)
    finally:
        runtime._task_executor.close()
    assert json.loads(response["choices"][0]["message"]["content"]) == expected
    assert response["provider"] == "codex_app_cli"
    assert captures[0]["prompt"]["messages"] == messages
    assert "SERVER_AUDIT_SENTINEL" not in json.dumps(captures[0])
    assert "result_json" not in captures[0]["schema"]["properties"]
    assert validate_json_schema({"result": expected}, captures[0]["schema"])["passed"]
    records = runtime._model_call_ledgers["public-server-fixture"]
    assert len(records) == 1
    assert records[0]["host_schema_sha256"] == canonical_sha256(schema)
    assert records[0]["transport_schema_sha256"] == canonical_sha256(captures[0]["schema"])
    assert records[0]["purpose"] == stage

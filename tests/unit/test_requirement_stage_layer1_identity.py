"""The high-level Requirement stage must preserve reviewed object IDs."""
from copy import deepcopy
import importlib.util
import json
from pathlib import Path
from types import SimpleNamespace
import threading

import pytest

from sylph_tr.generation.planning.semantic_action_plan import validate_requirement_environment
from sylph_tr.generation.planning.semantic_action_types import SemanticActionError
from sylph_tr.requirements.requirement_semantic_plan import (
    elaborate_requirement_semantic_plan, requirement_semantic_plan_contract,
)
from sylph_tr.runtime.workflow.stages.semantic_execution_requirements import prepare_requirements


ROOT = Path(__file__).resolve().parents[2]


def _bundle():
    spec = importlib.util.spec_from_file_location("alignment_examples", ROOT / "examples/layer1-structured-handoff/build_examples.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module.make_bundle()


def _plan():
    return json.loads((ROOT / "examples/layer1-structured-handoff/registered-requirement-plan.json").read_text(encoding="utf-8"))


def test_reviewed_id_drift_gets_bounded_requirement_repair_before_action_generation():
    bundle = _bundle()
    correct = _plan()
    drifted = deepcopy(correct)
    drifted["authentications"][0]["signing_key_id"] = "OtherSigningKey"
    replies = [drifted, correct]
    calls, updates = [], []

    def call(**kwargs):
        calls.append(kwargs)
        return replies.pop(0)

    host = SimpleNamespace(
        _model_call_context=SimpleNamespace(),
        _build_workflow_retrieval=lambda *args, **kwargs: {},
        _workflow_prompt_guidance=lambda *args, **kwargs: {},
        _call_generation_chat=call,
        _update_workflow_job=lambda *args, **kwargs: updates.append(kwargs),
    )
    job = SimpleNamespace(
        result={"requirement_stage": {"protocol_id": "SignedChallenge"}},
        layer1_output=bundle, natural_language=bundle["source_documents"][0]["text"],
        requirement_environment={}, requirement_checkpoint=None,
        executable_operator_mode=False, signature_goal=None, signature_goal_mode=False,
        benchmark_mode=False, excluded_family_ids=[], model="fixture", model_timeout_seconds=10,
    )
    ports = SimpleNamespace(
        SemanticActionError=SemanticActionError,
        elaborate_requirement_semantic_plan=elaborate_requirement_semantic_plan,
        requirement_semantic_plan_contract=requirement_semantic_plan_contract,
        validate_requirement_environment=validate_requirement_environment,
        canonical_sha256=lambda value: __import__("sylph_tr.hashing", fromlist=["canonical_sha256"]).canonical_sha256(value),
        _make_requirement_checkpoint=lambda *args, **kwargs: {},
    )

    stage = prepare_requirements(host, job, "fixture", threading.Event(), _ports=ports)
    assert stage.requirement_semantic_plan == correct
    assert [row["accepted"] for row in stage.requirement_semantic_plan_attempts] == [False, True]
    diagnostic = stage.requirement_semantic_plan_attempts[0]["diagnostic"]
    assert diagnostic["code"] == "layer1.output_object_unmapped"
    assert "alice_sk" in diagnostic["message"]
    assert calls[1]["schema_name"] == "requirement_semantic_plan"
    repair = json.loads(calls[1]["messages"][1]["content"])
    assert repair["host_diagnostic"] == diagnostic
    assert updates[-1]["result"]["current_node"] == "semantic_action_plan"


def test_imported_environment_with_missing_reviewed_id_stops_before_actions():
    bundle = _bundle()
    drifted = _plan()
    drifted["authentications"][0]["signing_key_id"] = "OtherSigningKey"
    environment = elaborate_requirement_semantic_plan(
        drifted, source_text=bundle["source_documents"][0]["text"]
    )["requirement_environment"]
    host = SimpleNamespace(
        _model_call_context=SimpleNamespace(),
        _build_workflow_retrieval=lambda *args, **kwargs: {},
    )
    job = SimpleNamespace(
        result={}, layer1_output=bundle,
        natural_language=bundle["source_documents"][0]["text"],
        requirement_environment=environment, requirement_checkpoint=None,
        executable_operator_mode=False, signature_goal=None, signature_goal_mode=False,
        excluded_family_ids=[],
    )
    ports = SimpleNamespace(
        SemanticActionError=SemanticActionError,
        validate_requirement_environment=validate_requirement_environment,
    )
    with pytest.raises(SemanticActionError, match="alice_sk") as error:
        prepare_requirements(host, job, "fixture", threading.Event(), _ports=ports)
    assert error.value.code == "layer1.output_object_unmapped"


def test_reviewed_message_content_drift_gets_bounded_requirement_repair():
    bundle = _bundle()
    correct = _plan()
    drifted = deepcopy(correct)
    drifted["messages"][1]["fields"].append("challenge")
    replies = [drifted, correct]
    calls = []

    def call(**kwargs):
        calls.append(kwargs)
        return replies.pop(0)

    host = SimpleNamespace(
        _model_call_context=SimpleNamespace(),
        _build_workflow_retrieval=lambda *args, **kwargs: {},
        _workflow_prompt_guidance=lambda *args, **kwargs: {},
        _call_generation_chat=call,
        _update_workflow_job=lambda *args, **kwargs: None,
    )
    job = SimpleNamespace(
        result={"requirement_stage": {"protocol_id": "SignedChallenge"}},
        layer1_output=bundle, natural_language=bundle["source_documents"][0]["text"],
        requirement_environment={}, requirement_checkpoint=None,
        executable_operator_mode=False, signature_goal=None, signature_goal_mode=False,
        benchmark_mode=False, excluded_family_ids=[], model="fixture", model_timeout_seconds=10,
    )
    ports = SimpleNamespace(
        SemanticActionError=SemanticActionError,
        elaborate_requirement_semantic_plan=elaborate_requirement_semantic_plan,
        requirement_semantic_plan_contract=requirement_semantic_plan_contract,
        validate_requirement_environment=validate_requirement_environment,
        canonical_sha256=lambda value: __import__("sylph_tr.hashing", fromlist=["canonical_sha256"]).canonical_sha256(value),
        _make_requirement_checkpoint=lambda *args, **kwargs: {},
    )

    stage = prepare_requirements(host, job, "fixture", threading.Event(), _ports=ports)
    assert stage.requirement_semantic_plan == correct
    assert [row["accepted"] for row in stage.requirement_semantic_plan_attempts] == [False, True]
    diagnostic = stage.requirement_semantic_plan_attempts[0]["diagnostic"]
    assert diagnostic["code"] == "layer1.output_mismatch"
    assert "auth_message" in diagnostic["message"]
    assert "contents" in diagnostic["message"]
    repair = json.loads(calls[1]["messages"][1]["content"])
    assert repair["host_diagnostic"] == diagnostic


def test_imported_environment_with_reviewed_field_drift_stops_before_actions():
    bundle = _bundle()
    drifted = _plan()
    drifted["messages"][1]["fields"].append("challenge")
    environment = elaborate_requirement_semantic_plan(
        drifted, source_text=bundle["source_documents"][0]["text"]
    )["requirement_environment"]
    host = SimpleNamespace(
        _model_call_context=SimpleNamespace(),
        _build_workflow_retrieval=lambda *args, **kwargs: {},
    )
    job = SimpleNamespace(
        result={}, layer1_output=bundle,
        natural_language=bundle["source_documents"][0]["text"],
        requirement_environment=environment, requirement_checkpoint=None,
        executable_operator_mode=False, signature_goal=None, signature_goal_mode=False,
        excluded_family_ids=[],
    )
    ports = SimpleNamespace(
        SemanticActionError=SemanticActionError,
        validate_requirement_environment=validate_requirement_environment,
    )
    with pytest.raises(SemanticActionError, match="auth_message") as error:
        prepare_requirements(host, job, "fixture", threading.Event(), _ports=ports)
    assert error.value.code == "layer1.output_mismatch"


def test_imported_environment_without_reviewed_acceptance_guard_stops_before_actions():
    bundle = _bundle()
    environment = elaborate_requirement_semantic_plan(
        _plan(), source_text=bundle["source_documents"][0]["text"]
    )["requirement_environment"]
    other = deepcopy(next(value for value in environment["values"] if value["id"] == "verified_auth"))
    other["id"] = "verified_other"
    environment["values"].append(other)
    commit = next(event for event in environment["events"] if event["id"] == "BobCommit")
    commit["guard_verified"] = ["verified_other"]
    host = SimpleNamespace(
        _model_call_context=SimpleNamespace(),
        _build_workflow_retrieval=lambda *args, **kwargs: {},
    )
    job = SimpleNamespace(
        result={}, layer1_output=bundle,
        natural_language=bundle["source_documents"][0]["text"],
        requirement_environment=environment, requirement_checkpoint=None,
        executable_operator_mode=False, signature_goal=None, signature_goal_mode=False,
        excluded_family_ids=[],
    )
    ports = SimpleNamespace(
        SemanticActionError=SemanticActionError,
        validate_requirement_environment=validate_requirement_environment,
    )
    with pytest.raises(SemanticActionError, match="accept") as error:
        prepare_requirements(host, job, "fixture", threading.Event(), _ports=ports)
    assert error.value.code == "layer1.output_mismatch"

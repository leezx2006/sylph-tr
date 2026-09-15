"""Behavior and import compatibility for the semantic compiler responsibility split.

Only in-memory public fixtures are used; no model calls, catalogs or provers.
"""
from copy import deepcopy
import importlib
import importlib.util
import os
from pathlib import Path
import subprocess
import sys

import pytest

from sylph_tr.generation import semantic_action_plan as api
from sylph_tr.generation.json_schema import validate_json_schema
from unit.test_semantic_action_plan import base_environment, base_plan


PARTS = {
    "types": ("SemanticActionError", "SemanticType", "parse_semantic_type", "_dsl_type"),
    "environment": ("RequirementEnvironment", "validate_requirement_environment"),
    "schema": ("semantic_action_plan_contract", "semantic_action_plan_patch_contract"),
    "scheduling": ("_schedule_semantic_steps", "_continuation_requirement_preflight"),
    "elaboration": ("elaborate_semantic_action_plan",),
    "repairs": ("apply_semantic_action_plan_patch", "apply_terminal_state_output_repair"),
}


def module(part):
    name = f"sylph_tr.generation.semantic_action_{part}"
    assert importlib.util.find_spec(name) is not None, f"responsibility module missing: {name}"
    return importlib.import_module(name)


@pytest.mark.parametrize("part,names", PARTS.items())
def test_legacy_imports_refer_to_the_same_implementation(part, names):
    implementation = module(part)
    for name in names:
        assert getattr(api, name) is getattr(implementation, name)


def test_new_types_and_environment_can_be_used_by_existing_compiler():
    types = module("types")
    environment = module("environment")
    env = environment.validate_requirement_environment(base_environment())
    assert isinstance(env, api.RequirementEnvironment)
    assert isinstance(env.values["challenge"], types.SemanticType)
    assert types.parse_semantic_type({"kind": "Challenge"}, path="value") == env.values["challenge"]
    result = api.compile_semantic_action_plan(base_plan(), env)
    assert [row["step_id"] for row in result["typed_action_ir"]["transitions"]] == [
        "BobChallenge", "AliceResponse", "BobAccept",
    ]


def test_schema_module_preserves_role_bound_private_key_rejection():
    schema = module("schema").semantic_action_plan_contract(base_environment())
    plan = base_plan()
    assert validate_json_schema(plan, schema)["passed"]
    bad_role = deepcopy(plan)
    bad_role["steps"][1]["role"] = "Bob"
    assert not validate_json_schema(bad_role, schema)["passed"]
    bad_key = deepcopy(plan)
    bad_key["steps"][1]["operations"][2]["key_ref"] = "alice_pk"
    assert not validate_json_schema(bad_key, schema)["passed"]


def test_scheduler_module_preserves_cross_role_producer_reordering():
    scheduler = module("scheduling")
    env = module("environment").validate_requirement_environment(base_environment())
    plan = base_plan()
    source_order = [plan["steps"][1], plan["steps"][0], plan["steps"][2]]
    scheduled, _ = scheduler._schedule_semantic_steps(source_order, env)
    assert [row["step_id"] for row in scheduled] == ["BobChallenge", "AliceResponse", "BobAccept"]
    assert source_order[0]["step_id"] == "AliceResponse"
    reordered = {**plan, "steps": source_order}
    ir = module("elaboration").elaborate_semantic_action_plan(reordered, env)
    assert [row["step_id"] for row in ir["transitions"]] == [row["step_id"] for row in scheduled]


def test_moved_elaborator_still_raises_legacy_exception_with_diagnostic():
    elaborator = module("elaboration")
    plan = base_plan()
    plan["steps"][1]["operations"][2]["key_ref"] = "alice_pk"
    with pytest.raises(api.SemanticActionError) as caught:
        elaborator.elaborate_semantic_action_plan(plan, base_environment())
    assert caught.value.code == "capability.private_key_owner"
    assert caught.value.path == "steps[1].operations[2]"


def test_patch_module_revalidates_complete_plan_and_preserves_immutable_steps():
    repairs = module("repairs")
    original = base_plan()
    broken = deepcopy(original)
    broken["steps"][1]["operations"][2]["key_ref"] = "alice_pk"
    patch = {"schema_version": api.SEMANTIC_ACTION_PLAN_PATCH_VERSION,
             "protocol_id": original["protocol_id"], "step_id": "AliceResponse",
             "operations": original["steps"][1]["operations"]}
    repaired = repairs.apply_semantic_action_plan_patch(broken, patch, base_environment())
    assert repaired == original
    assert broken["steps"][1]["operations"][2]["key_ref"] == "alice_pk"
    assert repaired["steps"][0] == broken["steps"][0]
    assert repaired["steps"][2] == broken["steps"][2]
    bad_patch = {**patch, "operations": broken["steps"][1]["operations"]}
    with pytest.raises(api.SemanticActionError):
        repairs.apply_semantic_action_plan_patch(original, bad_patch, base_environment())


@pytest.mark.parametrize("first", ["environment", "repairs", "elaboration"])
def test_modules_load_in_fresh_process_without_facade_import_cycle(first):
    module(first)
    root = Path(__file__).resolve().parents[2]
    script = (
        "import importlib; "
        f"importlib.import_module('sylph_tr.generation.semantic_action_{first}'); "
        "from sylph_tr.generation.semantic_action_environment import validate_requirement_environment; "
        "from sylph_tr.generation.semantic_action_plan import compile_semantic_action_plan; "
        "from unit.test_semantic_action_plan import base_environment, base_plan; "
        "compile_semantic_action_plan(base_plan(), validate_requirement_environment(base_environment())); "
        "print('compiled')"
    )
    env = {**os.environ, "PYTHONPATH": os.pathsep.join([str(root / "src"), str(root / "tests")]),
           "PYTHONDONTWRITEBYTECODE": "1"}
    result = subprocess.run([sys.executable, "-B", "-c", script], cwd=root, env=env,
                            capture_output=True, text=True, timeout=30)
    assert result.returncode == 0, result.stderr
    assert result.stdout.strip() == "compiled"

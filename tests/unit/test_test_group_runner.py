"""Failure propagation must not truncate independent vector module coverage."""
from types import SimpleNamespace
from unittest.mock import patch
from tools.testing import run_test_group as runner
from tools.environment import check_proof_runtime


def test_vector_failure_is_reported_after_remaining_modules_execute():
    with patch.object(runner, "check_manifest"), patch.dict(runner.GROUPS, vector=("tests.unit.first", "tests.unit.second")), \
            patch.object(runner.subprocess, "run", side_effect=[SimpleNamespace(returncode=2), SimpleNamespace(returncode=0)]) as execute:
        assert runner.run_group("vector") == 1
    assert execute.call_count == 2
    assert execute.call_args_list[1].args[0][-1] == "tests/unit/second.py"


def test_real_proof_preflight_rejects_unconfigured_and_native_unbounded_runtime():
    assert not check_proof_runtime.check_runtime(None)["ready"]
    with patch.object(check_proof_runtime, "execution_runtime_identity", return_value={"backend": "native", "memory_limit_enforced": False}):
        result = check_proof_runtime.check_runtime("fixture")
    assert result["ready"] is False
    assert result["proof_calls"] == 0


def test_core_missing_reference_validator_stops_before_pytest():
    with patch.object(runner, "check_manifest"), patch.dict(runner.GROUPS, core=("tests.unit.synthetic",)), \
            patch.object(runner.subprocess, "run", return_value=SimpleNamespace(returncode=1, stdout="", stderr="No module named jsonschema")) as execute:
        assert runner.run_group("core") == 2
    assert execute.call_count == 1
    assert execute.call_args.args[0][1] == "-c", "dependency gate must precede pytest collection"


def test_core_reference_validator_environment_and_success_do_not_skip_tests():
    with patch.object(runner, "check_manifest"), patch.dict(runner.GROUPS, core=("tests.unit.synthetic",)), \
            patch.object(runner.subprocess, "run", side_effect=[SimpleNamespace(returncode=0), SimpleNamespace(returncode=0)]) as execute:
        assert runner.run_group("core") == 0
    assert execute.call_count == 2
    assert execute.call_args_list[1].args[0][1:3] == ["-m", "pytest"]
    assert execute.call_args_list[0].kwargs["env"] == execute.call_args_list[1].kwargs["env"]

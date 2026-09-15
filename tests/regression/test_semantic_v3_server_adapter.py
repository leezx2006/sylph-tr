"""The old v3 server adapter is retired, while persisted payloads stay readable."""
from copy import deepcopy

import pytest

from sylph_tr.benchmark.legacy_v3 import LegacyV3RetiredError
from regression.test_legacy_v3_retirement import runtime, saved_v3


def test_server_exposes_legacy_semantic_v3_as_read_only_canonical_history(runtime):
    job = saved_v3(runtime)
    original = deepcopy(job.result)
    public = runtime.get_generation_workflow(job.workflow_id).public_dict()
    assert public["workflow_kind"] == "semantic_v3"
    assert public["options"]["cross_family_rag"] is True
    assert public["options"]["proof_timeout_seconds"] == 10
    assert public["canonical_endpoint"].endswith(job.workflow_id)
    assert public["execution_state"] == "succeeded"
    assert public["accepted"] is False
    assert public["unified_verdict"]["status"] == "needs_revalidation"
    assert public["compiled"]["model_spthy"] == "historical-text-only"
    assert job.result == original


def test_server_never_reexecutes_a_legacy_self_reported_verified_result(runtime):
    job = saved_v3(runtime)
    before = deepcopy(job.result)
    with pytest.raises(LegacyV3RetiredError):
        runtime.retry_generation_workflow(job.workflow_id)
    assert runtime.get_generation_workflow(job.workflow_id).result == before
    assert job.public_dict()["accepted"] is False
    assert runtime._retirement_test_attempts == []

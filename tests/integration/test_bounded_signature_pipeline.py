"""Interface regression with a fake external prover, not security evidence."""
from sylph_tr.benchmark.semantic_action_pipeline import SemanticActionPipelineConfig, run_semantic_action_pipeline
from unit.test_bounded_signature_profile import bounded_fixture
from integration.test_semantic_action_pipeline import adapter, _fixture_toolchain_identity


def test_canonical_result_retains_profile_without_self_certification(tmp_path):
    env, plan = bounded_fixture()
    result = run_semantic_action_pipeline(run_id="profile", requirement_environment=env,
        semantic_action_plan=plan, config=SemanticActionPipelineConfig(
            tamarin=str(adapter(tmp_path)), artifact_dir=tmp_path / "runs"))
    assert result["translation_profile"] == env["translation_profile"]
    assert result["translation_profile_status"] == "admitted_not_certified"
    assert not result["accepted"]
    assert not result["semantic_fidelity_passed"]
    assert {r["lemma"] for r in result["proof_obligations"]} == {
        "HostDerivedExecutability", "PeerAgreement", "ProfileTriggerReachable_PeerAgreement"}


def test_canonical_entry_rejects_unknown_profile_before_external_tool(tmp_path):
    env, plan = bounded_fixture()
    env["translation_profile"]["profile_id"] = "unknown"
    result = run_semantic_action_pipeline(run_id="unsupported", requirement_environment=env,
        semantic_action_plan=plan, config=SemanticActionPipelineConfig(
            tamarin="this-program-must-not-be-started", artifact_dir=tmp_path / "runs"))
    assert result["status"] == "semantic_action_rejected"
    assert result["diagnostic"]["code"] == "profile.version"
    assert "model_path" not in result
    assert not result["accepted"]

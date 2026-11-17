"""Public-source development cards must remain isolated and advisory."""
from copy import deepcopy
import importlib.util
import json
from pathlib import Path
import shutil

import pytest

from sylph_tr.rag.benchmark_rag_isolation import (
    filter_public_documents, resolve_benchmark_rag_policy,
)
from sylph_tr.hashing import canonical_sha256
from sylph_tr.rag.semantic_action_rag import build_ranked_semantic_action_retrieval
from sylph_tr.rag.public_knowledge import knowledge_eligibility


ROOT = Path(__file__).resolve().parents[2]


def catalog():
    script = ROOT / "tools/evaluation/build_rfc_rag_development_catalog.py"
    spec = importlib.util.spec_from_file_location("rfc_rag_development_catalog", script)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module.build_snapshot()


def test_development_knowledge_is_sourced_but_never_promoted_to_reviewed_input():
    snapshot = catalog()
    assert snapshot["status"] == "analyst_development_pending_independent_review"
    assert snapshot["runtime_admission_granted"] is False
    assert snapshot["reviewed_public_snapshot"] is False
    assert len(snapshot["documents"]) == 3
    assert len({row["document_id"] for row in snapshot["documents"]}) == 3
    assert all(row["forbidden_oracle_material_present"] is False and row["proof_authority"] == "none"
               and row["knowledge"]["evidence_level"] == "reference_only" for row in snapshot["documents"])
    assert all("rfc6238" not in str(row["source_ids"]).lower() and "rfc9449" not in str(row["source_ids"]).lower()
               for row in snapshot["documents"])


def test_related_hotp_material_is_excluded_for_totp_target():
    snapshot = catalog()
    policy = resolve_benchmark_rag_policy("totp-development", host_manifest=snapshot["manifest"])
    rows, blocked = filter_public_documents(snapshot["documents"], policy)
    assert "knowledge-hotp-attempt-window" in blocked
    assert {row["document_id"] for row in rows} == {
        "knowledge-jws-key-trust", "knowledge-tamarin-state-resources"}
    changed = deepcopy(rows)
    changed[0]["knowledge"]["negative_conditions"].append("invented")
    with pytest.raises(ValueError, match="content|provenance"):
        filter_public_documents(changed, policy)


def test_legacy_dpop_family_alias_is_excluded_before_ranking():
    snapshot = catalog()
    manifest = deepcopy(snapshot["manifest"])
    assert manifest["family_aliases"]["oauth-dpop-resource-access"] == "oauth-dpop-family"
    legacy = deepcopy(snapshot["documents"][0])
    legacy.update(document_id="legacy-dpop-single-use-nonce", pilot_id="legacy-dpop-single-use-nonce",
                  family_id="oauth-dpop-resource-access", source_ids=["rfc9449:bounded-single-use-nonce-sketch"])
    manifest["documents"].append({"document_id": legacy["document_id"], "kind": "protocol_unit",
        "family_ids": [legacy["family_id"]], "source_ids": legacy["source_ids"],
        "content_sha256": canonical_sha256(legacy), "derived_from": []})
    policy = resolve_benchmark_rag_policy("dpop-development", host_manifest=manifest)
    safe, blocked = filter_public_documents([legacy, snapshot["documents"][0]], policy)
    assert legacy["document_id"] in blocked
    assert [row["document_id"] for row in safe] == [snapshot["documents"][0]["document_id"]]


def test_dpop_query_can_retrieve_key_trust_guidance_without_source_family_leakage():
    snapshot = catalog()
    policy = resolve_benchmark_rag_policy("dpop-development", host_manifest=snapshot["manifest"])
    result = build_ranked_semantic_action_retrieval(
        natural_language="Verify the proof JWT signature using the received jwk public key; check token key binding.",
        trusted_catalog=snapshot["documents"], benchmark_policy=policy,
        ranking_mode="bm25_rrf", phase="initial")
    retrieved = result["retrieval"]
    assert retrieved["retrieved_target_family"] is False
    assert retrieved["proof_authority"] == "none"
    selected = [row["document_id"] for row in retrieved["retrieved_units"]]
    assert "knowledge-jws-key-trust" in selected
    assert "knowledge-hotp-attempt-window" not in selected
    assert result["ranking"]["compatibility"]["knowledge-hotp-attempt-window"]["reason"] == "retrieval_anchor_absent"


@pytest.mark.parametrize("revision", ["1.0", "1.1", "1.2"])
@pytest.mark.parametrize("query", [
    "signature public key origin",
    "verify_signature public key origin",
    "signature-verification public-key origin",
    "VERIFY_SIGNATURE public key origin",
    "ｖｅｒｉｆｙ＿ｓｉｇｎａｔｕｒｅ public key origin",
])
def test_identifier_spelling_keeps_relevant_public_card_eligible(query, revision):
    snapshot = catalog()
    policy = resolve_benchmark_rag_policy("dpop-development", host_manifest=snapshot["manifest"])
    result = build_ranked_semantic_action_retrieval(
        natural_language=query, trusted_catalog=snapshot["documents"],
        benchmark_policy=policy, document_analysis_revision=revision)
    selected = {row["document_id"] for row in result["retrieval"]["retrieved_units"]}
    assert "knowledge-jws-key-trust" in selected
    assert result["ranking"]["compatibility"]["knowledge-jws-key-trust"]["status"] != "excluded"
    assert "knowledge-hotp-attempt-window" not in selected


def test_totp_query_does_not_retrieve_unrelated_jws_guidance():
    snapshot = catalog()
    policy = resolve_benchmark_rag_policy("totp-development", host_manifest=snapshot["manifest"])
    result = build_ranked_semantic_action_retrieval(
        natural_language="Prover sends the same OTP twice in a time-step window; verifier must prevent second acceptance.",
        trusted_catalog=snapshot["documents"], benchmark_policy=policy,
        ranking_mode="bm25_rrf", phase="initial")
    selected = [row["document_id"] for row in result["retrieval"]["retrieved_units"]]
    assert "knowledge-tamarin-state-resources" in selected
    assert "knowledge-jws-key-trust" not in selected


def test_source_bound_retrieval_probe_rebuilds_without_generation_or_proof():
    script = ROOT / "tools/evaluation/run_rfc_rag_retrieval_probe.py"
    spec = importlib.util.spec_from_file_location("rfc_rag_probe", script)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    rebuilt = module.build_probe(ROOT, catalog_name="rfc-rag-development-catalog.json")
    saved = json.loads((ROOT / "artifacts/layer1-handoff-20260923/rfc-rag-development-retrieval.json").read_text(encoding="utf8"))
    assert rebuilt == saved
    assert rebuilt["model_calls"] == rebuilt["prover_calls"] == 0
    assert rebuilt["runtime_admission_granted"] is False
    assert rebuilt["cases"]["rfc6238_fragment"]["selected_document_ids"] == ["knowledge-tamarin-state-resources"]
    assert "knowledge-hotp-attempt-window" in rebuilt["cases"]["rfc6238_fragment"]["excluded_by_family"]
    assert "knowledge-hotp-attempt-window" in rebuilt["cases"]["rfc9449_fragment"]["excluded_by_topic"]


def test_v2_retrieval_probe_uses_legacy_dpop_family_exclusion():
    script = ROOT / "tools/evaluation/run_rfc_rag_retrieval_probe.py"
    spec = importlib.util.spec_from_file_location("rfc_rag_probe_v2", script)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    rebuilt = module.build_probe(ROOT)
    saved = json.loads((ROOT / "artifacts/layer1-handoff-20260923/rfc-rag-development-retrieval-v2.json")
                       .read_text(encoding="utf8"))
    assert rebuilt == saved
    assert rebuilt["catalog_snapshot_sha256"] == catalog()["snapshot_sha256"]
    assert rebuilt["cases"]["rfc9449_fragment"]["retrieval"]["excluded_family_ids"] == [
        "oauth-dpop-family", "oauth-dpop-resource-access"]
    assert rebuilt["model_calls"] == rebuilt["prover_calls"] == 0


def test_abc_rfc_preview_rebuilds_with_all_source_facts_and_no_generation_authority():
    script = ROOT / "tools/evaluation/run_rfc_rag_abc_preview.py"
    spec = importlib.util.spec_from_file_location("rfc_rag_abc_preview", script)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    rebuilt = module.build_preview(ROOT, catalog_name="rfc-rag-development-catalog.json")
    saved = json.loads((ROOT / "artifacts/layer1-handoff-20260923/rfc-rag-abc-preview-v3.json")
                       .read_text(encoding="utf8"))
    assert rebuilt == saved
    assert rebuilt["query_projection_version"] == "sylph-tr.layer1-query-plan/1.3"
    assert rebuilt["model_calls"] == rebuilt["prover_calls"] == 0
    assert rebuilt["runtime_admission_granted"] is False
    for case in rebuilt["cases"].values():
        assert all(not arm["omitted_fact_ids"] for arm in case["arms"].values())
        assert len(case["arms"]["C"]["derived_question_fact_ids"]) >= 3
        assert case["arms"]["B"]["query_preview"]["query_plan"]["queries"] != \
               case["arms"]["C"]["query_preview"]["query_plan"]["queries"]
        assert all(arm["retrieved_target_family"] is False for arm in case["arms"].values())


def test_v4_abc_preview_uses_v2_catalog_and_keeps_source_facts():
    script = ROOT / "tools/evaluation/run_rfc_rag_abc_preview.py"
    spec = importlib.util.spec_from_file_location("rfc_rag_abc_preview_v4", script)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    rebuilt = module.build_preview(ROOT)
    saved = json.loads((ROOT / "artifacts/layer1-handoff-20260923/rfc-rag-abc-preview-v4.json")
                       .read_text(encoding="utf8"))
    assert rebuilt == saved
    assert rebuilt["catalog_snapshot_sha256"] == catalog()["snapshot_sha256"]
    assert all(not arm["omitted_fact_ids"] for case in rebuilt["cases"].values()
               for arm in case["arms"].values())
    assert all("oauth-dpop-resource-access" in arm["retrieval"]["excluded_family_ids"]
               for arm in rebuilt["cases"]["rfc9449_fragment"]["arms"].values())
    assert rebuilt["model_calls"] == rebuilt["prover_calls"] == 0


def test_v5_abc_preview_keeps_v6_jti_and_all_thirteen_dpop_checks():
    script = ROOT / "tools/evaluation/run_rfc_rag_abc_preview.py"
    spec = importlib.util.spec_from_file_location("rfc_rag_abc_preview_v5", script)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    rebuilt = module.build_preview(ROOT, candidate_revision="v6")
    saved = json.loads((ROOT / "artifacts/layer1-handoff-20260923/rfc-rag-abc-preview-v5.json")
                       .read_text(encoding="utf8"))
    assert rebuilt == saved
    assert rebuilt["schema_version"] == "sylph-tr.rfc-rag-abc-preview/5.0"
    assert rebuilt["query_projection_version"] == "sylph-tr.layer1-query-plan/1.4"
    dpop = rebuilt["cases"]["rfc9449_fragment"]["arms"]
    assert all(not arm["omitted_fact_ids"] for arm in dpop.values())
    assert "client_jti_generation_uniqueness" in dpop["C"]["derived_question_fact_ids"]
    assert all("dpop_check_12b" not in arm["omitted_fact_ids"] for arm in dpop.values())
    assert rebuilt["model_calls"] == rebuilt["prover_calls"] == 0
    assert rebuilt["normal_generation_eligible"] is False


def test_v6_abc_preview_rejects_stale_candidate_audit_hash(tmp_path):
    script = ROOT / "tools/evaluation/run_rfc_rag_abc_preview.py"
    spec = importlib.util.spec_from_file_location("rfc_rag_abc_preview_v6_stale", script)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    source = ROOT / "artifacts/layer1-handoff-20260923"
    destination = tmp_path / "artifacts/layer1-handoff-20260923"
    destination.mkdir(parents=True)
    shutil.copy2(source / "rfc-rag-development-catalog-v2.json", destination)
    shutil.copytree(source / "real-source-review-v6", destination / "real-source-review-v6")
    audit_path = destination / "real-source-review-v6/rfc9449_fragment-audit.json"
    audit = json.loads(audit_path.read_text(encoding="utf8"))
    audit["proposal_sha256"] = "0" * 64
    audit_path.write_text(json.dumps(audit, ensure_ascii=False), encoding="utf8")
    with pytest.raises(ValueError, match="audit|proposal"):
        module.build_preview(tmp_path, candidate_revision="v6")


def test_v6_abc_preview_keeps_v7_scheme_and_jti_source_facts():
    script = ROOT / "tools/evaluation/run_rfc_rag_abc_preview.py"
    spec = importlib.util.spec_from_file_location("rfc_rag_abc_preview_v6", script)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    rebuilt = module.build_preview(ROOT, candidate_revision="v7")
    saved = json.loads((ROOT / "artifacts/layer1-handoff-20260923/rfc-rag-abc-preview-v6.json")
                       .read_text(encoding="utf8"))
    assert rebuilt == saved
    assert rebuilt["schema_version"] == "sylph-tr.rfc-rag-abc-preview/6.0"
    assert rebuilt["query_projection_version"] == "sylph-tr.layer1-query-plan/1.5"
    dpop = rebuilt["cases"]["rfc9449_fragment"]["arms"]
    assert all(not arm["omitted_fact_ids"] for arm in dpop.values())
    assert {"client_jti_generation_uniqueness", "client_dpop_authorization_scheme"} <= set(
        dpop["C"]["derived_question_fact_ids"])
    assert all("dpop_check_12b" not in arm["omitted_fact_ids"] for arm in dpop.values())
    assert rebuilt["model_calls"] == rebuilt["prover_calls"] == 0
    assert rebuilt["normal_generation_eligible"] is False


def test_v7_abc_preview_keeps_new_v8_totp_source_facts():
    script = ROOT / "tools/evaluation/run_rfc_rag_abc_preview.py"
    spec = importlib.util.spec_from_file_location("rfc_rag_abc_preview_v8", script)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    rebuilt = module.build_preview(ROOT, candidate_revision="v8")
    saved = json.loads((ROOT / "artifacts/layer1-handoff-20260923/rfc-rag-abc-preview-v7.json")
                       .read_text(encoding="utf8"))
    assert rebuilt == saved
    assert rebuilt["schema_version"] == "sylph-tr.rfc-rag-abc-preview/7.0"
    assert rebuilt["query_projection_version"] == "sylph-tr.layer1-query-plan/1.5"
    totp = rebuilt["cases"]["rfc6238_fragment"]["arms"]
    assert all(not arm["omitted_fact_ids"] for arm in totp.values())
    required = {"current_unix_time_requirement", "validation_delay_window_policy",
                "default_time_step_recommendation"}
    for arm in totp.values():
        query_text = " ".join(row["text"] for row in arm["query_preview"]["query_plan"]["queries"])
        assert all(f'"id":"{fact_id}"' in query_text for fact_id in required)
    assert rebuilt["model_calls"] == rebuilt["prover_calls"] == 0
    assert rebuilt["normal_generation_eligible"] is False


def test_v8_abc_preview_rejects_rehashed_candidate_with_wrong_parent_span(tmp_path):
    script = ROOT / "tools/evaluation/run_rfc_rag_abc_preview.py"
    spec = importlib.util.spec_from_file_location("rfc_rag_abc_preview_v8_parent", script)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    source = ROOT / "artifacts/layer1-handoff-20260923"
    destination = tmp_path / "artifacts/layer1-handoff-20260923"
    destination.mkdir(parents=True)
    shutil.copy2(source / "rfc-rag-development-catalog-v2.json", destination)
    shutil.copytree(source / "real-source-review-v8", destination / "real-source-review-v8")
    parent_source = ROOT / "artifacts/layer1-handoff-20260922/real-source-pilot"
    parent_destination = tmp_path / "artifacts/layer1-handoff-20260922/real-source-pilot"
    parent_destination.mkdir(parents=True)
    for name in ("rfc6238.txt", "rfc9449.txt"):
        shutil.copy2(parent_source / name, parent_destination / name)
    audit_path = destination / "real-source-review-v8/rfc6238_fragment-audit.json"
    audit = json.loads(audit_path.read_text(encoding="utf8"))
    audit["parent_spans"][-1]["start"] += 1
    audit_path.write_text(json.dumps(audit, ensure_ascii=False), encoding="utf8")
    with pytest.raises(ValueError, match="parent|source"):
        module.build_preview(tmp_path, candidate_revision="v8")


def test_v8_abc_preview_rejects_rehashed_proposal_draft_drift(tmp_path):
    script = ROOT / "tools/evaluation/run_rfc_rag_abc_preview.py"
    spec = importlib.util.spec_from_file_location("rfc_rag_abc_preview_v8_drift", script)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    source = ROOT / "artifacts/layer1-handoff-20260923"
    destination = tmp_path / "artifacts/layer1-handoff-20260923"
    destination.mkdir(parents=True)
    shutil.copy2(source / "rfc-rag-development-catalog-v2.json", destination)
    shutil.copytree(source / "real-source-review-v8", destination / "real-source-review-v8")
    parent_source = ROOT / "artifacts/layer1-handoff-20260922/real-source-pilot"
    parent_destination = tmp_path / "artifacts/layer1-handoff-20260922/real-source-pilot"
    parent_destination.mkdir(parents=True)
    for name in ("rfc6238.txt", "rfc9449.txt"):
        shutil.copy2(parent_source / name, parent_destination / name)
    proposal_path = destination / "real-source-review-v8/rfc6238_fragment-proposal.json"
    audit_path = destination / "real-source-review-v8/rfc6238_fragment-audit.json"
    proposal = json.loads(proposal_path.read_text(encoding="utf8"))
    proposal["sections"]["participants"]["text"] += " stale draft"
    proposal_path.write_text(json.dumps(proposal, ensure_ascii=False), encoding="utf8")
    audit = json.loads(audit_path.read_text(encoding="utf8"))
    audit["proposal_sha256"] = canonical_sha256(proposal)
    audit_path.write_text(json.dumps(audit, ensure_ascii=False), encoding="utf8")
    with pytest.raises(ValueError, match="proposal|draft"):
        module.build_preview(tmp_path, candidate_revision="v8")


def test_v9_abc_preview_preserves_source_relations_under_the_shared_budget():
    script = ROOT / "tools/evaluation/run_rfc_rag_abc_preview.py"
    spec = importlib.util.spec_from_file_location("rfc_rag_abc_preview_v9", script)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    rebuilt = module.build_preview(ROOT, candidate_revision="v9")
    saved = json.loads((ROOT / "artifacts/layer1-handoff-20260923/rfc-rag-abc-preview-v8.json")
                       .read_text(encoding="utf8"))
    assert rebuilt == saved
    assert rebuilt["query_projection_version"] == "sylph-tr.layer1-query-plan/1.6"
    for case in rebuilt["cases"].values():
        arms = case["arms"]
        assert all(not arm["omitted_fact_ids"] for arm in arms.values())
        assert not arms["B"]["omitted_relation_ids"]
        assert not arms["C"]["omitted_relation_ids"]
        assert [json.loads(row["text"])["relations"] for row in arms["B"]["query_preview"]["query_plan"]["queries"]] == [
            json.loads(row["text"])["relations"] for row in arms["C"]["query_preview"]["query_plan"]["queries"]]
    assert rebuilt["model_calls"] == rebuilt["prover_calls"] == 0
    assert rebuilt["normal_generation_eligible"] is False


def test_v10_abc_preview_uses_revised_trust_origin_and_verifier_relation():
    script = ROOT / "tools/evaluation/run_rfc_rag_abc_preview.py"
    spec = importlib.util.spec_from_file_location("rfc_rag_abc_preview_v10", script)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    rebuilt = module.build_preview(ROOT, candidate_revision="v10")
    saved = json.loads((ROOT / "artifacts/layer1-handoff-20260923/rfc-rag-abc-preview-v9.json")
                       .read_text(encoding="utf8"))
    assert rebuilt == saved
    assert rebuilt["schema_version"] == "sylph-tr.rfc-rag-abc-preview/9.0"
    assert rebuilt["query_projection_version"] == "sylph-tr.layer1-query-plan/1.6"
    assert rebuilt["model_gate_matrix_sha256"] == "8ed939a7a73014244bdae981bf2814b2cf856693fd6829d0426a405c81657843"
    for case in rebuilt["cases"].values():
        assert all(not arm["omitted_fact_ids"] for arm in case["arms"].values())
        assert not case["arms"]["B"]["omitted_relation_ids"]
        assert not case["arms"]["C"]["omitted_relation_ids"]
    totp = rebuilt["cases"]["rfc6238_fragment"]["arms"]
    for arm in ("B", "C"):
        relations = [relation for query in totp[arm]["query_preview"]["query_plan"]["queries"]
                     for relation in json.loads(query["text"])["relations"]]
        assert any(row["id"] == "rel_totp_requires_verifier_parameters" for row in relations)
    dpop = rebuilt["cases"]["rfc9449_fragment"]["arms"]
    for arm in ("B", "C"):
        facts = [fact for query in dpop[arm]["query_preview"]["query_plan"]["queries"]
                 for fact in json.loads(query["text"])["facts"]]
        proof = next(row for row in facts if row["id"] == "proof_public_key")
        assert proof["fields"]["acquisition"]["value"] == "network"
        assert proof["fields"]["trust_basis"]["status"] == "not_applicable"
    assert rebuilt["model_calls"] == rebuilt["prover_calls"] == 0
    assert rebuilt["runtime_admission_granted"] is False


def test_v11_abc_preview_binds_latest_source_and_gate_matrix_without_admission():
    script = ROOT / "tools/evaluation/run_rfc_rag_abc_preview.py"
    spec = importlib.util.spec_from_file_location("rfc_rag_abc_preview_v11", script)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    rebuilt = module.build_preview(ROOT, candidate_revision="v11")
    saved = json.loads((ROOT / "artifacts/layer1-handoff-20260923/rfc-rag-abc-preview-v10.json")
                       .read_text(encoding="utf8"))
    assert rebuilt == saved
    assert rebuilt["schema_version"] == "sylph-tr.rfc-rag-abc-preview/10.0"
    assert rebuilt["query_projection_version"] == "sylph-tr.layer1-query-plan/1.6"
    assert rebuilt["model_gate_matrix_sha256"] == module.build_matrix(
        ROOT, candidate_revision="v11")["matrix_sha256"]
    assert all(not arm["omitted_fact_ids"] for case in rebuilt["cases"].values()
               for arm in case["arms"].values())
    for case in rebuilt["cases"].values():
        arms = case["arms"]
        assert not arms["B"]["omitted_relation_ids"]
        assert not arms["C"]["omitted_relation_ids"]
        assert set(arms["B"]["selected_document_ids"]) == set(arms["C"]["selected_document_ids"])
    assert rebuilt["model_calls"] == rebuilt["prover_calls"] == 0
    assert rebuilt["normal_generation_eligible"] is False
    assert rebuilt["runtime_admission_granted"] is False


def test_v12_abc_preview_moves_received_key_into_interaction_query_without_admission():
    script = ROOT / "tools/evaluation/run_rfc_rag_abc_preview.py"
    spec = importlib.util.spec_from_file_location("rfc_rag_abc_preview_v12", script)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    preview = module.build_preview(ROOT, candidate_revision="v12")
    assert preview["schema_version"] == "sylph-tr.rfc-rag-abc-preview/11.0"
    assert preview["query_projection_version"] == "sylph-tr.layer1-query-plan/1.6"
    assert preview["model_gate_matrix_sha256"] == module.build_matrix(
        ROOT, candidate_revision="v12")["matrix_sha256"]
    readiness = json.loads((ROOT / "artifacts/layer1-handoff-20260923/rfc-task-readiness-v7.json")
                           .read_text(encoding="utf8"))
    assert preview["task_readiness_sha256"] == readiness["report_sha256"]
    source_report = json.loads((ROOT / "artifacts/layer1-handoff-20260923/rfc-v12-source-verification-v1.json")
                               .read_text(encoding="utf8"))
    assert preview["source_verification_sha256"] == source_report["report_sha256"]
    for case in preview["cases"].values():
        assert all(not arm["omitted_fact_ids"] for arm in case["arms"].values())
        assert case["arms"]["B"]["omitted_relation_ids"] == []
        assert case["arms"]["C"]["omitted_relation_ids"] == []
        assert set(case["arms"]["B"]["selected_document_ids"]) == set(
            case["arms"]["C"]["selected_document_ids"])
    arms = preview["cases"]["rfc9449_fragment"]["arms"]
    for strategy in ("B", "C"):
        queries = {row["id"]: json.loads(row["text"]) for row in
                   arms[strategy]["query_preview"]["query_plan"]["queries"]}
        assert any(row["id"] == "proof_public_key" for row in queries["interaction"]["facts"])
        assert not any(row["id"] == "proof_public_key" for row in queries["initial_trust"]["facts"])
    assert preview["model_calls"] == preview["prover_calls"] == 0
    assert preview["normal_generation_eligible"] is False
    assert preview["runtime_admission_granted"] is False
    assert preview == json.loads((ROOT / "artifacts/layer1-handoff-20260923/rfc-rag-abc-preview-v11.json")
                                 .read_text(encoding="utf8"))


def test_v12_compact_abc_preview_preserves_all_source_relations_in_a():
    script = ROOT / "tools/evaluation/run_rfc_rag_abc_preview.py"
    spec = importlib.util.spec_from_file_location("rfc_rag_abc_preview_v12_compact", script)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    preview = module.build_preview(ROOT, candidate_revision="v12", query_revision="1.7")
    assert preview["schema_version"] == "sylph-tr.rfc-rag-abc-preview/12.0"
    assert preview["query_projection_version"] == "sylph-tr.layer1-query-plan/1.7"
    previous = json.loads((ROOT / "artifacts/layer1-handoff-20260923/rfc-rag-abc-preview-v11.json")
                          .read_text(encoding="utf8"))
    assert preview["previous_preview_sha256"] == previous["preview_sha256"]
    for case in preview["cases"].values():
        for arm in case["arms"].values():
            assert arm["omitted_fact_ids"] == []
            assert arm["omitted_relation_ids"] == []
            assert arm["query_chars"] <= 24000
    dpop_a = preview["cases"]["rfc9449_fragment"]["arms"]["A"]
    assert len(dpop_a["query_preview"]["query_plan"]["queries"]) == 1
    assert {row["id"] for row in json.loads(dpop_a["query_preview"]["query_plan"]["queries"][0]["text"])["relations"]} == {
        "rel_ath_uses_submitted_token", "rel_nonce_replay_claim_requires_jti_tracking",
        "rel_signature_check_uses_proof_jwk", "rel_token_binding_uses_proof_jwk"}
    assert preview["model_calls"] == preview["prover_calls"] == 0
    assert preview["normal_generation_eligible"] is False
    assert preview == json.loads((ROOT / "artifacts/layer1-handoff-20260923/rfc-rag-abc-preview-v12.json")
                                 .read_text(encoding="utf8"))


def test_v12_clean_analysis_preview_preserves_queries_and_versions_ranking():
    script = ROOT / "tools/evaluation/run_rfc_rag_abc_preview.py"
    spec = importlib.util.spec_from_file_location("rfc_rag_abc_preview_v12_clean", script)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    preview = module.build_preview(ROOT, candidate_revision="v12", query_revision="1.7",
                                   query_analysis_revision="1.1")
    previous = json.loads((ROOT / "artifacts/layer1-handoff-20260923/rfc-rag-abc-preview-v12.json")
                          .read_text(encoding="utf8"))
    assert preview["schema_version"] == "sylph-tr.rfc-rag-abc-preview/13.0"
    assert preview["query_analysis_revision"] == "1.1"
    assert preview["previous_preview_sha256"] == previous["preview_sha256"]
    for identity, case in preview["cases"].items():
        for strategy, arm in case["arms"].items():
            prior = previous["cases"][identity]["arms"][strategy]
            assert arm["query_preview"] == prior["query_preview"]
            assert arm["query_chars"] == prior["query_chars"]
            assert arm["ranking_sha256"] != prior["ranking_sha256"]
            assert arm["omitted_fact_ids"] == arm["omitted_relation_ids"] == []
    assert preview["model_calls"] == preview["prover_calls"] == 0
    assert preview["runtime_admission_granted"] is False
    assert preview == json.loads((ROOT / "artifacts/layer1-handoff-20260923/rfc-rag-abc-preview-v13.json")
                                 .read_text(encoding="utf8"))


def test_v10_abc_preview_rejects_stale_model_gate_matrix(tmp_path):
    script = ROOT / "tools/evaluation/run_rfc_rag_abc_preview.py"
    spec = importlib.util.spec_from_file_location("rfc_rag_abc_preview_v10_stale", script)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    source = ROOT / "artifacts/layer1-handoff-20260923"
    destination = tmp_path / "artifacts/layer1-handoff-20260923"
    destination.mkdir(parents=True)
    shutil.copy2(source / "rfc-rag-development-catalog-v2.json", destination)
    shutil.copytree(source / "real-source-review-v10", destination / "real-source-review-v10")
    matrix = json.loads((source / "rfc-model-gate-matrix-v6.json").read_text(encoding="utf8"))
    matrix["matrix_sha256"] = "0" * 64
    (destination / "rfc-model-gate-matrix-v6.json").write_text(
        json.dumps(matrix, ensure_ascii=False), encoding="utf8")
    parent_source = ROOT / "artifacts/layer1-handoff-20260922/real-source-pilot"
    parent_destination = tmp_path / "artifacts/layer1-handoff-20260922/real-source-pilot"
    parent_destination.mkdir(parents=True)
    for name in ("rfc6238.txt", "rfc9449.txt"):
        shutil.copy2(parent_source / name, parent_destination / name)
    with pytest.raises(ValueError, match="matrix"):
        module.build_preview(tmp_path, candidate_revision="v10")


def test_empty_or_oversized_topic_anchors_are_rejected():
    row = deepcopy(catalog()["documents"][0])
    for anchors in ([], ["a" * 81]):
        row["knowledge"]["retrieval_anchors"] = anchors
        with pytest.raises(ValueError, match="anchors"):
            knowledge_eligibility(row, None, phase="initial",
                                  operator_ids=["verify_signature", "check_equality"])

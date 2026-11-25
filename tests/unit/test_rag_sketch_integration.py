"""Offline public fixtures: no research loaders, provider calls or historical stores."""
from copy import deepcopy
import hashlib
import json
import sys

import pytest

from sylph_tr.hashing import canonical_sha256
from sylph_tr.rag.governance import _verification
from sylph_tr.generation.semantic_action_rag import build_ranked_semantic_action_retrieval
from sylph_tr.generation.benchmark_rag_isolation import resolve_benchmark_rag_policy
from unit.test_semantic_action_plan import base_environment
from current_requirements import current_import_fixture


def snapshot():
    common = dict(family_id="public-challenge", source_ids=["test:public"],
                  forbidden_oracle_material_present=False, semantic_intent="signature transcript challenge",
                  proof_authority="none")
    rows = [{**common, "document_id": "mechanism", "pilot_id": "mechanism",
             "knowledge": dict(schema_version="sylph-tr.public-knowledge/1.0", kind="sketch_mechanism",
                 evidence_level="reference_only", proof_scope="none", allowed_uses=["generation", "repair"],
                 operator_ids=["sign", "verify_signature"], assumptions={"signature_theory": "signing"})},
            {**common, "document_id": "fragment", "pilot_id": "fragment",
             "knowledge": dict(schema_version="sylph-tr.public-knowledge/1.0", kind="modeling_fragment",
                 evidence_level="reference_only", proof_scope="none", allowed_uses=["generation", "repair"],
                 operator_ids=["verify_signature"], assumptions={"signature_theory": "signing"})}]
    manifest = dict(schema_version="sylph-tr.benchmark-rag-policy/1.0", policy_version="test",
        family_aliases={}, tasks={"test": {"target_family_ids": ["withheld-family"]}},
        documents=[dict(document_id=r["document_id"], kind="protocol_unit", family_ids=[r["family_id"]],
                        source_ids=r["source_ids"], content_sha256=canonical_sha256(r), derived_from=[]) for r in rows])
    return rows, manifest


def snapshot_with_repair_case():
    """New public unit advice, not a copy or reconstruction of a frozen pilot.

    Exercise all three usage classes without reading upstream reference models
    or claiming the historical pilot's provenance, hashes or measurements.
    """
    rows, manifest = snapshot()
    rows[0].update(document_id='public-fixture:signature-binding', pilot_id='public-fixture:signature-binding',
        family_id='public-unit-mechanism-family', source_ids=['test:public:mechanism'])
    rows[1].update(document_id='public-fixture:ordinary-signing-fragment', pilot_id='public-fixture:ordinary-signing-fragment')
    repair = deepcopy(rows[1])
    repair.update(document_id='public-fixture:verification-input-repair', pilot_id='public-fixture:verification-input-repair',
        semantic_intent='Repair signature verification input with the declared registered verification key and transcript.')
    repair['knowledge'].update(kind='repair_case', allowed_uses=['repair'],
        operator_ids=['verify_signature'],
        preconditions=['Preserve the host requirement and required transcript; use the registered verification key.'])
    rows.append(repair)
    manifest['policy_version'] = 'public-unit-advice-fixture-v2'
    manifest['documents'] = [dict(document_id=row['document_id'],
        kind='repair_case' if row is repair else 'protocol_unit', family_ids=[row['family_id']],
        source_ids=row['source_ids'], content_sha256=canonical_sha256(row),
        derived_from=[rows[1]['document_id']] if row is repair else []) for row in rows]
    return rows, manifest


def retrieve(query, rows=None, manifest=None, **kwargs):
    if rows is None:
        rows, manifest = snapshot()
    return build_ranked_semantic_action_retrieval(natural_language=query, trusted_catalog=rows,
        benchmark_policy=resolve_benchmark_rag_policy("test", host_manifest=manifest), **kwargs)


def test_plain_proof_attachment_cannot_promote_legacy_record(tmp_path):
    (tmp_path / "proof.txt").write_text("not a proof", encoding="utf-8")
    record = {"validation": {"proof_artifact": "proof.txt", "upstream_outcome": "mixed_verified_and_falsified"}}
    assert _verification(record, tmp_path)[0] != "locally_verified"


def test_template_report_and_self_reported_binary_hash_cannot_certify(tmp_path):
    from sylph_tr.rag.governance import SourceRegistry, governed_template
    folder = tmp_path / "knowledge_base/security_property_templates"
    folder.mkdir(parents=True)
    (folder / "validation_results.jsonl").write_text("not authenticated evidence", encoding="utf-8")
    registry_path = tmp_path / "sources.json"
    registry_path.write_text(json.dumps({"sources": [], "captured_at": "test"}), encoding="utf-8")
    result = governed_template({"template_id": "test", "validation": {"status": "verified_pair", "tamarin_binary_sha256": "a" * 64}},
                               tmp_path, SourceRegistry(registry_path))
    assert result["verification_status"] != "locally_verified"
    assert result["trust_tier"] != "T1_locally_verified"


def test_rag_off_reports_no_retrieved_hits_not_just_an_empty_prompt():
    from sylph_tr.generation.retrieval_search import prepare_retrieval_search_context
    context = prepare_retrieval_search_context(natural_language="sign verify_signature", candidate_id="test",
        phase="initial", rag_enabled=False, atomic_only=True)
    assert context["retrieval"]["retrieved_atomic_operators"] == []
    assert context["ranking"]["selection_status"] == "disabled"


def test_signature_goal_extraction_does_not_receive_design_guidance(tmp_path, monkeypatch):
    import io
    import threading
    from sylph_tr.benchmark import server as api
    from unit.test_signature_goal_search import signature_goal
    from integration.test_retrieval_search_server import runtime as runtime_fixture
    fixture = runtime_fixture.__wrapped__(tmp_path, monkeypatch)
    runtime = next(fixture)
    requests, goal = [], signature_goal()
    def transport(request, **_):
        requests.append(json.loads(request.data))
        return io.BytesIO(json.dumps({"choices": [{"message": {"content": json.dumps(goal)}, "finish_reason": "stop"}]}).encode())
    try:
        rows, manifest = snapshot()
        manifest["tasks"] = {"ordinary": {"target_family_ids": [], "usage": "ordinary"}}
        runtime.public_rag_manifest, runtime.trusted_public_rag_catalog = manifest, rows
        monkeypatch.setattr(api, "urlopen", transport)
        monkeypatch.setattr(api, "run_semantic_action_pipeline", lambda **_: dict(status="semantic_fidelity_required", accepted=False,
            semantic_fidelity_passed=False, executability_proved=False, security_goal_proved=False, proofs=[]))
        job = runtime.start_semantic_action_workflow(dict(natural_language="Applicant authenticates to Authority with registered signatures and a fresh challenge.",
            protocol_id=goal["protocol_id"], signature_goal_mode=True, executable_operator_mode=True, provider="deepseek", text_rag_enabled=True))
        runtime._execute_semantic_action_workflow(job.workflow_id, threading.Event())
        done = runtime.get_generation_workflow(job.workflow_id)
        assert len(requests) == 1, (done.error, done.result)
        actual = json.dumps(requests[0]["messages"])
        for forbidden in ("reference_only", "retrieved_cross_family_semantics", "atomic_guidance", "sketch_mechanism", "modeling_fragment"):
            assert forbidden not in actual
        assert done.public_dict()["accepted"] is False
    finally:
        fixture.close()


def test_irrelevant_query_does_not_fill_any_collection():
    out = retrieve("bananas orchestra gardening")
    assert all(not out["retrieval"][k] for k in
               ("retrieved_units", "retrieved_executable_operators", "retrieved_atomic_operators"))
    assert out["ranking"]["selection_status"] == "no_relevant_evidence"


def test_catalog_size_is_not_a_stale_seventeen_limit():
    out = retrieve("verify_signature", max_atomic_operators=18)
    assert "verify_signature" in out["retrieval"]["retrieved_atomic_operator_ids"]
    assert len(out["retrieval"]["retrieved_atomic_operator_ids"]) < 18


def test_revealing_signature_reference_is_not_mixed_into_normal_signing():
    rows, manifest = snapshot()
    rows[1]["knowledge"]["assumptions"]["signature_theory"] = "revealing-signing"
    manifest["documents"][1]["content_sha256"] = canonical_sha256(rows[1])
    out = retrieve("signature transcript", rows, manifest, requirement_environment=base_environment())
    assert [r["document_id"] for r in out["retrieval"]["retrieved_units"]] == ["mechanism"]


def test_explanation_only_fragment_never_becomes_generation_advice():
    rows, manifest = snapshot()
    rows[1]["knowledge"]["allowed_uses"] = ["explanation"]
    manifest["documents"][1]["content_sha256"] = canonical_sha256(rows[1])
    assert [r["document_id"] for r in retrieve("signature", rows, manifest)["retrieval"]["retrieved_units"]] == ["mechanism"]


@pytest.mark.parametrize("status", ["verified", "timeout", "unknown", "tool_error", "falsified"])
def test_local_label_uses_authenticated_queue_not_an_attachment(tmp_path, monkeypatch, status):
    from sylph_tr.verification.resumable_proofs import ResumableProofQueue, ResumableProofConfig
    from unit.test_resumable_proofs import _result, PROPERTIES
    monkeypatch.setattr("sylph_tr.verification.resumable_proofs.collect_proof_toolchain_fingerprint",
        lambda _: {"verified_identity": True, "runtime": {"tamarin_version": "1.12.0", "maude_version": "3.2.1"}})
    monkeypatch.setattr("sylph_tr.verification.resumable_proofs.run_proof",
        lambda p, l, q, c: _result(l, q, status, p, c))
    queue = ResumableProofQueue(ResumableProofConfig(tamarin=sys.executable, store_dir=tmp_path / "store"))
    source = "theory Public begin end"
    queue.create_or_load(run_id="public", model_source=source, properties=PROPERTIES)
    queue.resume("public")
    (tmp_path / "model.spthy").write_text(source, encoding="utf-8")
    record = {"source_path": "model.spthy", "source_sha256": hashlib.sha256(source.encode()).hexdigest(),
              "validation": {"proof_artifact": "store/jobs/public/queue.json", "proof_properties": PROPERTIES}}
    result = _verification(record, tmp_path, proof_queue=queue)
    assert (result[0] == "locally_verified") is (status == "verified")
    if status == "verified":
        for properties in ([], PROPERTIES[:1], [{**p, "tamarin_lemma": "wrong"} for p in PROPERTIES]):
            different = deepcopy(record)
            different["validation"]["proof_properties"] = properties
            assert _verification(different, tmp_path, proof_queue=queue)[0] != "locally_verified"
        evidence_path = tmp_path / record["validation"]["proof_artifact"]
        original = evidence_path.read_text(encoding="utf-8")
        for field, value in (("return_code", 2), ("status", "tool_error"), ("stdout", "wrong (all-traces): verified (1 steps)")):
            corrupted = json.loads(original)
            corrupted["lemmas"][0]["result"][field] = value
            corrupted["queue_sha256"] = canonical_sha256({k: v for k, v in corrupted.items() if k not in {"queue_sha256", "queue_authentication"}})
            evidence_path.write_text(json.dumps(corrupted), encoding="utf-8")
            assert _verification(record, tmp_path, proof_queue=queue)[0] != "locally_verified"
        evidence_path.write_text(original, encoding="utf-8")
    (tmp_path / "model.spthy").write_text(source + "\n", encoding="utf-8")
    assert _verification(record, tmp_path, proof_queue=queue)[0] != "locally_verified"


def test_ordinary_public_policy_is_not_a_benchmark_policy():
    from sylph_tr.generation.benchmark_rag_isolation import resolve_public_rag_policy
    rows, manifest = snapshot()
    manifest["tasks"] = {"ordinary": {"target_family_ids": [], "usage": "ordinary"}}
    policy = resolve_public_rag_policy(host_manifest=manifest)
    out = build_ranked_semantic_action_retrieval(natural_language="signature", trusted_catalog=rows, benchmark_policy=policy)
    assert len(out["retrieval"]["retrieved_units"]) == 2
    with pytest.raises(ValueError):
        resolve_benchmark_rag_policy("ordinary", host_manifest=manifest)


def test_ordinary_runtime_uses_explicit_host_snapshot_for_every_phase(tmp_path, monkeypatch):
    from integration.test_retrieval_search_server import runtime as runtime_fixture
    fixture = runtime_fixture.__wrapped__(tmp_path, monkeypatch)
    runtime = next(fixture)
    try:
        rows, manifest = snapshot()
        manifest["tasks"] = {"ordinary": {"target_family_ids": [], "usage": "ordinary"}}
        runtime.public_rag_manifest = manifest
        runtime.trusted_public_rag_catalog = rows
        source = 'Authenticate Alice to Bob with a signature transcript challenge.'
        environment = current_import_fixture(base_environment(), source)
        job = runtime.start_semantic_action_workflow({"natural_language": source,
            "requirement_environment": environment, "provider": "deepseek", "text_rag_enabled": True,
            "executable_operator_mode": False})
        for phase in ("initial", "retry", "repair"):
            packet = runtime._build_workflow_retrieval(job, phase=phase, natural_language=job.natural_language,
                requirement_environment=environment)
            assert {r["document_id"] for r in packet["retrieved_units"]} == {"mechanism", "fragment"}
            assert packet["isolation_audit"]["task_id"] == "ordinary"
    finally:
        fixture.close()


def test_historical_governance_hit_does_not_present_unchecked_local_label():
    from sylph_tr.rag.governance import KnowledgeGovernanceIndex
    index = object.__new__(KnowledgeGovernanceIndex)
    row = dict(document_id="model:x", semantic_fingerprint="x", source_path="x", source_revision="r",
               license="MIT", license_verified=True, protocol_family="p", trust_tier="T1",
               verification_status="locally_verified", verification_report_sha256="a" * 64,
               allowed_capabilities=["generation"])
    index.by_id, index.by_source = {"model:x": row}, {"x": row}
    result = index.govern_hit({"source_path": "x"})
    assert result["governance"]["verification_status"] == "needs_revalidation"
    assert result["governance"]["historical_verification_status"] == "locally_verified"
    assert row["verification_status"] == "locally_verified"


@pytest.mark.parametrize("assumptions,reason", [
    ({"key_kind": "signing_private", "role_id": "Bob"}, "key_ownership_or_trust_conflict"),
    ({"key_kind": "verification_public", "trust_source": "untrusted"}, "key_ownership_or_trust_conflict"),
    ({"state_id": "PendingChallenge", "persistent": True}, "state_lifecycle_conflict"),
])
def test_explicit_public_assumption_conflicts_are_filtered_before_ranking(assumptions, reason):
    rows, manifest = snapshot()
    rows[1]["knowledge"]["assumptions"] = assumptions
    manifest["documents"][1]["content_sha256"] = canonical_sha256(rows[1])
    out = retrieve("signature", rows, manifest, requirement_environment=base_environment())
    assert "fragment" not in out["ranking"]["collections"]["units"]["ordered_ids"]
    assert out["ranking"]["compatibility"]["fragment"]["reason"] == reason


def test_unresolved_assumptions_remain_explicitly_conditional():
    out = retrieve("signature")
    assert out["ranking"]["compatibility"]["fragment"]["status"] == "conditional"
    assert out["ranking"]["compatibility"]["fragment"]["pending"] == ["signature_theory", "legacy_reference_without_current_binding"]
    assert out["ranking"]["compatibility"]["fragment"]["permitted_advice"] == "explanation_only"


def test_target_alias_and_derived_fragment_never_reach_ranking():
    rows, manifest = snapshot()
    manifest["family_aliases"] = {"public-challenge": "withheld-family"}
    rows[1]["family_id"] = "renamed-family"
    manifest["documents"][1].update(family_ids=["renamed-family"], derived_from=["mechanism"], content_sha256=canonical_sha256(rows[1]))
    out = retrieve("signature", rows, manifest)
    assert out["ranking"]["collections"]["units"]["candidate_count"] == 0
    assert out["retrieval"]["isolation_audit"]["blocked_document_ids"] == ["fragment", "mechanism"]


@pytest.mark.parametrize("enabled", [True, False])
@pytest.mark.parametrize("with_repair_case", [False, True])
def test_blended_generation_and_repair_arrive_at_actual_provider_boundary(tmp_path, monkeypatch, enabled, with_repair_case):
    import io
    import threading
    from sylph_tr.benchmark import server as api
    from sylph_tr.generation.semantic_action_plan import compile_semantic_action_plan, SemanticActionError
    from integration.test_retrieval_search_server import runtime as runtime_fixture
    from unit.test_sketch_guidance import public_fixture
    fixture = runtime_fixture.__wrapped__(tmp_path, monkeypatch)
    runtime = next(fixture)
    environment, correct = public_fixture()
    source = 'Authenticate Alice to Bob with a signature transcript challenge.'
    environment = current_import_fixture(environment, source)
    bad = deepcopy(correct)
    failed = next(s for s in bad["steps"] if any(o["kind"] == "sign_registered" for o in s["operations"]))
    next(o for o in failed["operations"] if o["kind"] == "sign_registered")["key_ref"] = next(k["id"] for k in environment["keys"] if k["kind"] == "verification_public")
    correct_step = next(s for s in correct["steps"] if s["step_id"] == failed["step_id"])
    replies = [bad, dict(schema_version="sylph-tr.semantic-action-plan-patch/1.0", protocol_id=environment["protocol_id"],
                         step_id=failed["step_id"], operations=correct_step["operations"])]
    requests = []
    def transport(request, **_):
        requests.append(json.loads(request.data))
        return io.BytesIO(json.dumps({"choices": [{"message": {"content": json.dumps(replies.pop(0))}, "finish_reason": "stop"}]}).encode())
    def verify(**kwargs):
        try:
            compile_semantic_action_plan(kwargs["semantic_action_plan"], kwargs["requirement_environment"])
        except SemanticActionError as error:
            return dict(status="semantic_action_rejected", accepted=False, diagnostic=error.to_data())
        return dict(status="semantic_fidelity_required", accepted=False, semantic_fidelity_passed=False,
                    executability_proved=False, security_goal_proved=False, proofs=[])
    try:
        rows, manifest = snapshot_with_repair_case() if with_repair_case else snapshot()
        manifest["tasks"] = {"ordinary": {"target_family_ids": [], "usage": "ordinary"}}
        runtime.public_rag_manifest, runtime.trusted_public_rag_catalog = manifest, rows
        monkeypatch.setattr(api, "urlopen", transport)
        monkeypatch.setattr(api, "run_semantic_action_pipeline", verify)
        job = runtime.start_semantic_action_workflow(dict(natural_language=source,
            requirement_environment=environment, provider="deepseek", executable_operator_mode=False, text_rag_enabled=enabled))
        runtime._execute_semantic_action_workflow(job.workflow_id, threading.Event())
        done = runtime.get_generation_workflow(job.workflow_id)
        assert len(requests) == 2, (done.error, done.result)
        for request in requests:
            payload = json.loads(request["messages"][-1]["content"])
            delivered = payload["retrieved_cross_family_semantics"]
            expected = {"mechanism", "fragment"}
            if with_repair_case:
                expected = {"public-fixture:signature-binding", "public-fixture:ordinary-signing-fragment"}
                if payload["retrieval_search_binding"]["phase"] == "repair":
                    expected.add("public-fixture:verification-input-repair")
            assert {r["document_id"] for r in delivered} == (expected if enabled else set())
            audit = next(r for r in done.result["retrieval_search_audit"] if r.get("binding", {}).get("candidate_id") == payload["retrieval_search_binding"]["candidate_id"])
            assert delivered == audit["prompt_context"]["retrieved_cross_family_semantics"]
            assert canonical_sha256(audit["prompt_context"]) == payload["retrieval_search_binding"]["prompt_context_sha256"]
            assert "security_goals" not in payload["public_requirement_environment"]
            assert all(r["knowledge"]["evidence_level"] == "reference_only" for r in delivered)
        assert done.public_dict()["accepted"] is False
        path = tmp_path / "provider-boundary.json"
        path.write_text(json.dumps({"fixture_only": True, "real_llm_calls": 0, "requests": requests}, indent=2), encoding="utf-8")
        print("PROVIDER_SAMPLE=" + str(path))
    finally:
        fixture.close()

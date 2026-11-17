from __future__ import annotations

import json
import hashlib
import sqlite3
import subprocess
import sys
from pathlib import Path

import pytest

from sylph_tr.rag.property_templates import retrieve_property_templates
from sylph_tr.rag.governance import (
    KnowledgeGovernanceIndex, SourceRegistry, governed_template, is_benchmark_reference,
)


ROOT = Path(__file__).resolve().parents[2]
BUILDER = ROOT / "tools" / "rag" / "build_security_property_templates.py"
LIBRARY = ROOT / "knowledge_base" / "security_property_templates"
FAKE_RUN = "run-" + "1" * 32


def _build(library: Path) -> list[dict]:
    result = subprocess.run(
        [sys.executable, "-B", str(BUILDER), "--output", str(library)],
        cwd=ROOT,
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=30,
        check=False,
    )
    assert result.returncode == 0, result.stdout + result.stderr
    return [json.loads(line) for line in (library / "templates.jsonl").read_text(encoding="utf-8").splitlines()]


def test_builder_refuses_existing_generated_library_without_explicit_rebuild(tmp_path: Path) -> None:
    library = tmp_path / "existing"
    library.mkdir()
    manifest = library / "manifest.json"
    index = library / "property_templates.sqlite3"
    manifest.write_bytes(b"existing release manifest")
    index.write_bytes(b"existing index")

    result = subprocess.run(
        [sys.executable, "-B", str(BUILDER), "--output", str(library)],
        cwd=ROOT, capture_output=True, text=True, encoding="utf-8", errors="replace",
        timeout=30, check=False,
    )

    assert result.returncode != 0
    assert "--allow-in-place" in result.stderr
    assert manifest.read_bytes() == b"existing release manifest"
    assert index.read_bytes() == b"existing index"
    assert not (library / "fixtures").exists()


def test_builder_refuses_modified_existing_fixture_before_writing(tmp_path: Path) -> None:
    library = tmp_path / "existing"
    fixture = library / "fixtures" / "A_SECRECY_EVENT" / "positive.spthy"
    fixture.parent.mkdir(parents=True)
    fixture.write_bytes(b"user-edited fixture")

    result = subprocess.run(
        [sys.executable, "-B", str(BUILDER), "--output", str(library)],
        cwd=ROOT, capture_output=True, text=True, encoding="utf-8", errors="replace",
        timeout=30, check=False,
    )

    assert result.returncode != 0
    assert "--allow-in-place" in result.stderr
    assert fixture.read_bytes() == b"user-edited fixture"
    assert not (library / "manifest.json").exists()


def test_old_pair_passed_without_fixture_and_tool_hashes_stays_pending(tmp_path: Path) -> None:
    (tmp_path / "validation_results.jsonl").write_text(
        json.dumps({"template_id": "A_SECRECY_EVENT", "pair_passed": True}) + "\n",
        encoding="utf-8",
    )

    templates = _build(tmp_path)

    secrecy = next(row for row in templates if row["template_id"] == "A_SECRECY_EVENT")
    assert secrecy["validation"]["status"] == "pending"
    report = (tmp_path / "VALIDATION_REPORT.md").read_text(encoding="utf-8")
    assert "当前 20/20 fixture 均满足预期" not in report


def _synthetic_direct_job(*, model: str, name: str, expected: str,
                          tamarin_sha: str, maude_sha: str) -> dict:
    """A parser-valid synthetic receipt, never an actual proof result."""
    source_sha = hashlib.sha256(model.encode("utf-8")).hexdigest()
    lemma = "template_secrecy_event"
    return {
        "schema_version": "sylph-tr.template-local-proof-job/1.0",
        "evidence_origin": "direct_local_proof",
        "source_sha256": source_sha,
        "state": "succeeded",
        "summary": {"metadata": {"toolchain": {
            "tamarin_version_full": "tamarin-prover 1.12.0",
            "tamarin_binary_sha256": tamarin_sha,
            "maude_binary_sha256": maude_sha,
            "maude_version": "3.2",
            "fingerprint": {"verified_identity": True, "runtime": {
                "tamarin_binary_sha256": tamarin_sha,
                "maude_binary_sha256": maude_sha,
            }},
        }}},
        "results": [{"stages": [
            {"name": "syntax_wellformed", "return_code": 0,
             "stdout": "summary of summaries: wellformed", "stderr": "",
             "output_truncated": False,
             "details": {"syntax_ok": True, "wellformed_ok": True,
                         "source_sha256": source_sha}},
            {"name": "targeted_template_proof", "return_code": 0,
             "stdout": f"summary of summaries:\n  {lemma} (all-traces): {expected} (2 steps)",
             "stderr": "", "output_truncated": False,
             "command": ["tamarin", name, f"--prove={lemma}"],
             "details": {"source_sha256": source_sha, "obligations": [{
                 "lemma": lemma, "trace_quantifier": "all-traces",
                 "observed": expected, "return_code": 0,
             }]}},
        ]}],
    }


def _write_bound_evidence(library: Path, *, metadata_only: bool = False) -> dict:
    template_id = "A_SECRECY_EVENT"
    tamarin_sha = "a" * 64
    maude_sha = "b" * 64
    fixtures = {}
    for polarity, expected, fixture_sha in (
        ("positive", "verified", "08750a452e1ec6a5448e8ed05030f2f2a83cdb90e6a6dd7ef16ca61c613d2905"),
        ("negative", "falsified", "511ae309045bf6dce2c244928f94c96c493273e62f10ed4ab87b12caa4ac7202"),
    ):
        relative = f"fixtures/{template_id}/{polarity}.spthy"
        assert hashlib.sha256((LIBRARY / relative).read_bytes()).hexdigest() == fixture_sha
        raw = _synthetic_direct_job(
            model=(LIBRARY / relative).read_text(encoding="utf-8"),
            name=f"{polarity}.spthy", expected=expected,
            tamarin_sha=tamarin_sha, maude_sha=maude_sha,
        )
        if metadata_only:
            raw.pop("schema_version")
            raw.pop("evidence_origin")
            raw["results"] = [{"stages": [{"details": {
                "syntax_ok": True, "wellformed_ok": True,
                "obligations": [{"lemma": "template_secrecy_event", "observed": expected}],
            }}]}]
        raw_path = library / "validation_raw" / FAKE_RUN / template_id / f"{polarity}.json"
        raw_path.parent.mkdir(parents=True, exist_ok=True)
        raw_path.write_text(json.dumps(raw, indent=2), encoding="utf-8")
        fixtures[polarity] = {
            "path": relative,
            "lemma_name": "template_secrecy_event",
            "expected": expected,
            "observed": expected,
            "syntax_ok": True,
            "wellformed_ok": True,
            "matched": True,
            "fixture_sha256": fixture_sha,
            "raw_job_sha256": hashlib.sha256(raw_path.read_bytes()).hexdigest(),
            "raw_job_path": raw_path.relative_to(library).as_posix(),
        }
    record = {
        "template_id": template_id,
        "pair_passed": True,
        "tamarin_binary_sha256": tamarin_sha,
        "maude_binary_sha256": maude_sha,
        "fixtures": fixtures,
    }
    return record


def test_metadata_only_raw_jobs_cannot_claim_current_proof(tmp_path: Path) -> None:
    record = _write_bound_evidence(tmp_path, metadata_only=True)
    (tmp_path / "validation_results.jsonl").write_text(json.dumps(record) + "\n", encoding="utf-8")

    templates = _build(tmp_path)

    secrecy = next(row for row in templates if row["template_id"] == "A_SECRECY_EVENT")
    assert secrecy["validation"]["status"] == "pending"


def test_direct_template_receipt_rejects_claim_contradicted_by_raw_tamarin_output(tmp_path: Path) -> None:
    record = _write_bound_evidence(tmp_path)
    for polarity, reported in (("positive", "verified"), ("negative", "verified")):
        raw_path = tmp_path / record["fixtures"][polarity]["raw_job_path"]
        job = json.loads(raw_path.read_text(encoding="utf-8"))
        job["schema_version"] = "sylph-tr.template-local-proof-job/1.0"
        job["evidence_origin"] = "direct_local_proof"
        job["source_sha256"] = record["fixtures"][polarity]["fixture_sha256"]
        job["summary"]["metadata"]["toolchain"]["fingerprint"] = {
            "verified_identity": True, "runtime": {
                "tamarin_binary_sha256": "a" * 64, "maude_binary_sha256": "b" * 64,
            },
        }
        job["results"][0]["stages"] = [
            {"name": "syntax_wellformed", "return_code": 0, "stdout": "summary of summaries: wellformed",
             "stderr": "", "output_truncated": False,
             "details": {"syntax_ok": True, "wellformed_ok": True,
                         "source_sha256": job["source_sha256"]}},
            {"name": "targeted_template_proof", "return_code": 0,
             "stdout": f"summary of summaries:\n  template_secrecy_event (all-traces): {reported} (2 steps)",
             "stderr": "", "output_truncated": False,
             "command": ["tamarin", f"{polarity}.spthy", "--prove=template_secrecy_event"],
             "details": {"source_sha256": job["source_sha256"], "obligations": [
                 {"lemma": "template_secrecy_event", "trace_quantifier": "all-traces",
                  "observed": record["fixtures"][polarity]["expected"], "return_code": 0}
             ]}},
        ]
        raw_path.write_text(json.dumps(job), encoding="utf-8")
        record["fixtures"][polarity]["raw_job_sha256"] = hashlib.sha256(raw_path.read_bytes()).hexdigest()
    (tmp_path / "validation_results.jsonl").write_text(json.dumps(record) + "\n", encoding="utf-8")

    templates = _build(tmp_path)
    secrecy = next(row for row in templates if row["template_id"] == "A_SECRECY_EVENT")
    assert secrecy["validation"]["status"] == "pending"


def test_bound_pair_is_accepted_only_for_current_fixture_and_raw_jobs(tmp_path: Path) -> None:
    record = _write_bound_evidence(tmp_path)
    (tmp_path / "validation_results.jsonl").write_text(json.dumps(record) + "\n", encoding="utf-8")

    templates = _build(tmp_path)

    secrecy = next(row for row in templates if row["template_id"] == "A_SECRECY_EVENT")
    assert secrecy["validation"]["status"] == "verified_pair"


def test_governance_labels_only_the_current_bound_fixture_pair(tmp_path: Path) -> None:
    repository = tmp_path / "repository"
    library = repository / "knowledge_base/security_property_templates"
    library.mkdir(parents=True)
    record = _write_bound_evidence(library)
    (library / "validation_results.jsonl").write_text(json.dumps(record) + "\n", encoding="utf-8")
    template = next(row for row in _build(library) if row["template_id"] == record["template_id"])
    registry_path = repository / "knowledge_base/source_registry.json"
    registry_path.write_text(json.dumps({"captured_at": "2026-09-30", "sources": []}), encoding="utf-8")
    registry = SourceRegistry(registry_path)

    verified = governed_template(template, repository, registry)
    assert verified["verification_status"] == "fixture_pair_verified"
    assert verified["verification_report_sha256"] == hashlib.sha256(
        (library / "validation_results.jsonl").read_bytes()
    ).hexdigest()
    assert verified["trust_tier"] == "T2_verified_fixture_pair"
    assert "generation" not in verified["allowed_capabilities"]  # source rights remain independent

    raw_path = library / record["fixtures"]["positive"]["raw_job_path"]
    raw_path.write_text("{}", encoding="utf-8")
    stale = governed_template(template, repository, registry)
    assert stale["verification_status"] == "needs_revalidation"
    assert stale["trust_tier"] != "T2_verified_fixture_pair"


def test_governance_loader_rechecks_bound_template_proof_files(tmp_path: Path) -> None:
    repository = tmp_path / "repository"
    library = repository / "knowledge_base/security_property_templates"
    library.mkdir(parents=True)
    record = _write_bound_evidence(library)
    (library / "validation_results.jsonl").write_text(json.dumps(record) + "\n", encoding="utf-8")
    template = next(row for row in _build(library) if row["template_id"] == record["template_id"])
    registry_path = repository / "knowledge_base/source_registry.json"
    primary = next(row for row in template["sources"] if not is_benchmark_reference(row["url"], row["kind"]))
    registry_path.write_text(json.dumps({"captured_at": "2026-09-30", "sources": [{
        "local_path": "knowledge_base/security_property_templates",
        "url": primary["url"], "license": primary["license"], "revision": "pinned-fixture-test",
    }]}), encoding="utf-8")
    document = governed_template(template, repository, SourceRegistry(registry_path))
    assert "generation" in document["allowed_capabilities"]
    governance_root = repository / "knowledge_base/governance"
    governance_root.mkdir()
    documents_path = governance_root / "documents.jsonl"
    documents_path.write_text(json.dumps(document) + "\n", encoding="utf-8")
    (governance_root / "manifest.json").write_text(json.dumps({
        "documents_sha256": hashlib.sha256(documents_path.read_bytes()).hexdigest(),
        "corpus_hash": "a" * 64,
    }), encoding="utf-8")
    index = KnowledgeGovernanceIndex(governance_root)
    assert index.by_id[document["document_id"]][
        "verification_status"
    ] == "fixture_pair_verified"
    hit = index.govern_hit({"template_id": record["template_id"]})
    assert hit is not None
    assert hit["governance"]["verification_status"] == "fixture_pair_verified"
    assert "no target-protocol" in hit["governance"]["verification_scope"]

    raw_path = library / record["fixtures"]["negative"]["raw_job_path"]
    raw_path.write_text("{}", encoding="utf-8")
    with pytest.raises(ValueError, match="template proof evidence"):
        index.govern_hit({"template_id": record["template_id"]})
    with pytest.raises(ValueError, match="template proof evidence"):
        KnowledgeGovernanceIndex(governance_root)


def test_default_retrieval_rechecks_bound_raw_proof_after_build(tmp_path: Path) -> None:
    record = _write_bound_evidence(tmp_path)
    (tmp_path / "validation_results.jsonl").write_text(json.dumps(record) + "\n", encoding="utf-8")
    _build(tmp_path)
    index = tmp_path / "property_templates.sqlite3"
    assert any(
        row["template_id"] == "A_SECRECY_EVENT"
        for row in retrieve_property_templates(index, "secrecy event", top_k=10)
    )

    raw = tmp_path / record["fixtures"]["positive"]["raw_job_path"]
    raw.write_text("{}", encoding="utf-8")
    with pytest.raises(ValueError, match="proof evidence"):
        retrieve_property_templates(index, "secrecy event", top_k=10)


def test_template_context_tells_model_fixture_proof_is_not_target_proof() -> None:
    from sylph_tr.rag.hybrid import _template_context

    template = {
        "template_id": "A_SECRECY_EVENT",
        "name_en": "Event-based secrecy",
        "name_zh": "事件触发机密性",
        "intent": "Test event secrecy",
        "formula_shape": "lemma example: ...",
        "required_actions": [],
        "parameter_contract": "Bind the secret parameter consistently",
        "generation_checklist": ["Run Tamarin on the instantiated protocol"],
        "anti_patterns": ["Do not infer protocol proof from a template"],
        "family": "A",
        "property_type": "secrecy",
        "fixtures": {"positive": {"path": "fixtures/A_SECRECY_EVENT/positive.spthy"}},
        "validation": {"status": "verified_pair"},
    }

    context = _template_context(template)

    assert context["verification_scope"] == "fixed_template_fixture_pair_only"
    assert "fixture pair" in context["text"]
    assert "does not prove the target protocol" in context["text"]


def test_default_retrieval_rejects_modified_index_metadata(tmp_path: Path) -> None:
    record = _write_bound_evidence(tmp_path)
    (tmp_path / "validation_results.jsonl").write_text(json.dumps(record) + "\n", encoding="utf-8")
    _build(tmp_path)
    index = tmp_path / "property_templates.sqlite3"
    with sqlite3.connect(index) as connection:
        row = connection.execute(
            "SELECT metadata_json FROM templates WHERE template_id='A_SECRECY_EVENT'"
        ).fetchone()
        metadata = json.loads(row[0])
        metadata["formula_shape"] += " attacker-controlled exception"
        connection.execute(
            "UPDATE templates SET metadata_json=? WHERE template_id='A_SECRECY_EVENT'",
            (json.dumps(metadata),),
        )
    with pytest.raises(ValueError, match="template index"):
        retrieve_property_templates(index, "secrecy event", top_k=10)


def test_default_retrieval_rejects_modified_template_catalog(tmp_path: Path) -> None:
    record = _write_bound_evidence(tmp_path)
    (tmp_path / "validation_results.jsonl").write_text(json.dumps(record) + "\n", encoding="utf-8")
    _build(tmp_path)
    catalog = tmp_path / "templates.jsonl"
    catalog.write_bytes(catalog.read_bytes() + b"\n")
    with pytest.raises(ValueError, match="template catalog"):
        retrieve_property_templates(tmp_path / "property_templates.sqlite3", "secrecy event", top_k=10)


def test_template_build_preserves_exact_proven_fixture_bytes(tmp_path: Path) -> None:
    record = _write_bound_evidence(tmp_path)
    (tmp_path / "validation_results.jsonl").write_text(json.dumps(record) + "\n", encoding="utf-8")

    _build(tmp_path)

    for polarity in ("positive", "negative"):
        fixture = record["fixtures"][polarity]
        actual = (tmp_path / fixture["path"]).read_bytes()
        assert hashlib.sha256(actual).hexdigest() == fixture["fixture_sha256"]
        assert actual == (LIBRARY / fixture["path"]).read_bytes()


def test_changed_fixture_digest_rejects_old_proof(tmp_path: Path) -> None:
    record = _write_bound_evidence(tmp_path)
    record["fixtures"]["positive"]["fixture_sha256"] = "0" * 64
    (tmp_path / "validation_results.jsonl").write_text(json.dumps(record) + "\n", encoding="utf-8")

    templates = _build(tmp_path)

    secrecy = next(row for row in templates if row["template_id"] == "A_SECRECY_EVENT")
    assert secrecy["validation"]["status"] == "pending"


def test_changed_raw_job_rejects_old_proof(tmp_path: Path) -> None:
    record = _write_bound_evidence(tmp_path)
    (tmp_path / "validation_raw" / FAKE_RUN / "A_SECRECY_EVENT" / "positive.json").write_text(
        "{}", encoding="utf-8"
    )
    (tmp_path / "validation_results.jsonl").write_text(json.dumps(record) + "\n", encoding="utf-8")

    templates = _build(tmp_path)

    secrecy = next(row for row in templates if row["template_id"] == "A_SECRECY_EVENT")
    assert secrecy["validation"]["status"] == "pending"


def test_malformed_raw_job_fails_closed_without_stopping_build(tmp_path: Path) -> None:
    record = _write_bound_evidence(tmp_path)
    raw_path = tmp_path / "validation_raw" / FAKE_RUN / "A_SECRECY_EVENT" / "positive.json"
    job = json.loads(raw_path.read_text(encoding="utf-8"))
    job["summary"]["metadata"]["toolchain"] = "invalid"
    raw_path.write_text(json.dumps(job), encoding="utf-8")
    record["fixtures"]["positive"]["raw_job_sha256"] = hashlib.sha256(raw_path.read_bytes()).hexdigest()
    (tmp_path / "validation_results.jsonl").write_text(json.dumps(record) + "\n", encoding="utf-8")

    templates = _build(tmp_path)

    secrecy = next(row for row in templates if row["template_id"] == "A_SECRECY_EVENT")
    assert secrecy["validation"]["status"] == "pending"


def test_validator_binds_submitted_fixture_and_raw_proof_to_toolchain(
    tmp_path: Path, monkeypatch
) -> None:
    from tools.rag import validate_security_property_templates as validator

    selected = next(
        json.loads(line)
        for line in (LIBRARY / "templates.jsonl").read_text(encoding="utf-8").splitlines()
        if json.loads(line)["template_id"] == "A_SECRECY_EVENT"
    )
    (tmp_path / "templates.jsonl").write_text(json.dumps(selected) + "\n", encoding="utf-8")
    for polarity in ("positive", "negative"):
        source = LIBRARY / selected["fixtures"][polarity]["path"]
        destination = tmp_path / selected["fixtures"][polarity]["path"]
        destination.parent.mkdir(parents=True, exist_ok=True)
        destination.write_bytes(source.read_bytes())
    previous_validation = b"historical proof records\n"
    (tmp_path / "validation_results.jsonl").write_bytes(previous_validation)

    def fake_http(_base_url: str, path: str, **_kwargs):
        assert path == "/api/health"
        return {"checks": {"tamarin": {"ok": True, "version": "tamarin-prover 1.12.0"}}}

    def fake_check(_base_url: str, name: str, _model: str, _timeout: int):
        expected = "verified" if name == "positive.spthy" else "falsified"
        return _synthetic_direct_job(
            model=_model, name=name, expected=expected,
            tamarin_sha="a" * 64, maude_sha="b" * 64,
        )

    monkeypatch.setattr(validator, "_http_json", fake_http)
    monkeypatch.setattr(validator, "_run_check", fake_check)
    monkeypatch.setattr(sys, "argv", [str(validator.__file__), "--library", str(tmp_path)])

    assert validator.main() == 0

    record = json.loads((tmp_path / "validation_results.jsonl").read_text(encoding="utf-8").splitlines()[0])
    assert record["tamarin_binary_sha256"] == "a" * 64
    assert record["maude_binary_sha256"] == "b" * 64
    assert record["fixtures"]["positive"]["fixture_sha256"] == "08750a452e1ec6a5448e8ed05030f2f2a83cdb90e6a6dd7ef16ca61c613d2905"
    raw_path = tmp_path / record["fixtures"]["positive"]["raw_job_path"]
    assert record["fixtures"]["positive"]["raw_job_path"].startswith("validation_raw/run-")
    assert record["fixtures"]["positive"]["raw_job_sha256"] == hashlib.sha256(raw_path.read_bytes()).hexdigest()
    history = tmp_path / "validation_history" / f"validation_results-{hashlib.sha256(previous_validation).hexdigest()}.jsonl"
    assert history.read_bytes() == previous_validation
    templates = [json.loads(line) for line in (tmp_path / "templates.jsonl").read_text(encoding="utf-8").splitlines()]
    secrecy = next(row for row in templates if row["template_id"] == "A_SECRECY_EVENT")
    assert secrecy["validation"]["status"] == "verified_pair"


def test_validator_reports_failure_when_rebuilt_fixture_differs_from_proven_bytes(
    tmp_path: Path, monkeypatch
) -> None:
    from tools.rag import validate_security_property_templates as validator

    selected = next(
        json.loads(line)
        for line in (LIBRARY / "templates.jsonl").read_text(encoding="utf-8").splitlines()
        if json.loads(line)["template_id"] == "A_SECRECY_EVENT"
    )
    (tmp_path / "templates.jsonl").write_text(json.dumps(selected) + "\n", encoding="utf-8")
    for polarity in ("positive", "negative"):
        relative = selected["fixtures"][polarity]["path"]
        destination = tmp_path / relative
        destination.parent.mkdir(parents=True, exist_ok=True)
        destination.write_bytes((LIBRARY / relative).read_bytes())
    positive = tmp_path / selected["fixtures"]["positive"]["path"]
    positive.write_text(positive.read_text(encoding="utf-8") + "\n// changed after generation\n", encoding="utf-8")

    monkeypatch.setattr(
        validator, "_http_json",
        lambda _url, path, **_kwargs: {"checks": {"tamarin": {"ok": True, "version": "tamarin-prover 1.12.0"}}},
    )

    def fake_check(_url: str, name: str, _model: str, _timeout: int):
        observed = "verified" if name == "positive.spthy" else "falsified"
        return {
            "state": "succeeded",
            "summary": {"metadata": {"toolchain": {
                "tamarin_version_full": "tamarin-prover 1.12.0",
                "tamarin_binary_sha256": "a" * 64,
                "maude_binary_sha256": "b" * 64,
            }}},
            "results": [{"stages": [{"details": {
                "syntax_ok": True,
                "wellformed_ok": True,
                "obligations": [{"lemma": "template_secrecy_event", "observed": observed}],
            }}]}],
        }

    monkeypatch.setattr(validator, "_run_check", fake_check)
    monkeypatch.setattr(sys, "argv", [str(validator.__file__), "--library", str(tmp_path)])

    assert validator.main() == 2
    templates = [json.loads(line) for line in (tmp_path / "templates.jsonl").read_text(encoding="utf-8").splitlines()]
    secrecy = next(row for row in templates if row["template_id"] == "A_SECRECY_EVENT")
    assert secrecy["validation"]["status"] == "pending"


def test_partial_vm_failure_preserves_previous_validation_and_raw_job(
    tmp_path: Path, monkeypatch
) -> None:
    from tools.rag import validate_security_property_templates as validator

    selected = [
        row for line in (LIBRARY / "templates.jsonl").read_text(encoding="utf-8").splitlines()
        if (row := json.loads(line))["template_id"] in {"A_SECRECY_EVENT", "A_WEAK_AGREEMENT"}
    ]
    (tmp_path / "templates.jsonl").write_text(
        "".join(json.dumps(row) + "\n" for row in selected), encoding="utf-8"
    )
    for row in selected:
        for polarity in ("positive", "negative"):
            relative = row["fixtures"][polarity]["path"]
            target = tmp_path / relative
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_bytes((LIBRARY / relative).read_bytes())
    old_validation = b"old immutable validation evidence\n"
    (tmp_path / "validation_results.jsonl").write_bytes(old_validation)
    old_raw = tmp_path / "validation_raw" / "A_SECRECY_EVENT" / "positive.json"
    old_raw.parent.mkdir(parents=True, exist_ok=True)
    old_raw.write_bytes(b"old immutable raw job")

    monkeypatch.setattr(
        validator, "_http_json",
        lambda _url, _path, **_kwargs: {"checks": {"tamarin": {"ok": True, "version": "tamarin-prover 1.12.0"}}},
    )
    calls = 0

    def fake_check(_url: str, name: str, _model: str, _timeout: int):
        nonlocal calls
        calls += 1
        if calls == 3:
            raise RuntimeError("simulated VM failure")
        observed = "verified" if name == "positive.spthy" else "falsified"
        return {
            "state": "succeeded",
            "summary": {"metadata": {"toolchain": {
                "tamarin_version_full": "tamarin-prover 1.12.0",
                "tamarin_binary_sha256": "a" * 64,
                "maude_binary_sha256": "b" * 64,
            }}},
            "results": [{"stages": [{"details": {
                "syntax_ok": True, "wellformed_ok": True,
                "obligations": [{"lemma": "template_secrecy_event", "observed": observed}],
            }}]}],
        }

    monkeypatch.setattr(validator, "_run_check", fake_check)
    monkeypatch.setattr(sys, "argv", [str(validator.__file__), "--library", str(tmp_path)])

    with pytest.raises(RuntimeError, match="simulated VM failure"):
        validator.main()

    assert (tmp_path / "validation_results.jsonl").read_bytes() == old_validation
    assert old_raw.read_bytes() == b"old immutable raw job"


def test_validator_refuses_repository_library_without_explicit_in_place_flag(
    monkeypatch
) -> None:
    from tools.rag import validate_security_property_templates as validator

    def no_http_call(*_args, **_kwargs):
        raise AssertionError("repository library must be rejected before contacting VM")

    monkeypatch.setattr(validator, "_http_json", no_http_call)
    monkeypatch.setattr(sys, "argv", [str(validator.__file__), "--library", str(LIBRARY)])

    with pytest.raises(SystemExit) as error:
        validator.main()
    assert error.value.code == 2


def test_template_validator_reads_tamarin_health_when_unrelated_checks_return_503(monkeypatch) -> None:
    import io
    import urllib.error
    import urllib.request
    from tools.rag import validate_security_property_templates as validator

    payload = {"status": "degraded", "checks": {"tamarin": {"ok": True}, "rag": {"ok": False}}}

    def degraded(_request, timeout):
        raise urllib.error.HTTPError(
            "http://127.0.0.1:8788/api/health", 503, "Service Unavailable", {},
            io.BytesIO(json.dumps(payload).encode("utf-8")),
        )

    monkeypatch.setattr(urllib.request, "urlopen", degraded)
    assert validator._http_json("http://127.0.0.1:8788", "/api/health") == payload
    with pytest.raises(RuntimeError, match="HTTP 503"):
        validator._http_json("http://127.0.0.1:8788", "/api/runs/job-1")


@pytest.mark.parametrize("proof_status", ["verified", "falsified"])
def test_direct_template_check_accepts_only_conclusive_target_proof(
    tmp_path: Path, monkeypatch, proof_status: str
) -> None:
    from types import SimpleNamespace
    from tools.rag import validate_security_property_templates as validator

    source = tmp_path / "fixture.spthy"
    source.write_text('theory Fixture\nbegin\nlemma target: exists-trace "Ex #i. Event() @ i"\nend\n', encoding="utf-8")
    runtime = {
        "tamarin_binary_sha256": "a" * 64,
        "maude_binary_sha256": "b" * 64,
        "tamarin_version": "1.12.0",
        "maude_version": "3.2.1",
    }
    fingerprint = {"verified_identity": True, "adapter": "wsl-ubuntu-24.04", "runtime": runtime,
                   "launcher_chain": [{"path": "launcher", "sha256": "c" * 64}]}
    monkeypatch.setattr(validator, "collect_proof_toolchain_fingerprint", lambda _: fingerprint)
    monkeypatch.setattr(validator, "check_file", lambda *_args: SimpleNamespace(
        status="passed", syntax_ok=True, wellformed_ok=True, return_code=0,
        stdout="summary of summaries: wellformed", stderr="", output_truncated=False,
        command=["tamarin", "fixture.spthy"], source_sha256=hashlib.sha256(source.read_bytes()).hexdigest(),
    ))
    proof_stdout = f"summary of summaries:\n  target (exists-trace): {proof_status} (2 steps)"
    monkeypatch.setattr(validator, "run_proof", lambda *_args: SimpleNamespace(
        status=proof_status, return_code=0, stdout=proof_stdout, stderr="", output_truncated=False,
        command=["tamarin", "fixture.spthy", "--prove=target"], trace_quantifier="exists-trace",
        steps=2, diagnostic=f"target: {proof_status}",
    ))
    job = validator._run_local_check("tamarin", source, "target", 30)
    assert job["state"] == "succeeded"
    assert job["summary"]["metadata"]["toolchain"]["tamarin_binary_sha256"] == "a" * 64
    assert job["results"][0]["stages"][1]["details"]["obligations"][0]["observed"] == proof_status
    assert job["results"][0]["stages"][1]["stdout"] == proof_stdout


def test_direct_template_check_timeout_never_becomes_success(tmp_path: Path, monkeypatch) -> None:
    from types import SimpleNamespace
    from tools.rag import validate_security_property_templates as validator

    source = tmp_path / "fixture.spthy"
    source.write_text('theory Fixture\nbegin\nlemma target: exists-trace "Ex #i. Event() @ i"\nend\n', encoding="utf-8")
    fingerprint = {"verified_identity": True, "adapter": "direct", "runtime": {
        "tamarin_binary_sha256": "a" * 64, "maude_binary_sha256": "b" * 64,
        "tamarin_version": "1.12.0", "maude_version": "3.2.1"}, "launcher_chain": []}
    monkeypatch.setattr(validator, "collect_proof_toolchain_fingerprint", lambda _: fingerprint)
    monkeypatch.setattr(validator, "check_file", lambda *_args: SimpleNamespace(
        status="passed", syntax_ok=True, wellformed_ok=True, return_code=0,
        stdout="wellformed", stderr="", output_truncated=False,
        command=["tamarin", "fixture.spthy"], source_sha256=hashlib.sha256(source.read_bytes()).hexdigest(),
    ))
    monkeypatch.setattr(validator, "run_proof", lambda *_args: SimpleNamespace(
        status="timeout", return_code=None, stdout="", stderr="", output_truncated=False,
        command=["tamarin", "fixture.spthy", "--prove=target"], trace_quantifier="exists-trace",
        steps=None, diagnostic="timeout",
    ))
    assert validator._run_local_check("tamarin", source, "target", 30)["state"] == "failed"

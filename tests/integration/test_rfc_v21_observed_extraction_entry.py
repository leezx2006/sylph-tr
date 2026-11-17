"""A bounded real-source extraction entry keeps model calls explicit."""
import json
import hashlib
from pathlib import Path
import subprocess
import sys
from unittest.mock import patch

import pytest

from integration.test_semantic_action_server_adapter import _runtime


ROOT = Path(__file__).resolve().parents[2]
SCRIPT = ROOT / "tools/evaluation/run_rfc_v21_observed_extraction.py"
CROSS_FAMILY_SCRIPT = ROOT / 'tools/evaluation/prepare_layer1_cross_family_sources.py'


def test_dry_run_binds_v12_source_and_v21_contract_without_model_call(tmp_path):
    out = tmp_path / "probe"
    result = subprocess.run([sys.executable, str(SCRIPT), "--case", "rfc9449_fragment",
                             "--output-dir", str(out)], cwd=ROOT, capture_output=True, text=True)
    assert result.returncode == 0, result.stderr
    request = json.loads((out / "request.json").read_text(encoding="utf8"))
    report = json.loads((out / "report.json").read_text(encoding="utf8"))
    schema = json.loads((out / "output-schema.json").read_text(encoding="utf8"))
    assert request["task_mode"] == "model_existing"
    assert request["outline_format"] == "structured_v2_1"
    assert report["status"] == "preflight_only"
    assert report["model_calls"] == 0
    assert report["prover_calls"] == 0
    assert report["source_sha256"] == "a714302c737c9c227574404d732fd226849995750ec36c8a07ef2cd1c2edcfae"
    assert schema["properties"]["schema_version"]["const"] == "sylph-tr.layer1-extraction/2.1"
    assert not (out / "runtime").exists()


def test_v22_dry_run_binds_finer_catalog_without_model_call(tmp_path):
    out = tmp_path / "probe"
    result = subprocess.run([sys.executable, str(SCRIPT), "--case", "rfc6238_fragment",
                             "--outline-format", "structured_v2_2", "--output-dir", str(out)],
                            cwd=ROOT, capture_output=True, text=True)
    assert result.returncode == 0, result.stderr
    report = json.loads((out / "report.json").read_text(encoding="utf8"))
    catalog = json.loads((out / "source-catalog.json").read_text(encoding="utf8"))
    schema = json.loads((out / "output-schema.json").read_text(encoding="utf8"))
    assert report["status"] == "preflight_only"
    assert report["model_calls"] == 0
    assert report["source_sha256"] == "fe86330a1ae9eff387756321604baae9eb17a1a177dabf5cc8692dbfe2e4b26b"
    assert schema["properties"]["schema_version"]["const"] == "sylph-tr.layer1-extraction/2.2"
    assert catalog["schema_version"] == "sylph-tr.layer1-source-catalog/1.1"
    assert len(catalog["segments"]) > 11
    assert not (out / "runtime").exists()


def test_v23_dry_run_uses_current_six_module_logic_contract(tmp_path):
    out = tmp_path / "probe"
    result = subprocess.run([sys.executable, str(SCRIPT), "--case", "rfc6238_fragment",
                             "--outline-format", "structured_v2_3", "--output-dir", str(out)],
                            cwd=ROOT, capture_output=True, text=True)
    assert result.returncode == 0, result.stderr
    request = json.loads((out / "request.json").read_text(encoding="utf8"))
    schema = json.loads((out / "output-schema.json").read_text(encoding="utf8"))
    report = json.loads((out / "report.json").read_text(encoding="utf8"))
    assert request["outline_format"] == "structured_v2_3"
    assert schema["properties"]["schema_version"]["const"] == "sylph-tr.layer1-extraction/2.3"
    assert schema["properties"]["structure"]["properties"]["schema_version"]["const"] == "sylph-tr.layer1-structure/1.2"
    assert report["status"] == "preflight_only"
    assert report["model_calls"] == 0


def test_non_rfc_english_source_can_use_the_same_bounded_v23_preflight(tmp_path):
    from sylph_tr.hashing import text_sha256

    source_file = (ROOT / 'benchmark/reproduction/upstream/AutoSM-c0fd243'
                   / 'benchmark/sigfox.txt')
    source = source_file.read_text(encoding='utf8').split('*/', 1)[1].strip()
    request = {'intent': 'extract_protocol_requirements',
               'natural_language': source, 'protocol_id': 'SigfoxPublicExcerpt',
               'task_mode': 'model_existing', 'provider': 'deepseek',
               'model': 'deepseek-chat', 'confirm_model_calls': True}
    request_file = tmp_path / 'sigfox-request.json'
    request_file.write_text(json.dumps(request, ensure_ascii=False), encoding='utf8')
    out = tmp_path / 'sigfox-probe'
    result = subprocess.run([sys.executable, str(SCRIPT), '--request-file',
                             str(request_file), '--expected-source-sha256',
                             text_sha256(source), '--outline-format', 'structured_v2_3',
                             '--output-dir', str(out)], cwd=ROOT,
                            capture_output=True, text=True)
    assert result.returncode == 0, result.stderr
    report = json.loads((out / 'report.json').read_text(encoding='utf8'))
    saved = json.loads((out / 'request.json').read_text(encoding='utf8'))
    assert report['case_id'] == 'SigfoxPublicExcerpt'
    assert report['source_sha256'] == text_sha256(source)
    assert report['request_file_sha256'] == hashlib.sha256(
        request_file.read_bytes()).hexdigest()
    assert report['source_verification'] == 'caller_pinned_hash_not_independent_review'
    assert report['status'] == 'preflight_only'
    assert report['model_calls'] == 0 and not (out / 'runtime').exists()
    assert saved['natural_language'] == source


def test_external_source_preflight_rejects_stale_pin_without_creating_output(tmp_path):
    source = 'Alice signs a notification and sends it to Bob.'
    request_file = tmp_path / 'request.json'
    request_file.write_text(json.dumps({'intent': 'extract_protocol_requirements',
        'natural_language': source, 'protocol_id': 'OtherFamily',
        'task_mode': 'model_existing', 'provider': 'deepseek',
        'confirm_model_calls': True}), encoding='utf8')
    out = tmp_path / 'rejected'
    result = subprocess.run([sys.executable, str(SCRIPT), '--request-file',
                             str(request_file), '--expected-source-sha256', '0' * 64,
                             '--output-dir', str(out)], cwd=ROOT,
                            capture_output=True, text=True)
    assert result.returncode != 0
    assert not out.exists()


def test_external_request_cannot_hide_a_source_gate_from_the_run_report(tmp_path):
    from sylph_tr.hashing import text_sha256

    source = 'Alice signs a notification and sends it to Bob.'
    request_file = tmp_path / 'request.json'
    request_file.write_text(json.dumps({'intent': 'extract_protocol_requirements',
        'natural_language': source, 'protocol_id': 'OtherFamily',
        'task_mode': 'model_existing', 'provider': 'deepseek',
        'confirm_model_calls': True, 'source_agreement_gate': True}), encoding='utf8')
    out = tmp_path / 'rejected'
    result = subprocess.run([sys.executable, str(SCRIPT), '--request-file',
                             str(request_file), '--expected-source-sha256',
                             text_sha256(source), '--output-dir', str(out)], cwd=ROOT,
                            capture_output=True, text=True)
    assert result.returncode != 0
    assert not out.exists()


def test_cross_family_input_freeze_binds_three_distinct_upstream_sources(tmp_path):
    from sylph_tr.hashing import canonical_sha256, text_sha256

    out = tmp_path / 'cross-family'
    result = subprocess.run([sys.executable, str(CROSS_FAMILY_SCRIPT),
                             '--output-dir', str(out)], cwd=ROOT,
                            capture_output=True, text=True)
    assert result.returncode == 0, result.stderr
    manifest = json.loads((out / 'manifest.json').read_text(encoding='utf8'))
    assert manifest['manifest_sha256'] == canonical_sha256({
        key: value for key, value in manifest.items() if key != 'manifest_sha256'})
    assert {row['case_id'] for row in manifest['cases']} == {
        'sigfox', 'edhoc', 'kemtls'}
    assert manifest['model_calls'] == 0 and manifest['correct_layer1_labels'] == 0
    for row in manifest['cases']:
        upstream = (ROOT / row['source_path']).read_bytes()
        request = json.loads((out / f"{row['case_id']}-request.json").read_text(
            encoding='utf8'))
        assert row['source_file_sha256'] == hashlib.sha256(upstream).hexdigest()
        assert request['natural_language'] == upstream.decode('utf8').split('*/', 1)[1].strip()
        assert row['source_sha256'] == text_sha256(request['natural_language'])
        assert row['request_sha256'] == canonical_sha256(request)
        assert row['first_pass_observed'] is False


def test_entry_refuses_existing_output_directory(tmp_path):
    out = tmp_path / "probe"
    out.mkdir()
    result = subprocess.run([sys.executable, str(SCRIPT), "--case", "rfc6238_fragment",
                             "--output-dir", str(out)], cwd=ROOT, capture_output=True, text=True)
    assert result.returncode != 0
    assert not (out / "report.json").exists()


def test_v21_model_request_explains_section_citation_budget(tmp_path):
    request = json.loads((ROOT / "artifacts/layer1-handoff-20260923/real-source-review-v12"
                          / "rfc9449_fragment-request.json").read_text(encoding="utf8"))
    request["outline_format"] = "structured_v2_1"
    runtime = _runtime(tmp_path)
    runtime.deepseek_api_key = "test-only"
    sent = {}

    class CapturedRequest(Exception):
        pass

    def capture(**kwargs):
        sent.update(kwargs)
        raise CapturedRequest

    try:
        with patch.object(runtime, "_call_generation_chat", side_effect=capture):
            with pytest.raises(CapturedRequest):
                runtime.prepare_requirement_clarification(request)
        section = sent["response_schema"]["$defs"]["section"]["properties"]["citation_ids"]
        assert section["maxItems"] == 12
        instruction = sent["messages"][0]["content"]
        assert "at most 12" in instruction
        assert "structured facts" in instruction
        assert "section" in instruction
        assert "source modality" in instruction
        assert "stored mutable state" in instruction
        assert "time-step window" in instruction
    finally:
        runtime.close()


def test_v22_model_request_uses_finer_source_slices_without_changing_v21(tmp_path):
    request = json.loads((ROOT / "tests/fixtures/rfc_v21_totp_observed/request.json").read_text(encoding="utf8"))
    request["outline_format"] = "structured_v2_2"
    runtime = _runtime(tmp_path)
    runtime.deepseek_api_key = "test-only"
    sent = {}

    class CapturedRequest(Exception):
        pass

    def capture(**kwargs):
        sent.update(kwargs)
        raise CapturedRequest

    try:
        with patch.object(runtime, "_call_generation_chat", side_effect=capture):
            with pytest.raises(CapturedRequest):
                runtime.prepare_requirement_clarification(request)
        assert sent["response_schema"]["properties"]["schema_version"]["const"] == "sylph-tr.layer1-extraction/2.2"
        supplied = json.loads(sent["messages"][1]["content"])["source_segments"]
        submission = next(row for row in supplied if row["text"].lstrip().startswith("Note that a prover may send"))
        rejection = next(row for row in supplied if row["text"].lstrip().startswith("The verifier MUST NOT accept"))
        assert submission["id"] != rejection["id"]
        assert "second attempt" not in submission["text"]
        assert "independent requirement" in sent["messages"][0]["content"]
    finally:
        runtime.close()

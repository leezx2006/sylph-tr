"""Case evidence must bind real artifacts without acquiring proof authority.

The small records below are explicitly synthetic contract fixtures. Their text
expectations are hand derived from the public Tamarin diagnostic contract.
"""
from copy import deepcopy
import hashlib
import json
from pathlib import Path

import pytest


def api():
    from sylph_tr.rag.development_repair_case import analyze_case_output, validate_case_evidence
    return analyze_case_output, validate_case_evidence


@pytest.mark.parametrize('heading,category', [
    ('Fact arity issues', 'fact_arity'),
    ('Fact capitalization issues', 'fact_capitalization'),
    ('Fact multiplicity issues', 'fact_multiplicity'),
    ('Unbound variables', 'unbound_variables'),
    ('Inexistent lemma actions', 'undefined_action'),
])
def test_zero_exit_with_wellformedness_warning_is_not_a_clean_model(heading, category):
    analyze, _ = api()
    text = f'/*\nWARNING: the following wellformedness checks failed!\n\n{heading}\n====\n*/\n'
    result = analyze(stdout=text, stderr='', return_code=0, stop_reason=None)
    assert result['status'] == 'wellformedness_warning'
    assert result['diagnostics'] == [category]
    assert result['proof_authority'] == 'none'


SUMMARY = '''summary of summaries:
  nonce_secret (all-traces): verified (2 steps)
  functional (exists-trace): falsified - found trace (3 steps)
'''


def test_vacuous_security_and_failed_executability_are_separate_observations():
    analyze, _ = api()
    result = analyze(stdout=SUMMARY, stderr='', return_code=0, stop_reason=None)
    assert result['status'] == 'proof_summary'
    assert result['lemmas'] == {
        'nonce_secret': {'quantifier': 'all-traces', 'result': 'verified', 'steps': 2},
        'functional': {'quantifier': 'exists-trace', 'result': 'falsified', 'steps': 3},
    }
    assert result['proof_authority'] == 'none'


def test_actual_tamarin_no_trace_result_is_not_lost_from_the_denominator():
    analyze, _ = api()
    text = '''summary of summaries:
  nonce_secret (all-traces): verified (2 steps)
  functional (exists-trace): falsified - no trace found (3 steps)
'''
    result = analyze(stdout=text, stderr='', return_code=0, stop_reason=None)
    assert result['lemmas']['functional'] == {
        'quantifier': 'exists-trace', 'result': 'falsified', 'steps': 3}


@pytest.mark.parametrize('return_code,stop_reason', [(1, None), (None, 'timeout'), (None, 'output_limit')])
def test_interrupted_or_failed_tools_do_not_promote_partial_verdicts(return_code, stop_reason):
    analyze, _ = api()
    result = analyze(stdout=SUMMARY, stderr='', return_code=return_code, stop_reason=stop_reason)
    assert result['status'] == 'tool_error'
    assert result['lemmas'] == {}


def test_zero_exit_without_a_recognized_model_or_summary_stays_unknown():
    analyze, _ = api()
    assert analyze(stdout='success', stderr='', return_code=0, stop_reason=None)['status'] == 'unknown'


def test_duplicate_lemma_verdicts_are_rejected():
    analyze, _ = api()
    with pytest.raises(ValueError, match='duplicate'):
        analyze(stdout=SUMMARY + '  nonce_secret (all-traces): verified (2 steps)\n',
                stderr='', return_code=0, stop_reason=None)


def test_warnings_do_not_disappear_when_the_tool_also_prints_a_proof_summary():
    analyze, _ = api()
    text = 'WARNING: the following wellformedness checks failed!\nUnbound variables\n' + SUMMARY
    assert analyze(stdout=text, stderr='', return_code=0, stop_reason=None)['status'] == 'wellformedness_warning'


def fixture(tmp_path):
    from sylph_tr.hashing import canonical_sha256
    digest = lambda text: hashlib.sha256(text.encode()).hexdigest()
    original = 'theory Example\nbegin\nrule setup: [ Fr(~x) ] --> [ State(~x) ]\nend\n'
    files = {'official.spthy': original, 'input.spthy': original,
             'stdout.txt': 'theory Example\nbegin\nend\n', 'stderr.txt': ''}
    for name, text in files.items():
        (tmp_path / name).write_text(text, encoding='utf-8', newline='')
    identity = {'schema_version': 'sylph-tr.proof-toolchain-fingerprint/1.0',
                'verified_identity': True, 'adapter': 'synthetic_contract_fixture',
                'launcher_chain': [], 'runtime': {'version': 'synthetic'}, 'diagnostics': []}
    limits = {'timeout_seconds': 30, 'max_output_bytes': 2097152, 'max_memory_bytes': 2147483648}
    run_spec = {'schema_version': 'sylph-tr.development-repair-case-run-spec/1.0',
        'source_revision': 'fixed-source-revision', 'runs': [{'run_id': 'baseline',
        'source_path': 'official.spthy', 'source_sha256': digest(original),
        'input_path': 'input.spthy', 'variant': 'original', 'repair': None,
        'command': ['synthetic-tool', 'input.spthy'], 'limits': limits}]}
    (tmp_path / 'spec.json').write_text(json.dumps(run_spec), encoding='utf-8')
    record = {'schema_version': 'sylph-tr.development-repair-case-evidence/1.0',
        'namespace': 'development', 'run_origin': 'synthetic_contract_fixture',
        'source_revision': 'fixed-source-revision', 'run_spec_path': 'spec.json',
        'run_spec_sha256': hashlib.sha256((tmp_path / 'spec.json').read_bytes()).hexdigest(),
        'toolchain_before': identity, 'toolchain_after': deepcopy(identity),
        'recorded_at_utc': '2026-10-01T00:00:00+00:00', 'runs': [{
        **run_spec['runs'][0], 'input_sha256': digest(original), 'cwd': str(tmp_path),
        'execution_command': ['synthetic-tool', 'input.spthy'], 'runtime_identity': {'backend': 'synthetic_contract_fixture'},
        'started_at_utc': '2026-10-01T00:00:00+00:00', 'duration_seconds': 0.1,
        'return_code': 0, 'stop_reason': None, 'stdout_path': 'stdout.txt',
        'stdout_sha256': digest(files['stdout.txt']), 'stderr_path': 'stderr.txt',
        'stderr_sha256': digest(''), 'observation': {'status': 'loaded_no_proof',
        'diagnostics': [], 'lemmas': {}, 'proof_authority': 'none'}}]}
    path = tmp_path / 'evidence.json'
    def save():
        path.write_text(json.dumps(record), encoding='utf-8')
        return hashlib.sha256(path.read_bytes()).hexdigest()
    return record, path, save, canonical_sha256(identity)


def validate(tmp_path, path, digest, identity, **kwargs):
    _, check = api()
    return check(path, repository_root=tmp_path, expected_evidence_sha256=digest,
                 expected_toolchain_sha256=identity, **kwargs)


def test_bound_synthetic_artifacts_remain_explicitly_synthetic(tmp_path):
    record, path, save, identity = fixture(tmp_path)
    result = validate(tmp_path, path, save(), identity)
    assert result['run_count'] == 1
    assert result['run_origin'] == 'synthetic_contract_fixture'
    assert result['formal_admission_granted'] is False
    assert result['proof_authority'] == 'none'


def test_synthetic_artifacts_cannot_be_used_as_actual_case_construction(tmp_path):
    record, path, save, identity = fixture(tmp_path)
    with pytest.raises(ValueError, match='actual'):
        validate(tmp_path, path, save(), identity, require_actual_run=True)


@pytest.mark.parametrize('filename', ['input.spthy', 'official.spthy', 'stdout.txt', 'stderr.txt', 'spec.json'])
def test_changed_input_output_or_run_spec_invalidates_case_evidence(tmp_path, filename):
    record, path, save, identity = fixture(tmp_path)
    pin = save()
    with (tmp_path / filename).open('a', encoding='utf-8') as stream:
        stream.write('changed')
    with pytest.raises(ValueError):
        validate(tmp_path, path, pin, identity)


def test_author_supplied_verdict_cannot_override_captured_output(tmp_path):
    record, path, save, identity = fixture(tmp_path)
    record['runs'][0]['observation']['status'] = 'proof_summary'
    with pytest.raises(ValueError, match='observation'):
        validate(tmp_path, path, save(), identity)


def test_toolchain_change_during_run_invalidates_case_evidence(tmp_path):
    record, path, save, identity = fixture(tmp_path)
    record['toolchain_after']['runtime']['version'] = 'changed'
    with pytest.raises(ValueError, match='toolchain'):
        validate(tmp_path, path, save(), identity)


def test_missing_expected_run_is_rejected(tmp_path):
    record, path, save, identity = fixture(tmp_path)
    record['runs'] = []
    with pytest.raises(ValueError, match='runs'):
        validate(tmp_path, path, save(), identity)


def test_evidence_files_must_stay_inside_the_repository(tmp_path):
    record, path, save, identity = fixture(tmp_path)
    record['runs'][0]['stdout_path'] = '../outside.txt'
    with pytest.raises(ValueError, match='path'):
        validate(tmp_path, path, save(), identity)


ROOT = Path(__file__).resolve().parents[2]
CASE_PATH = 'knowledge_base/rag_case_evidence/development/tamarin-firsttimeuser-h7-bound-20261001/evidence-reparsed.json'


def case_marker(group):
    from sylph_tr.hashing import canonical_sha256
    baseline = json.loads((ROOT / 'output/rag-build-implementation-20260928/tests/knowledge-repair-case-h7-baseline-20261001.json').read_text(encoding='utf-8'))
    return {'evidence_path': CASE_PATH,
        'evidence_sha256': '7b7a1a56a7e668ff71ebfe5435d215cfcf97af5c6faef97dc7fac7d66d745e15',
        'toolchain_sha256': canonical_sha256(baseline['actual_toolchain_identity']), 'case_group': group}


def case_card(group):
    return {'document_id': 'synthetic-binding-consumer-' + group, 'proof_authority': 'none',
            'knowledge': {'kind': 'repair_case', 'provenance': {'local_case': case_marker(group)}}}


@pytest.mark.parametrize('group', ['vacuity', 'fact-signature', 'unbound-variable'])
def test_reproduced_public_case_can_be_bound_without_becoming_a_proof(group):
    from sylph_tr.rag.development_repair_case import validate_card_case_bindings
    result = validate_card_case_bindings([case_card(group)], repository_root=ROOT)
    assert result['case_card_count'] == 1
    assert result['formal_admission_granted'] is False
    assert result['proof_authority'] == 'none'


def test_unreproduced_source_warning_is_rejected_from_case_card_construction():
    from sylph_tr.rag.development_repair_case import validate_card_case_bindings
    with pytest.raises(ValueError, match='not reproduced'):
        validate_card_case_bindings([case_card('undefined-action')], repository_root=ROOT)


def test_missing_case_group_cannot_reuse_an_unrelated_successful_run():
    from sylph_tr.rag.development_repair_case import validate_card_case_bindings
    with pytest.raises(ValueError, match='group'):
        validate_card_case_bindings([case_card('invented-case')], repository_root=ROOT)


@pytest.mark.parametrize('kind', ['modeling_fragment', 'sketch_mechanism'])
def test_case_binding_cannot_silently_reclassify_another_kind(kind):
    from sylph_tr.rag.development_repair_case import validate_card_case_bindings
    card = case_card('vacuity'); card['knowledge']['kind'] = kind
    with pytest.raises(ValueError, match='repair_case'):
        validate_card_case_bindings([card], repository_root=ROOT)


def test_development_snapshot_loader_does_not_ignore_missing_case_evidence(tmp_path):
    from sylph_tr.rag.card_index_admission import load_card_snapshot
    from unit._knowledge_hierarchy_fixture import development_inputs, LEDGER
    snapshot, _ = development_inputs()
    catalog = deepcopy(snapshot.catalog)
    card = catalog['documents'][0]
    card['knowledge']['kind'] = 'repair_case'
    marker = case_marker('vacuity'); marker['evidence_path'] = 'knowledge_base/missing-case-record.json'
    card['knowledge']['provenance']['local_case'] = marker
    path = tmp_path / 'new-pending-catalog.json'
    path.write_text(json.dumps(catalog), encoding='utf-8')
    with pytest.raises(ValueError, match='repair_case'):
        load_card_snapshot(namespace='development', catalog_path=path, source_ledger=LEDGER,
                           repository_root=ROOT)


def test_cached_snapshot_rechecks_case_bindings_before_returning_documents():
    from sylph_tr.rag.card_index_admission import CardSnapshot
    snapshot = CardSnapshot({'documents': [case_card('vacuity')]}, None, 'synthetic-ledger-pin')
    snapshot.repository_root = ROOT
    snapshot.catalog['documents'][0]['knowledge']['provenance']['local_case']['evidence_path'] = 'knowledge_base/missing-case-record.json'
    with pytest.raises(ValueError, match='repair_case'):
        snapshot.allowed_documents()


def test_index_open_rejects_missing_case_before_touching_the_encoder(tmp_path):
    from sylph_tr.rag.card_index_admission import CardSnapshot, open_card_index
    card = case_card('vacuity')
    card['knowledge']['provenance']['local_case']['evidence_path'] = 'knowledge_base/missing-case-record.json'
    snapshot = CardSnapshot({'documents': [card]}, None, 'synthetic-ledger-pin')
    snapshot.repository_root = ROOT
    with pytest.raises(ValueError, match='repair_case'):
        open_card_index(snapshot=snapshot, namespace='development', index_dir=tmp_path/'missing-index',
                        model_cache=tmp_path/'missing-encoder')


@pytest.mark.parametrize('damage', ['missing_record', 'wrong_record_pin', 'unreproduced_group'])
def test_build_cli_rejects_invalid_case_before_encoder_access_or_publication(tmp_path, damage):
    """Bypassing case admission would reach the deliberately absent model cache."""
    import subprocess
    import sys

    catalog = json.loads((ROOT / 'knowledge_base/rag_cards/development/candidate-56-local-repair-cases-v1-20261001.json').read_text(encoding='utf-8'))
    card = next(c for c in catalog['documents'] if c['document_id'] == 'knowledge-k4-tamarin-vacuity-receiver-state')
    marker = card['knowledge']['provenance']['local_case']
    if damage == 'missing_record':
        marker['evidence_path'] = 'knowledge_base/missing-case-record.json'
    elif damage == 'wrong_record_pin':
        marker['evidence_sha256'] = '0' * 64
    else:
        marker['case_group'] = 'undefined-action'
    path = tmp_path / 'damaged-pending-case-catalog.json'
    path.write_text(json.dumps(catalog), encoding='utf-8')
    output = tmp_path / 'must-not-be-published'
    model = tmp_path / 'absent-model-must-not-be-accessed'
    result = subprocess.run([
        sys.executable, str(ROOT / 'tools/rag/build_reviewed_card_index.py'),
        '--namespace', 'development', '--catalog', str(path),
        '--source-ledger', str(ROOT / 'knowledge_base/rag_sources/source_ledger_candidate-56-local-cases-20261001.json'),
        '--output-dir', str(output), '--model-cache', str(model),
    ], cwd=ROOT, capture_output=True, text=True, encoding='utf-8', timeout=90)
    assert result.returncode == 2, result.stderr
    assert 'repair_case' in result.stderr, result.stderr
    assert not output.exists()
    assert not model.exists()

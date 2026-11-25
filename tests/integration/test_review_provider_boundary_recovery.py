"""Public requirement fixtures at the actual HTTP-provider request boundary.

Only urlopen is substituted. Runtime, decoder, local checks and authenticated
storage are real. No real model, Tamarin invocation or production service.
"""
from copy import deepcopy
import hashlib
import json
from pathlib import Path
import sys

import pytest

from sylph_tr.runtime.api import server
from integration.test_review_provenance_transport import inline_proposal
from unit.test_structured_requirement_review import SOURCE, review_request


class ScriptedHttp:
    """External chat-completions transport with complete, public responses."""

    def __init__(self):
        self.responses = []
        self.requests = []

    def enqueue(self, content, *, finish_reason='stop'):
        self.responses.append({
            'id': 'public-fixture-completion', 'object': 'chat.completion',
            'created': 0, 'model': 'public-fixture-response-model',
            'choices': [{'index': 0, 'message': {'role': 'assistant',
                'content': json.dumps(content)}, 'finish_reason': finish_reason}],
            'usage': {'prompt_tokens': 100, 'completion_tokens': 100, 'total_tokens': 200},
        })

    def __call__(self, request, *, timeout):
        assert request.full_url == 'https://public-fixture.invalid/chat/completions'
        assert request.get_method() == 'POST'
        assert request.get_header('Authorization') == 'Bearer public-fixture-key'
        assert timeout == 90
        if not self.responses:
            raise AssertionError('Unexpected additional model attempt')
        self.requests.append(json.loads(request.data))
        return _HttpResponse(self.responses.pop(0))


class _HttpResponse:
    def __init__(self, payload):
        self.payload = payload

    def __enter__(self):
        return self

    def __exit__(self, *args):
        return False

    def read(self):
        return json.dumps(self.payload).encode('utf-8')


@pytest.fixture
def host(tmp_path, monkeypatch):
    monkeypatch.setattr(server, '_load_env_file', lambda path: None)
    for key in ('SYLPH_TR_ENV_FILE', 'SYLPH_TR_HOST_TASK_REGISTRY',
                'SYLPH_TR_BENCHMARK_RAG_MANIFEST', 'SYLPH_TR_PUBLIC_RAG_MANIFEST',
                'SYLPH_TR_PUBLIC_RAG_CATALOG', 'SYLPH_TR_SEMANTIC_FIDELITY_TRUST_STORE'):
        monkeypatch.setenv(key, '')
    monkeypatch.setenv('SYLPH_TR_RELEASE_MANIFEST', str(tmp_path / 'absent-release.json'))
    transport = ScriptedHttp()
    monkeypatch.setattr(server, 'urlopen', transport)
    root = Path(__file__).resolve().parents[2]
    runtime = server.BenchmarkApiRuntime(repository_root=root,
        cases_path=tmp_path / 'absent-public-cases', artifacts_root=tmp_path / 'artifacts',
        tamarin=sys.executable, deepseek_api_key='public-fixture-key',
        deepseek_base_url='https://public-fixture.invalid', deepseek_model='public-fixture-model',
        codex_cli_path=sys.executable, strict_json_schema_decoding=False,
        executable_operator_mode_default=False, host_task_registry={'schema_version': server.REGISTRY_SCHEMA, 'tasks': {}},
        benchmark_rag_manifest={}, public_rag_manifest={}, trusted_public_rag_catalog=[])
    try:
        yield runtime, transport
    finally:
        runtime.close()


def request(runtime, **extra):
    return runtime.prepare_requirement_clarification({**review_request(), 'provider': 'deepseek',
        'model': 'public-fixture-model', **extra})


@pytest.mark.parametrize('strict', [False, True])
def test_provider_wire_preserves_schema_and_host_rejects_schema_violation(host, strict):
    runtime, http = host
    runtime.strict_json_schema_decoding = strict
    bad = inline_proposal()
    bad['semantic_plan']['roles'][0]['unauthorized_trust_root'] = 'never-accepted'
    http.enqueue(bad)
    draft = request(runtime)
    assert draft['status'] == 'extraction_invalid'
    assert not draft['ready_to_resolve'] and not draft['accepted']
    wire = http.requests[0]
    assert wire['response_format']['type'] == ('json_schema' if strict else 'json_object')
    guidance_schema = json.loads(wire['messages'][0]['content'])['response_schema']
    role_schema = guidance_schema['properties']['semantic_plan']['properties']['roles']['items']
    assert 'source_quotes' in role_schema['required']
    assert role_schema['additionalProperties'] is False
    if strict:
        assert wire['response_format']['json_schema']['schema'] == guidance_schema
    capability = draft['extraction']['structured_output']
    assert capability['used'] == ('json_schema' if strict else 'json_object')
    assert capability['strict'] is strict
    assert capability['local_schema_validation_required'] is True
    assert draft['extraction']['response_model'] == 'public-fixture-response-model'
    assert len(http.requests) == 1
    assert runtime.history_payload()['items'] == []


def test_valid_wire_draft_remains_untrusted_and_prior_private_context_is_not_sent(host):
    runtime, http = host
    runtime._model_call_context.retrieval_payload = {'hidden_reference': 'PRIVATE_CONTEXT_SENTINEL'}
    runtime._model_call_context.source_text = 'PRIVATE_SOURCE_SENTINEL'
    previous = deepcopy(vars(runtime._model_call_context))
    http.enqueue(inline_proposal())
    draft = request(runtime)
    assert draft['status'] == 'needs_outline_confirmation', draft['issues']
    assert not draft['accepted'] and not draft['semantic_fidelity_passed']
    wire = http.requests[0]
    assert wire['model'] == 'public-fixture-model'
    assert 'PRIVATE_' not in json.dumps(wire)
    assert json.loads(wire['messages'][-1]['content'])['natural_language_requirement'] == SOURCE
    assert vars(runtime._model_call_context) == previous
    # Compare actual serialized wire, not an intermediate prompt-helper return.
    call_root = runtime.artifacts_root / 'model-calls' / draft['extraction']['model_call_identity']
    saved_request = next(call_root.glob('*/request.json'))
    saved_evidence = saved_request.with_name('evidence.json')
    assert json.loads(saved_request.read_text(encoding='utf-8')) == wire
    ledger = json.loads(saved_evidence.read_text(encoding='utf-8'))
    expected_hash = hashlib.sha256(json.dumps(wire, sort_keys=True, ensure_ascii=False,
        separators=(',', ':')).encode('utf-8')).hexdigest()
    assert ledger['request_sha256'] == expected_hash
    assert ledger['selected_retrieval_ids'] == []
    assert 'PRIVATE_' not in json.dumps(ledger)
    result = runtime.resolve_requirement_clarification(draft['clarification_id'], {
        'draft_sha256': draft['draft_sha256'], 'confirmed': True, 'patches': []})
    assert result['status'] == 'resolved_requires_fidelity_review'
    assert not result['accepted'] and not result['semantic_fidelity_passed']
    assert len(http.requests) == 1


def test_unique_bare_issue_id_is_recovered_at_real_provider_boundary(host):
    runtime, http = host
    proposal = inline_proposal()
    proposal['issues'] = [{'target': 'AliceAuthentication', 'kind': 'needs_clarification',
        'question': 'Please review this authentication relation.', 'quotes': [SOURCE]}]
    original_plan = deepcopy(proposal['semantic_plan'])
    http.enqueue(proposal)
    draft = request(runtime)
    assert draft['status'] == 'needs_outline_confirmation', draft['issues']
    assert draft['proposal']['issues'][0]['target'] == 'authentications/AliceAuthentication'
    expected_plan = deepcopy(original_plan)
    from sylph_tr.requirements.structured_requirement_review import IDS
    for group in IDS:
        for row in expected_plan.get(group, []):
            row.pop('source_quotes')
    assert draft['semantic_plan'] == expected_plan
    assert len(http.requests) == 1
    assert not draft['accepted']


@pytest.mark.parametrize('fault', ['dangling_value', 'invented_source', 'unfinished_response'])
def test_json_mode_does_not_bypass_local_semantic_or_source_checks(host, fault):
    runtime, http = host
    proposal = inline_proposal()
    if fault == 'dangling_value':
        proposal['semantic_plan']['messages'][0]['fields'] = ['not_declared']
    if fault == 'invented_source':
        proposal['semantic_plan']['messages'][0]['source_quotes'] = ['Invented sentence absent from original.']
    http.enqueue(proposal, finish_reason='length' if fault == 'unfinished_response' else 'stop')
    draft = request(runtime)
    assert draft['status'] == ('provider_error' if fault == 'unfinished_response' else 'extraction_invalid')
    assert not draft['accepted'] and not draft['ready_to_resolve']
    assert len(http.requests) == 1


def correction_request(runtime, draft, targets):
    return request(runtime, correction_of=draft['clarification_id'],
        correction_draft_sha256=draft['draft_sha256'], correction_targets=targets)


def patch_content(target, value, *, source_quotes=None):
    return {'patches': [{'target': target, 'value': value,
        'source_quotes': [SOURCE] if source_quotes is None else source_quotes, 'supplement_quotes': []}]}


def test_local_correction_replaces_wrong_reference_and_carries_real_wire_evidence(host):
    runtime, http = host
    proposal = inline_proposal()
    proposal['semantic_plan']['messages'][0]['fields'] = ['not_declared']
    http.enqueue(proposal)
    draft = request(runtime)
    assert draft['status'] == 'extraction_invalid'
    target = 'messages/ChallengeMessage/fields'
    http.enqueue(patch_content(target, ['challenge']))
    runtime._model_call_context.retrieval_payload = {'hidden_reference': 'PRIVATE_REPAIR_SENTINEL'}
    fixed = correction_request(runtime, draft, [target])
    assert fixed['status'] == 'needs_outline_confirmation', fixed['issues']
    assert fixed['parent_clarification_id'] == draft['clarification_id']
    assert fixed['semantic_plan']['messages'][0]['fields'] == ['challenge']
    assert fixed['semantic_plan']['messages'][1] == draft['semantic_plan']['messages'][1]
    assert runtime.get_requirement_clarification(draft['clarification_id']) == draft
    wire = http.requests[-1]
    assert wire['response_format'] == {'type': 'json_object'}
    contract = json.loads(wire['messages'][0]['content'])['response_schema']
    branch = contract['properties']['patches']['items']['anyOf'][0]
    assert {'source_quotes', 'supplement_quotes', 'value', 'target'} == set(branch['required'])
    assert 'PRIVATE_REPAIR_SENTINEL' not in json.dumps(wire)
    assert not fixed['accepted'] and not fixed['semantic_fidelity_passed']
    assert len(http.requests) == 2


def test_local_correction_adds_missing_transcript_with_original_source_provenance(host):
    runtime, http = host
    proposal = inline_proposal()
    proposal['semantic_plan']['transcripts'] = []
    http.enqueue(proposal)
    draft = request(runtime)
    assert draft['status'] == 'extraction_invalid'
    http.enqueue(patch_content('transcripts', [{'transcript_id': 'auth_transcript',
        'components': ['alice_id', 'bob_id', 'challenge']}]))
    fixed = correction_request(runtime, draft, ['transcripts'])
    assert fixed['status'] == 'needs_outline_confirmation', fixed['issues']
    assert fixed['provenance']['transcripts/auth_transcript']['source_spans']
    assert fixed['semantic_plan']['messages'] == draft['semantic_plan']['messages']
    assert runtime.get_requirement_clarification(draft['clarification_id']) == draft
    assert not fixed['accepted']


@pytest.mark.parametrize('fault', ['missing_quotes', 'forged_quotes', 'extra_field', 'out_of_scope'])
def test_failed_correction_retains_parent_and_does_not_reuse_invalid_patch(host, fault):
    runtime, http = host
    proposal = inline_proposal()
    proposal['semantic_plan']['messages'][0]['fields'] = ['not_declared']
    http.enqueue(proposal)
    parent = request(runtime)
    target = 'messages/ChallengeMessage/fields'
    patch = patch_content(target, ['challenge'])
    if fault == 'missing_quotes':
        patch['patches'][0]['source_quotes'] = []
    if fault == 'forged_quotes':
        patch['patches'][0]['source_quotes'] = ['Source sentence never supplied.']
    if fault == 'extra_field':
        patch['patches'][0]['accepted'] = True
    if fault == 'out_of_scope':
        patch['patches'][0]['target'] = 'messages/AuthenticationMessage/fields'
    http.enqueue(patch)
    failed = correction_request(runtime, parent, [target])
    assert failed['status'] == 'extraction_invalid'
    assert failed['parent_clarification_id'] == parent['clarification_id']
    assert failed['semantic_plan'] == parent['semantic_plan']
    assert not failed['accepted'] and not failed['ready_to_resolve']
    assert runtime.get_requirement_clarification(parent['clarification_id']) == parent
    assert len(http.requests) == 2


def test_stale_correction_is_rejected_before_external_boundary(host):
    runtime, http = host
    proposal = inline_proposal()
    proposal['semantic_plan']['messages'][0]['fields'] = ['not_declared']
    http.enqueue(proposal)
    draft = request(runtime)
    with pytest.raises(ValueError, match='stale|binding|hash'):
        request(runtime, correction_of=draft['clarification_id'], correction_draft_sha256='0' * 64,
            correction_targets=['messages/ChallengeMessage/fields'])
    assert len(http.requests) == 1


@pytest.mark.parametrize('bad_content', ['{broken json', '[]', ''])
def test_malformed_model_content_is_not_misreported_as_host_internal_error(host, bad_content):
    runtime, http = host
    http.enqueue(inline_proposal())
    http.responses[0]['choices'][0]['message']['content'] = bad_content
    draft = request(runtime)
    assert draft['status'] == 'provider_error'
    assert draft['issues'][0]['code'] == 'provider.output_format_error'
    assert not draft['accepted'] and not draft['ready_to_resolve']
    assert len(http.requests) == 1


def test_metadata_target_can_be_corrected_without_discarding_question_or_protocol(host):
    runtime, http = host
    proposal = inline_proposal()
    question = 'Please review the authentication relation.'
    proposal['issues'] = [{'target': 'MistypedAuthentication', 'kind': 'needs_clarification',
        'question': question, 'quotes': [SOURCE]}]
    http.enqueue(proposal)
    parent = request(runtime)
    assert parent['status'] == 'extraction_invalid'
    http.enqueue(patch_content('issues/0/target', 'authentications/AliceAuthentication'))
    fixed = correction_request(runtime, parent, ['issues/0/target'])
    assert fixed['status'] == 'needs_outline_confirmation', fixed['issues']
    assert fixed['semantic_plan'] == parent['semantic_plan']
    assert fixed['proposal']['issues'][0]['question'] == question
    assert any(row['question'] == question and row['blocking'] for row in fixed['issues'])
    assert not fixed['accepted']


def test_metadata_quote_can_be_repaired_with_original_source_and_parent_preserved(host):
    runtime, http = host
    proposal = inline_proposal()
    proposal['semantic_plan']['roles'][0]['source_quotes'] = ['Never present in source.']
    http.enqueue(proposal)
    parent = request(runtime)
    assert parent['status'] == 'extraction_invalid'
    index = next(i for i, row in enumerate(parent['proposal']['provenance']) if row['target'] == 'roles/Alice')
    target = f'provenance/{index}/quotes'
    http.enqueue(patch_content(target, [SOURCE]))
    fixed = correction_request(runtime, parent, [target])
    assert fixed['status'] == 'needs_outline_confirmation', fixed['issues']
    assert fixed['semantic_plan'] == parent['semantic_plan']
    assert fixed['provenance']['roles/Alice']['source_spans']
    assert runtime.get_requirement_clarification(parent['clarification_id']) == parent
    assert not fixed['accepted']

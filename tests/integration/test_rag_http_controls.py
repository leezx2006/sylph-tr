"""Real HTTP and Hybrid policy execution with in-memory, public test engines.

No corpus indexes, vector models, external LLMs or proof tools are loaded. The
Hybrid retriever and its graph expansion/final selector are production code;
only engine result sources and source-governance data are controlled fixtures.
"""
from collections import Counter
from copy import deepcopy
from http import HTTPStatus
import json
from pathlib import Path
import sys
import threading
from types import SimpleNamespace
from unittest.mock import Mock
from urllib.error import HTTPError
from urllib.request import Request, urlopen

import pytest

from sylph_tr.runtime.api import server as api
from sylph_tr.rag import hybrid
from sylph_tr.rag.retriever import _tokens
from unit.test_rag_channel_budget_regressions import actual_graph, hit, template


@pytest.fixture
def http_rag(tmp_path, monkeypatch):
    monkeypatch.setattr(api, '_load_env_file', lambda _path: None)
    # This fixture owns a synthetic repository and engines, so a production
    # pointer left in os.environ by another test must not enter its trust root.
    for key in ('SYLPH_TR_ENV_FILE', 'SYLPH_TR_RAG_RELEASE', 'SYLPH_TR_PUBLIC_RAG_MANIFEST', 'SYLPH_TR_PUBLIC_RAG_CATALOG',
                'SYLPH_TR_SEMANTIC_FIDELITY_TRUST_STORE'):
        monkeypatch.setenv(key, '')
    retriever = hybrid.HybridTamarinRetriever.__new__(hybrid.HybridTamarinRetriever)
    retriever._initialize_resource_lifecycle()
    retriever.active = retriever.templates = Path('in-memory-public-http-fixture')
    retriever.corpus_hash = 'f' * 64
    retriever.vector = SimpleNamespace(search=Mock(return_value=[]))
    retriever.neural = SimpleNamespace(search=Mock(return_value=[]))
    model_first_hit = hit('model-first')
    base_hits = [hit('base-a', 'base signature first', model='shared-base', source='base:repo'),
                 hit('base-b', 'base signature second', model='shared-base', source='base:repo')]
    retriever.model_level = SimpleNamespace(retrieve=Mock(return_value={'hits': [model_first_hit]}))
    retriever.obligation = SimpleNamespace(retrieve=Mock(return_value={'hits': [], 'routed': []}))
    governance_by_source = {row['source_path']: row for row in [model_first_hit, *base_hits]}
    def govern(row):
        governed = deepcopy(dict(row))
        original = governance_by_source.get(row.get('source_path'))
        if original is not None:
            governed['governance'] = deepcopy(original['governance'])
            if 'model_id' in original:
                governed['model_id'] = original['model_id']
        elif 'governance' not in governed:
            governed['governance'] = {'document_id': 'template:synthetic', 'source_repository': 'template:public'}
        return governed
    retriever.governance = SimpleNamespace(corpus_hash='g' * 64, govern_hit=govern)
    retriever.graph = SimpleNamespace(expand=lambda **kwargs: {
        'hits': kwargs['hits'], 'graph': {'graph_hash': 'b' * 64, 'enabled': kwargs['enabled']}})
    retriever._model_chunks = Mock(return_value=[])
    retriever.close = lambda: None
    lexical_templates = Mock(return_value=[template()])
    structural = Mock(return_value=base_hits)
    model_catalog = Mock(return_value=[])
    monkeypatch.setattr(hybrid, 'retrieve_property_templates', lexical_templates)
    monkeypatch.setattr(hybrid, 'retrieve_chunks', structural)
    monkeypatch.setattr(hybrid, 'retrieve_models', model_catalog)
    captures = []
    production_retrieve = retriever.retrieve
    def retrieve(**kwargs):
        captures.append(deepcopy(kwargs))
        return production_retrieve(**kwargs)
    retriever.retrieve = retrieve
    repository = tmp_path / 'isolated-repository'
    repository.mkdir()
    runtime = api.BenchmarkApiRuntime(repository_root=repository, cases_path=tmp_path / 'unused-cases',
        artifacts_root=tmp_path / 'artifacts', tamarin=sys.executable,
        codex_cli_path=str(tmp_path / 'NO_MODEL'), deepseek_api_key='OFFLINE_NO_MODEL',
        console_token='http-rag-fixture',
        host_task_registry={'schema_version': 'sylph-tr.host-task-registry/1.0', 'tasks': {}},
        trusted_public_rag_catalog=[], benchmark_rag_manifest={})
    runtime._rag = retriever
    server = api.BenchmarkApiServer(('127.0.0.1', 0), runtime)
    thread = threading.Thread(target=server.serve_forever, kwargs={'poll_interval': .01}, daemon=True)
    thread.start()
    def post(payload):
        request = Request(f'http://127.0.0.1:{server.server_port}/api/rag/retrieve',
            data=json.dumps(payload).encode('utf-8'), method='POST', headers={
                'Content-Type': 'application/json', 'Authorization': 'Bearer http-rag-fixture',
                'X-Sylph-TR-Client': 'benchmark-console'})
        try:
            with urlopen(request, timeout=5) as response:
                return response.status, json.load(response)
        except HTTPError as exc:
            return exc.code, json.load(exc)
    try:
        yield SimpleNamespace(post=post, runtime=runtime, retriever=retriever, captures=captures,
            base_url=f'http://127.0.0.1:{server.server_port}',
            lexical_templates=lexical_templates, structural=structural, model_catalog=model_catalog,
            governance_by_source=governance_by_source)
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=3)
        runtime.close()


def test_liveness_http_does_not_call_readiness_or_retrieval(http_rag):
    http_rag.runtime.health = Mock(side_effect=AssertionError('expensive readiness was called'))
    request = Request(http_rag.base_url + '/api/health?probe=liveness', headers={
        'Authorization': 'Bearer http-rag-fixture', 'X-Sylph-TR-Client': 'benchmark-console'})
    with urlopen(request, timeout=5) as response:
        payload = json.load(response)
    assert payload['status'] == 'alive' and payload['readiness_attested'] is False
    assert payload['rag']['actual_model_delivery_attested'] is False
    assert http_rag.captures == []
    http_rag.runtime.health.assert_not_called()


def test_explicit_rag_health_returns_while_the_retrieval_worker_is_blocked(http_rag):
    entered, release = threading.Event(), threading.Event()
    def blocked(**kwargs):
        entered.set()
        assert release.wait(3)
        return {'hits':[{'chunk_id':'probe'}]}
    http_rag.retriever.retrieve = blocked
    request = Request(http_rag.base_url+'/api/health?probe=rag', headers={
        'Authorization':'Bearer http-rag-fixture','X-Sylph-TR-Client':'benchmark-console'})
    try:
        with urlopen(request,timeout=2) as response:
            assert response.status==HTTPStatus.ACCEPTED
            payload=json.load(response)
        assert entered.wait(1)
        assert payload['rag']['state']=='initializing'
        assert not payload['rag']['actual_model_delivery_attested']
    finally:
        release.set()
    http_rag.runtime._rag_async_probe._thread.join(3)
    with urlopen(request,timeout=2) as response:
        assert response.status==HTTPStatus.OK
        payload=json.load(response)
    assert payload['rag']['ready']
    assert not payload['rag']['public_catalog']['ready']
    assert not payload['rag']['actual_model_delivery_attested']


def test_http_default_keeps_hybrid_budget_and_graph_switches(http_rag):
    status, result = http_rag.post({'query': 'signature'})
    assert status == HTTPStatus.OK, result
    assert result['channel_mode'] == 'hybrid'
    assert result['context_policy']['context_token_budget'] == 6000
    assert result['context_policy']['max_chunks_per_model'] == 2
    assert result['graph']['enabled'] is True
    assert http_rag.retriever.model_level.retrieve.call_count == 1
    assert http_rag.retriever.vector.search.call_count == 2
    assert http_rag.retriever.neural.search.call_count == 3


def test_http_uses_release_graph_default_and_preserves_explicit_opt_in(http_rag, monkeypatch):
    monkeypatch.setattr(hybrid.HybridTamarinRetriever, 'default_graph_enabled', property(lambda _self: False))
    status, disabled = http_rag.post({'query': 'signature'})
    assert status == HTTPStatus.OK and disabled['graph']['enabled'] is False
    status, enabled = http_rag.post({'query': 'signature', 'graph_enabled': True})
    assert status == HTTPStatus.OK and enabled['graph']['enabled'] is True


def test_http_bm25_controls_actual_execution_and_lexical_expansion(http_rag):
    for engine in (http_rag.retriever.vector.search, http_rag.retriever.neural.search,
                   http_rag.retriever.model_level.retrieve):
        engine.side_effect = AssertionError('HTTP selected a disabled engine')
    status, result = http_rag.post({'query': 'signature', 'channel_mode': 'bm25_only',
        'context_token_budget': 12, 'max_chunks_per_model': 1, 'model_first_enabled': False,
        'graph_enabled': False, 'graph_rerank': False})
    assert status == HTTPStatus.OK, result
    assert http_rag.captures[-1]['channel_mode'] == 'bm25_only'
    assert http_rag.captures[-1]['model_first_enabled'] is False
    assert http_rag.captures[-1]['graph_rerank'] is False
    assert result['context_policy']['context_token_budget'] == 12
    assert result['context_policy']['max_chunks_per_model'] == 1
    assert result['graph']['enabled'] is False
    assert 'lexical_only_expansion' in result['query_expansion']
    assert 'lexical_only_expansion' in http_rag.structural.call_args.args[1]
    assert result['channels']['neural_vector'] == result['channels']['semantic_vector'] == 0
    http_rag.retriever._model_chunks.assert_not_called()


def test_http_vector_only_does_not_execute_or_expand_from_lexical_channels(http_rag):
    for source in (http_rag.lexical_templates, http_rag.structural, http_rag.model_catalog,
                   http_rag.retriever.model_level.retrieve, http_rag.retriever.obligation.retrieve):
        source.side_effect = AssertionError('HTTP selected a disabled lexical channel')
    status, result = http_rag.post({'query': 'signature', 'channel_mode': 'vector_only', 'graph_enabled': False})
    assert status == HTTPStatus.OK, result
    assert result['enabled_channels'] == ['neural_vector', 'semantic_vector']
    assert result['query_expansion'] == ''


def test_http_can_disable_model_first_while_leaving_hybrid_vectors_enabled(http_rag):
    http_rag.retriever.model_level.retrieve.side_effect = AssertionError('model-first disabled by HTTP request')
    status, result = http_rag.post({'query': 'signature', 'model_first_enabled': False})
    assert status == HTTPStatus.OK, result
    assert result['channel_mode'] == 'hybrid'
    assert 'model_first' not in result['enabled_channels']
    assert http_rag.retriever.vector.search.call_count == 2


def test_http_chunk_only_accepts_exact_resource_upper_bounds(http_rag):
    http_rag.retriever.model_level.retrieve.side_effect = AssertionError('chunk-only excludes model-first')
    status, result = http_rag.post({'query': 'signature', 'channel_mode': 'chunk_only',
        'context_token_budget': 120000, 'max_chunks_per_model': 30, 'graph_enabled': False})
    assert status == HTTPStatus.OK, result
    assert result['channel_mode'] == 'chunk_only'
    assert result['context_policy']['context_token_budget'] == 120000
    assert result['context_policy']['max_chunks_per_model'] == 30
    assert 'model_first' not in result['enabled_channels']


def test_http_graph_expansion_obeys_transmitted_final_budget_and_per_model_cap(http_rag):
    http_rag.lexical_templates.return_value = []
    # Production graph ranking preserves the incoming pool's size. Supply
    # enough governed seed candidates for both large and small expansions to
    # reach the final selector, rather than testing a two-hit graph shortlist.
    extras = [hit(f'extra{i}', f'extra code signature {i}', source=f'extra:{i}') for i in range(6)]
    http_rag.structural.return_value = [*http_rag.structural.return_value, *extras]
    http_rag.governance_by_source.update({row['source_path']: row for row in extras})
    graph_a = hit('graph-a', 'graph signature first', source='graph:first')
    graph_b = hit('graph-b', 'graph signature second', source='graph:second')
    graph_a['model_id'] = graph_b['model_id'] = 'same-graph-model'
    graph_hits = [hit('oversized', 'too_large ' * 1000, source='graph:large'), graph_a, graph_b]
    http_rag.governance_by_source.update({row['source_path']: row for row in graph_hits})
    actual_graph(http_rag.retriever, graph_hits)
    status, result = http_rag.post({'query': 'signature', 'channel_mode': 'bm25_only',
        'max_total_hits': 30, 'context_token_budget': 15, 'max_chunks_per_model': 1,
        'model_first_enabled': False, 'graph_enabled': True})
    assert status == HTTPStatus.OK, result
    assert result['graph']['candidate_expansion_count'] > 0
    assert any(row.get('graph_only_expansion') for row in result['hits'])
    assert result['context_policy']['estimated_context_tokens'] == sum(len(_tokens(row['text'])) or 1 for row in result['hits'])
    assert result['context_policy']['estimated_context_tokens'] <= 15
    counts = Counter(row.get('model_id') or row['governance']['document_id'].removeprefix('model:')
        for row in result['hits'] if row['context_type'] != 'property_template')
    assert max(counts.values(), default=0) <= 1
    assert result['governance']['context_rejections']['token_budget'] > 0
    assert result['governance']['context_rejections']['model_chunk_cap'] > 0
    assert 'oversized' not in [row['chunk_id'] for row in result['hits']]


def test_http_zero_budget_means_empty_context_after_real_channel_execution(http_rag):
    status, result = http_rag.post({'query': 'signature', 'channel_mode': 'bm25_only',
        'context_token_budget': 0, 'graph_enabled': False})
    assert status == HTTPStatus.OK, result
    assert result['channels']['structural_chunk_bm25'] == 2
    assert result['hits'] == [] and result['context_policy']['estimated_context_tokens'] == 0


def test_http_queries_real_paper_fts_and_obeys_channel_and_shared_budget(http_rag, monkeypatch):
    from unit.test_paper_aligned_rag import paper_runtime_fixture
    monkeypatch.setenv('SYLPH_TR_PAPER_RAG_ENABLED', '1')
    data = paper_runtime_fixture(http_rag.runtime.repository_root)
    http_rag.retriever.root = http_rag.runtime.repository_root
    # This test exercises the real paper database; legacy engine fixtures have
    # no on-disk parent sources in this temporary repository.
    http_rag.structural.return_value = []
    http_rag.lexical_templates.return_value = []
    http_rag.retriever.model_level.retrieve.return_value = {'hits': []}
    status, result = http_rag.post({'query':'protocol', 'channel_mode':'bm25_only', 'graph_enabled':False})
    assert status == HTTPStatus.OK, result
    assert result['paper_references']['hits'][0]['text'].encode() == data
    assert result['paper_references']['hits'][0]['adoption_allowed'] is False
    assert result['context_policy']['estimated_total_context_tokens'] <= result['context_policy']['context_token_budget']
    status, empty = http_rag.post({'query':'protocol', 'channel_mode':'bm25_only', 'context_token_budget':0, 'graph_enabled':False})
    assert status == HTTPStatus.OK and empty['paper_references']['hits'] == []
    assert empty['paper_references']['omissions']
    for controls in ({'channel_mode':'vector_only'}, {'paper_references_enabled':False}):
        status, disabled = http_rag.post({'query':'protocol', **controls})
        assert status == HTTPStatus.OK and not disabled['paper_references']['enabled']
    (http_rag.runtime.repository_root/'raw/model.spthy').write_bytes(b'corruption')
    status, failed = http_rag.post({'query':'protocol','channel_mode':'bm25_only'})
    assert status == HTTPStatus.SERVICE_UNAVAILABLE, failed


def test_http_zero_per_model_cap_keeps_only_property_templates(http_rag):
    status, result = http_rag.post({'query': 'signature', 'channel_mode': 'bm25_only',
        'max_chunks_per_model': 0, 'graph_enabled': False})
    assert status == HTTPStatus.OK, result
    assert result['hits'] and all(row['context_type'] == 'property_template' for row in result['hits'])
    assert result['governance']['context_rejections']['model_chunk_cap'] >= 2


@pytest.mark.parametrize('field,value', [
    ('channel_mode', None), ('channel_mode', True), ('channel_mode', []), ('channel_mode', 'BM25_ONLY'),
    ('context_token_budget', None), ('context_token_budget', True), ('context_token_budget', False),
    ('context_token_budget', '6000'), ('context_token_budget', 3.0), ('context_token_budget', float('nan')),
    ('context_token_budget', -1), ('context_token_budget', 120001),
    ('max_chunks_per_model', None), ('max_chunks_per_model', True), ('max_chunks_per_model', False),
    ('max_chunks_per_model', '2'), ('max_chunks_per_model', 2.0), ('max_chunks_per_model', -1),
    ('max_chunks_per_model', 31), ('model_first_enabled', None), ('model_first_enabled', 0),
    ('model_first_enabled', 1), ('model_first_enabled', 'false'), ('model_first_enabled', []),
    ('paper_references_enabled', None), ('paper_references_enabled', 1), ('paper_references_enabled', 'false'),
])
def test_http_rejects_invalid_controls_before_touching_retriever(http_rag, field, value):
    status, result = http_rag.post({'query': 'signature', field: value})
    assert status == HTTPStatus.BAD_REQUEST, result
    assert field in result['message']
    assert http_rag.captures == []

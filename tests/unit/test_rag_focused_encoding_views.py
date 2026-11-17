"""Condition completeness, version isolation and real E5 focused-view boundaries."""
from copy import deepcopy
import json
from pathlib import Path

import pytest

from sylph_tr.hashing import canonical_sha256
from sylph_tr.rag.card_encoding_view import project_card_encoding_views
from sylph_tr.rag.card_vector_index import build_card_vector_index, card_encoder_fingerprint
from unit.test_rag_e5_native_profile import native_model
from unit.test_knowledge_hierarchy_runtime import inputs

V1='sylph-tr.public-card-encoding-view/1.0'
V2='sylph-tr.public-card-encoding-view/2.0'

def card():
    return {'document_id':'signed-message','semantic_intent':'Check signed message',
        'knowledge':{'preconditions':['authenticated key','current session'],
            'negative_conditions':['never infer identity','never omit rejection'],
            'abstractions':['symbolic encoding','bounded compromise'],
            'inputs':['message','signature'],'outputs':['checked message'],
            'state_effects':['consume session'],'reference_fragment':'source states exact binding',
            'usage_notes':'preserve all conditions','provenance':{'hidden':'private label'}}}

def test_focused_views_repeat_every_condition_and_keep_complete_card():
    views=project_card_encoding_views(card(),token_count=lambda s:len(s.split()),max_tokens=100,
        encoding_view_version=V2)
    assert len(views)==6
    assert [v['view_id'] for v in views]==['v000','v001','v002','v003','v004','v005']
    core=['Intent: Check signed message','Prerequisite: authenticated key','Prerequisite: current session',
        'Negative condition: never infer identity','Negative condition: never omit rejection',
        'Abstraction: symbolic encoding','Abstraction: bounded compromise']
    for view in views:
        assert all(line in view['text'].splitlines() for line in core)
        assert 'private label' not in view['text']
    assert 'Input: message' in views[0]['text'] and 'Usage: preserve all conditions' in views[0]['text']
    assert 'Input: signature' in views[1]['text'] and 'Output:' not in views[1]['text']
    assert 'Reference: source states exact binding' in views[4]['text']

def test_focused_long_card_preserves_fields_without_oversize_full_view():
    views=project_card_encoding_views(card(),token_count=lambda s:len(s.split()),max_tokens=40,
        encoding_view_version=V2)
    assert len(views)==5
    assert all(v['token_count']<=40 for v in views)
    assert all('Prerequisite: current session' in v['text'] and 'Abstraction: bounded compromise' in v['text'] for v in views)
    combined='\n'.join(v['text'] for v in views)
    for value in ('Input: message','Input: signature','Output: checked message',
                  'State effect: consume session','Reference: source states exact binding',
                  'Usage: preserve all conditions'):
        assert value in combined

@pytest.mark.parametrize('field,value,budget,error',[
    ('preconditions',['must '*100],40,'conditions exceed'),
    ('reference_fragment','detail '*100,40,'semantic field exceeds')])
def test_focused_views_refuse_to_drop_conditions_or_truncate_whole_fields(field,value,budget,error):
    value_card=card();value_card['knowledge'][field]=value
    with pytest.raises(ValueError,match=error):
        project_card_encoding_views(value_card,token_count=lambda s:len(s.split()),max_tokens=budget,
            encoding_view_version=V2)

def test_identical_full_and_focused_text_is_encoded_only_once():
    value_card=card()
    value_card['knowledge']={k:v for k,v in value_card['knowledge'].items() if k in ('preconditions','inputs')}
    views=project_card_encoding_views(value_card,token_count=lambda s:len(s.split()),max_tokens=100,
        encoding_view_version=V2)
    assert len(views)==1 and views[0]['view_id']=='v000'

def test_unknown_view_version_rejected_before_tokenizer_or_asset_io(tmp_path):
    def forbidden(_text):raise AssertionError('tokenizer was accessed')
    with pytest.raises(ValueError,match='view version'):
        project_card_encoding_views(card(),token_count=forbidden,max_tokens=512,encoding_view_version='unknown')
    with pytest.raises(ValueError,match='view version'):
        card_encoder_fingerprint(tmp_path,encoder_profile='e5-small',encoding_view_version='unknown')

def test_native_e5_focused_build_query_reuse_and_old_layout_refusal(native_model,tmp_path,monkeypatch):
    from sylph_tr.rag.card_index_admission import CardSnapshot,open_card_index
    from sylph_tr.rag.card_query import CardIndexQueryEngine
    root=Path(__file__).resolve().parents[2]
    catalog=json.loads((root/'knowledge_base/rag_cards/development/candidate-56-event-message-source-conditions-v1-20261002.json').read_text(encoding='utf-8'))
    catalog['documents']=catalog['documents'][:2]
    snapshot=CardSnapshot(catalog,None,catalog['source_ledger_sha256'],root)
    options=dict(catalog=catalog,namespace='development',output_dir=tmp_path/'index',model_cache=native_model,
        source_ledger_sha256=snapshot.source_ledger_sha256,encoder_profile='e5-small',encoding_view_version=V2,
        batch_size=4,threads=1,temporary_parent=tmp_path)
    manifest=build_card_vector_index(**options)
    assert manifest['document_count']==2 and manifest['vector_count']>2
    assert manifest['binding']['encoder_fingerprint']['text_projection_version']==V2
    assert manifest['binding']['encoder_fingerprint']['view_version']==V2
    reused=build_card_vector_index(**options)
    assert reused['build_stats']=={'embedded_vectors':0,'reused_vectors':manifest['vector_count']}
    assert reused['artifacts_sha256']==manifest['artifacts_sha256']
    # Exercise the real evaluation entry: dense layout must not change BM25.
    import argparse, importlib.util
    monkeypatch.syspath_prepend(str(root/'tools/rag'))
    module_spec=importlib.util.spec_from_file_location('focused_evaluation_cli',root/'tools/rag/evaluate_development_cards.py')
    cli=importlib.util.module_from_spec(module_spec);module_spec.loader.exec_module(cli)
    catalog_path=tmp_path/'catalog.json';catalog_path.write_text(json.dumps(catalog),encoding='utf-8')
    queries_path=tmp_path/'queries.json';queries_path.write_text(json.dumps({'schema_version':'sylph-tr.rag-development-queries/1.0',
        'queries':[{'query_id':'fixture','text':'签名绑定消息','module':'cryptography',
            'expected_evidence_document_ids':[catalog['documents'][0]['document_id']]}]}),encoding='utf-8')
    args=argparse.Namespace(catalog=catalog_path,source_ledger=root/'knowledge_base/rag_sources/source_ledger_candidate-56-local-cases-20261001.json',
        expected_source_ledger_sha256=snapshot.source_ledger_sha256,index_dir=tmp_path/'index',model_cache=native_model,
        expected_index_manifest_sha256=canonical_sha256(reused),expected_encoder_fingerprint_sha256=canonical_sha256(reused['binding']['encoder_fingerprint']),
        encoder_profile='e5-small',encoding_view_version=V2,queries=queries_path,phase=None,top_k=5,min_dense_score=0.,namespace='development')
    material=cli._material(args)
    try:
        assert len(material[3])==2
        assert material[5]['lexical_view_count']==2
        assert material[5]['view_count']==manifest['vector_count']
        assert material[5]['lexical_view_version']==V1
        assert all('Reference:' in view['text'] and 'Usage:' in view['text'] for view in material[3])
    finally:material[1].close()
    with open_card_index(snapshot=snapshot,namespace='development',index_dir=tmp_path/'index',
            model_cache=native_model,encoder_profile='e5-small',encoding_view_version=V2) as index:
        with pytest.raises(ValueError,match='view|fingerprint'):
            CardIndexQueryEngine(index,model_cache=tmp_path/'missing-model',encoder_profile='e5-small')
        with CardIndexQueryEngine(index,model_cache=native_model,encoder_profile='e5-small',encoding_view_version=V2) as engine:
            hits=engine.search('验签密钥可信来源与身份绑定',allowed_document_ids={c['document_id'] for c in catalog['documents']},min_score=-1)
            assert len(hits)==2 and len({h['document_id'] for h in hits})==2
            assert all(row['token_count']<=512 for row in index.rows)
    with pytest.raises(ValueError,match='fingerprint'):
        open_card_index(snapshot=snapshot,namespace='development',index_dir=tmp_path/'index',
            model_cache=native_model,encoder_profile='e5-small')

def test_view_schema_bm25_does_not_require_encoder_resources(inputs,monkeypatch):
    from sylph_tr.rag.reviewed_card_runtime import load_reviewed_card_runtime
    from unit._knowledge_hierarchy_fixture import ROOT,write
    import sylph_tr.rag.card_vector_index as module
    def forbidden(*_args,**_kwargs):raise AssertionError('lexical runtime accessed model')
    monkeypatch.setattr(module,'card_encoder_fingerprint',forbidden)
    _snapshot,_hierarchy,path,config=inputs
    config.update(schema_version='sylph-tr.reviewed-card-runtime/1.4',encoder_profile=None,encoding_view_version=None)
    write(path,config)
    runtime=load_reviewed_card_runtime(path,repository_root=ROOT)
    try:
        assert runtime.backend=='bm25' and runtime.query_engine is None and runtime.index is None
        runtime.revalidate()
    finally:runtime.close()

@pytest.mark.parametrize('backend,view', [('bm25',V2),('dense','unknown')])
def test_invalid_host_view_selection_rejected_before_release_io(inputs,backend,view):
    from sylph_tr.rag.reviewed_card_runtime import load_reviewed_card_runtime
    from unit._knowledge_hierarchy_fixture import ROOT,write
    _snapshot,_hierarchy,path,config=inputs
    config.update(schema_version='sylph-tr.reviewed-card-runtime/1.4',backend=backend,
        encoder_profile=None if backend=='bm25' else 'e5-small',encoding_view_version=view,
        release_path=str(path.parent/'missing-release.json'))
    write(path,config)
    with pytest.raises(ValueError,match='encoding view version|BM25.*view'):
        load_reviewed_card_runtime(path,repository_root=ROOT)

def test_actual_comparison_preparation_accepts_explicit_view_and_model_free_control(inputs):
    from sylph_tr.rag.actual_end_to_end_preparation import _check_config_pins
    _snapshot,_hierarchy,path,config=inputs
    bm25=deepcopy(config)
    bm25.update(schema_version='sylph-tr.reviewed-card-runtime/1.4',encoder_profile=None,encoding_view_version=None)
    selected=deepcopy(bm25)
    selected.update(backend='dense',encoder_profile='e5-small',encoding_view_version=V2,
        index_path=str(path.parent/'index'),model_cache_path=str(path.parent/'model'),
        expected_index_manifest_sha256='a'*64,expected_encoder_fingerprint_sha256='b'*64)
    assert _check_config_pins(selected,bm25)['ok'] is True

def test_frozen_capture_keeps_dense_layout_shared_and_rejects_mixed_layouts(inputs):
    from unit.test_rag_formal_retrieval_capture_cli import _load_cli
    _snapshot,_hierarchy,path,config=inputs
    configs={}
    values={}
    for backend in ('bm25','dense','bm25_dense_rrf'):
        value=deepcopy(config)
        value.update(schema_version='sylph-tr.reviewed-card-runtime/1.4',backend=backend,
            encoder_profile=None if backend=='bm25' else 'e5-small',
            encoding_view_version=None if backend=='bm25' else V2)
        if backend!='bm25':
            value.update(index_path=str(path.parent/'index'),model_cache_path=str(path.parent/'model'),
                expected_index_manifest_sha256='a'*64,expected_encoder_fingerprint_sha256='b'*64)
        target=path.parent/(backend+'.json');target.write_text(json.dumps(value),encoding='utf-8')
        configs[backend]=target;values[backend]=value
    spec={'host_config_sha256':{key:canonical_sha256(value) for key,value in values.items()},
        'reviewed_release_sha256':config['expected_release_sha256'],'index_manifest_sha256':'a'*64}
    cli=_load_cli()
    assert set(cli._configs(configs,spec))==set(configs)
    values['bm25_dense_rrf']['encoding_view_version']=V1
    configs['bm25_dense_rrf'].write_text(json.dumps(values['bm25_dense_rrf']),encoding='utf-8')
    spec['host_config_sha256']['bm25_dense_rrf']=canonical_sha256(values['bm25_dense_rrf'])
    with pytest.raises(ValueError,match='vector index admission'):
        cli._configs(configs,spec)

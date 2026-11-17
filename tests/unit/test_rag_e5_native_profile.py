"""Native E5 profile boundaries; synthetic vectors never certify model quality."""
import importlib
import os
import json
from copy import deepcopy
from pathlib import Path

import numpy as np
import pytest

from sylph_tr.rag.card_vector_index import CardVectorIndex,build_card_vector_index,card_encoder_fingerprint
from sylph_tr.hashing import canonical_sha256

@pytest.fixture
def native_model():
    value=os.environ.get('SYLPH_TR_E5_MODEL_DIR')
    if not value:
        pytest.skip('Explicit prepared E5 directory required for local artifact contract checks')
    return Path(value)

def test_unknown_profile_rejected_before_cached_model_access(tmp_path):
    with pytest.raises(ValueError,match='profile'):
        card_encoder_fingerprint(tmp_path,encoder_profile='unknown')

def test_e5_profile_pins_official_assets_and_distinct_document_query_modes(native_model):
    result=card_encoder_fingerprint(native_model,encoder_profile='e5-small')
    assert result['model']=='intfloat/multilingual-e5-small'
    assert result['model_revision']=='614241f622f53c4eeff9890bdc4f31cfecc418b3'
    assert result['max_input_tokens']==512
    assert result['document_prefix']=='passage: ' and result['query_prefix']=='query: '
    assert result['encoder_normalization'] is True and result['pooling']=='masked_mean'
    assert result['execution_lock']['quantization']=='none'

def test_e5_document_and_query_counters_include_prefix_and_special_tokens(native_model):
    module=importlib.import_module('sylph_tr.rag.e5_encoder')
    document=module.E5CardEncoder(native_model,mode='document',threads=1)
    query=module.E5CardEncoder(native_model,mode='query',threads=1)
    # Read directly from the fixed official tokenizer: bare text8, passage10,
    # query11. Expectations are independent of the adapter implementation.
    assert document.count_tokens('签名绑定消息')==10
    assert query.count_tokens('签名绑定消息')==11
    with pytest.raises(ValueError,match='token limit'):
        list(query.embed([' '.join(['nonce']*600)],batch_size=1))

def test_bad_e5_model_bytes_rejected_as_fault_before_inference(tmp_path):
    module=importlib.import_module('sylph_tr.rag.e5_encoder')
    (tmp_path/'onnx').mkdir()
    (tmp_path/'onnx/model.onnx').write_bytes(b'corrupt')
    with pytest.raises(ValueError,match='digest|missing'):
        module.E5CardEncoder(tmp_path,mode='query',threads=1)

def test_builder_preserves_declared_retrieval_prefixes_in_actual_index(tmp_path):
    # Hand-made basis vectors exercise the shared index builder; no ORT/gold.
    card={'document_id':'a','semantic_intent':'Bind the message',
        'knowledge':{'preconditions':['key is known'],'negative_conditions':['never infer the user identity']}}
    contract={'model':'synthetic-e5-fixture','dimensions':384,'max_input_tokens':512,
        'document_prefix':'passage: ','query_prefix':'query: ',
        'view_version':'sylph-tr.public-card-encoding-view/1.0','vector_dtype':'float32',
        'index_normalization_l2':True}
    class Encoder:
        def embed(self,texts,batch_size):
            for _text in texts:
                vector=np.zeros(384,dtype=np.float32);vector[0]=1.
                yield vector
    root=tmp_path/'index'
    catalog={'documents':[card]}
    manifest=build_card_vector_index(catalog=catalog,namespace='development',output_dir=root,
        model_cache=tmp_path,source_ledger_sha256='b'*64,temporary_parent=tmp_path,
        encoder=Encoder(),token_count=lambda text:len(text.split())+4,encoder_contract=contract)
    assert manifest['binding']['encoder_fingerprint']['document_prefix']=='passage: '
    with CardVectorIndex(root,expected_catalog_sha256=canonical_sha256(catalog),
        expected_encoder_fingerprint=contract) as index:
        assert index.search_vector(np.eye(1,384,dtype=np.float32)[0],allowed_document_ids={'a'})[0]['document_id']=='a'

def test_native_e5_build_admission_query_and_profile_mismatch(native_model,tmp_path):
    # Actual ORT document/query embeddings on two source cards, pending review.
    from sylph_tr.rag.card_index_admission import CardSnapshot,open_card_index
    from sylph_tr.rag.card_query import CardIndexQueryEngine
    root=Path(__file__).resolve().parents[2]
    catalog=json.loads((root/'knowledge_base/rag_cards/development/candidate-56-event-message-source-conditions-v1-20261002.json').read_text(encoding='utf-8'))
    catalog['documents']=catalog['documents'][:2]
    snapshot=CardSnapshot(catalog,None,catalog['source_ledger_sha256'],root)
    index_dir=tmp_path/'actual-e5-index'
    manifest=build_card_vector_index(catalog=catalog,namespace='development',output_dir=index_dir,
        model_cache=native_model,encoder_profile='e5-small',source_ledger_sha256=snapshot.source_ledger_sha256,
        temporary_parent=tmp_path,batch_size=4,threads=1)
    assert manifest['document_count']==2 and manifest['build_stats']['embedded_vectors']>0
    with open_card_index(snapshot=snapshot,namespace='development',index_dir=index_dir,
        model_cache=native_model,encoder_profile='e5-small') as index:
        engine=CardIndexQueryEngine(index,model_cache=native_model,encoder_profile='e5-small')
        only={catalog['documents'][0]['document_id']}
        hits=engine.search('验签密钥的可信来源是什么？',allowed_document_ids=only,min_score=-1.)
        assert [hit['document_id'] for hit in hits]==list(only)
        assert engine.search('empty scope',allowed_document_ids=set())==[]
        with pytest.raises(ValueError,match='fingerprint'):
            CardIndexQueryEngine(index,model_cache=native_model,encoder_profile='minilm')

# Reuse existing host fixtures: review identities and confirmations are synthetic.
from unit.test_knowledge_hierarchy_runtime import inputs

def test_profile_schema_keeps_bm25_independent_of_model(inputs,monkeypatch):
    from sylph_tr.rag.reviewed_card_runtime import load_reviewed_card_runtime
    from unit._knowledge_hierarchy_fixture import ROOT,write
    import sylph_tr.rag.card_vector_index as module
    def forbidden(*_args,**_kwargs):
        raise AssertionError('pure lexical runtime attempted encoder access')
    monkeypatch.setattr(module,'card_encoder_fingerprint',forbidden)
    _snapshot,_hierarchy,path,config=inputs
    config.update(schema_version='sylph-tr.reviewed-card-runtime/1.3',encoder_profile=None)
    write(path,config)
    runtime=load_reviewed_card_runtime(path,repository_root=ROOT)
    assert runtime.backend=='bm25' and runtime.query_engine is None
    runtime.revalidate()

def test_unknown_host_encoder_profile_rejected_before_release_io(inputs):
    from sylph_tr.rag.reviewed_card_runtime import load_reviewed_card_runtime
    from unit._knowledge_hierarchy_fixture import ROOT,write
    _snapshot,_hierarchy,path,config=inputs
    config.update(schema_version='sylph-tr.reviewed-card-runtime/1.3',backend='dense',encoder_profile='arbitrary')
    config['release_path']=str(path.parent/'missing-release.json')
    write(path,config)
    with pytest.raises(ValueError,match='profile'):
        load_reviewed_card_runtime(path,repository_root=ROOT)

def test_end_to_end_preparation_accepts_profile_selected_and_model_free_bm25(inputs):
    from sylph_tr.rag.actual_end_to_end_preparation import _check_config_pins
    _snapshot,_hierarchy,path,config=inputs
    bm25=deepcopy(config)
    bm25.update(schema_version='sylph-tr.reviewed-card-runtime/1.3',encoder_profile=None)
    selected=deepcopy(bm25)
    selected.update(backend='dense',encoder_profile='e5-small',index_path=str(path.parent/'index'),
        model_cache_path=str(path.parent/'model'),expected_index_manifest_sha256='a'*64,
        expected_encoder_fingerprint_sha256='b'*64)
    # Config/source admission only; no actual vector index or end-to-end claim.
    assert _check_config_pins(selected,bm25)['ok'] is True

def test_frozen_capture_accepts_same_encoder_profile_for_dense_and_rrf(inputs):
    from unit.test_rag_formal_retrieval_capture_cli import _load_cli
    _snapshot,_hierarchy,path,config=inputs
    configs={}
    for backend in ('bm25','dense','bm25_dense_rrf'):
        value=deepcopy(config)
        value.update(schema_version='sylph-tr.reviewed-card-runtime/1.3',backend=backend,
            encoder_profile=None if backend=='bm25' else 'e5-small')
        if backend!='bm25':
            value.update(index_path=str(path.parent/'index'),model_cache_path=str(path.parent/'model'),
                expected_index_manifest_sha256='a'*64,expected_encoder_fingerprint_sha256='b'*64)
        target=path.parent/(backend+'.json')
        target.write_text(json.dumps(value),encoding='utf-8')
        configs[backend]=target
    spec={'host_config_sha256':{key:canonical_sha256(json.loads(value.read_text(encoding='utf-8'))) for key,value in configs.items()},
        'reviewed_release_sha256':config['expected_release_sha256'],'index_manifest_sha256':'a'*64}
    assert set(_load_cli()._configs(configs,spec))==set(configs)


@pytest.mark.parametrize('encoding_view_version',['sylph-tr.public-card-encoding-view/1.0','sylph-tr.public-card-encoding-view/2.0'])
def test_native_e5_six_module_host_phases_transport_and_cached_revocation(native_model,inputs,monkeypatch,encoding_view_version):
    """Real E5 and host/transport; synthetic reviews, handoff and confirmation."""
    from types import SimpleNamespace
    from unit._knowledge_hierarchy_fixture import ROOT,write
    from unit.test_knowledge_hierarchy_runtime import host_policy,bundle
    from unit.test_semantic_action_plan import base_plan
    from sylph_tr.rag.reviewed_card_runtime import load_reviewed_card_runtime
    from sylph_tr.rag.benchmark_rag_isolation import validate_retrieval_for_task,validate_retrieval_context
    from sylph_tr.generation.search.retrieval_search import prepare_retrieval_search_context,validate_retrieval_search_context
    from sylph_tr.runtime.workflow.runtime_retrieval import _build_workflow_retrieval,_workflow_retrieval_context
    from sylph_tr.runtime.providers.layer2_prompt import structured_layer2_messages
    from sylph_tr.runtime.providers.call_evidence import verify_native_retrieval_message
    from sylph_tr.requirements.layer2_input import validate_layer2_input

    snapshot,hierarchy,path,config=inputs
    manifest=build_card_vector_index(catalog=snapshot.catalog,namespace='formal',
        output_dir=path.parent/'actual-e5-host-index',model_cache=native_model,
        encoder_profile='e5-small',encoding_view_version=encoding_view_version,source_ledger_sha256=snapshot.source_ledger_sha256,
        release_sha256=snapshot.release.release_sha256,knowledge_hierarchy=hierarchy,
        hierarchy_routing=config['knowledge_hierarchy_routing'],batch_size=4,threads=1,
        temporary_parent=path.parent)
    config.update(schema_version='sylph-tr.reviewed-card-runtime/1.3',encoder_profile='e5-small',
        backend='dense',index_path=str(path.parent/'actual-e5-host-index'),model_cache_path=str(native_model),
        expected_index_manifest_sha256=canonical_sha256(manifest),
        expected_encoder_fingerprint_sha256=canonical_sha256(manifest['binding']['encoder_fingerprint']),
        min_dense_score=0.)
    if encoding_view_version.endswith('/2.0'):
        config.update(schema_version='sylph-tr.reviewed-card-runtime/1.4',encoding_view_version=encoding_view_version)
    write(path,config)
    runtime=load_reviewed_card_runtime(path,repository_root=ROOT)
    try:
        policy=host_policy(snapshot)
        host=SimpleNamespace(_reviewed_card_runtime=runtime,_rag_policy=lambda job:policy,
            trusted_public_rag_catalog=snapshot.documents,_retrieval_search_audit={},
            _retrieval_packets={},_retrieval_search_handles={})
        job=SimpleNamespace(workflow_id='synthetic-native-e5',layer1_output=bundle(),text_rag_enabled=True,result=None)
        ports=SimpleNamespace(prepare_retrieval_search_context=prepare_retrieval_search_context,
            canonical_sha256=canonical_sha256,validate_retrieval_for_task=validate_retrieval_for_task,
            validate_retrieval_context=validate_retrieval_context,validate_retrieval_search_context=validate_retrieval_search_context)
        # Existing synthetic confirmation boundary; not a real user approval.
        monkeypatch.setattr('sylph_tr.runtime.api.runtime_clarification.validate_workflow_clarification',lambda *_unused:None)
        monkeypatch.setattr('sylph_tr.runtime.providers.layer2_prompt.validate_workflow_clarification',lambda *_unused:None)
        contexts={}
        for phase in ('initial','retry','repair'):
            packet=_build_workflow_retrieval(host,job,phase=phase,_ports=ports,natural_language='验签需要可信密钥并保留状态限制')
            result=_workflow_retrieval_context(host,job,packet,_ports=ports)
            contexts[phase]=result
            assert result['binding']['phase']==phase
            assert result['binding']['card_index_manifest_sha256']==config['expected_index_manifest_sha256']
            assert result['binding']['knowledge_hierarchy_sha256']==hierarchy.hierarchy_sha256
            assert result['query_context']['layer1']['layer1_output_sha256']==job.layer1_output['content_sha256']
            validate_retrieval_search_context(result,benchmark_policy=policy)
            for name in ('units','operators'):
                evidence=result['ranking']['collections'][name]['dense_evidence']
                assert evidence['encoder_fingerprint_sha256']==config['expected_encoder_fingerprint_sha256']
        host._workflow_jobs={job.workflow_id:job}
        for node in ('requirement_semantic_plan_initial','semantic_action_plan_repair',
                     'requirement_semantic_plan_repair','requirement_semantic_plan_cross_layer_repair'):
            result=contexts['repair' if 'repair' in node else 'initial']
            original={**deepcopy(result['prompt_context']),'retrieval_search_binding':{
                'prompt_context_sha256':result['delivery']['prompt_context_sha256'],'phase':result['binding']['phase'],
                'candidate_id':result['binding']['candidate_id'],'proof_authority':'none'},
                'rejected_semantic_action_plan':base_plan(),'previous_candidate':{'protocol_id':'synthetic-native-e5'},
                'host_diagnostic':{'code':'missing_binding','path':'steps'}}
            host._model_call_context=SimpleNamespace(workflow_id=job.workflow_id,node=node)
            messages=structured_layer2_messages(host,[{'role':'system','content':'Host instructions.'},
                {'role':'user','content':json.dumps(original)}],{'type':'object'})
            sent=json.loads(messages[-1]['content'])
            assert validate_layer2_input(sent)==job.layer1_output
            assert sent['retrieval_context']['knowledge_content_layers']==result['prompt_context']['knowledge_content_layers']
            assert verify_native_retrieval_message(request_payload={'messages':messages},
                native_context=result,retrieval_payload=result['retrieval'])['passed']
        runtime.revalidate()
        write(path.parent/'hierarchy-revocations.json',{'schema_version':'sylph-tr.knowledge-hierarchy-revocations/1.0',
            'revoked_hierarchy_sha256':[hierarchy.hierarchy_sha256]})
        with pytest.raises(ValueError,match='hierarchy'):
            _workflow_retrieval_context(host,job,packet,_ports=ports)
    finally:
        runtime.close()

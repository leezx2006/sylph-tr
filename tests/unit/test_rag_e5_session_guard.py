"""Actual prepared E5 inference and execution-contract session boundaries."""
import importlib
import os
from pathlib import Path
import json
import shutil

import numpy as np
import pytest

@pytest.fixture
def encoder_module():
    return importlib.import_module('sylph_tr.rag.e5_encoder')

@pytest.fixture
def model():
    path=os.environ.get('SYLPH_TR_E5_MODEL_DIR')
    if not path:pytest.skip('Prepared local official E5 assets required')
    return Path(path)

def test_query_encoder_rejects_document_prefix_drift(encoder_module,model):
    encoder=encoder_module.E5CardEncoder(model,mode='query')
    encoder.prefix='passage: '
    try:
        with pytest.raises(ValueError,match='contract|prefix'):
            list(encoder.embed(['签名绑定消息'],batch_size=1))
    finally:
        close=getattr(encoder,'close',None)
        if close:close()

@pytest.mark.skipif(os.name!='nt',reason='Guarded Windows contract')
def test_query_checks_locked_identity_without_rehashing_assets(encoder_module,model,monkeypatch):
    encoder=encoder_module.E5CardEncoder(model,mode='query')
    def no_rescan(*_args,**_kwargs):raise AssertionError('query rescanned already locked assets')
    monkeypatch.setattr(encoder_module,'verify_model_artifacts',no_rescan)
    try:
        actual=list(encoder.embed(['签名绑定消息'],batch_size=1))
        assert np.asarray(actual).shape==(1,384)
        assert np.isfinite(actual).all()
        assert abs(np.linalg.norm(actual[0])-1)<1e-5
        assert encoder.revalidate_contract()==encoder.fingerprint
    finally:
        close=getattr(encoder,'close',None)
        if close:close()

def test_dependency_drift_rejected_before_next_inference(encoder_module,model,monkeypatch):
    encoder=encoder_module.E5CardEncoder(model,mode='query')
    original=encoder_module.importlib.metadata.version
    monkeypatch.setattr(encoder_module.importlib.metadata,'version',
        lambda name:'changed-version' if name=='onnxruntime' else original(name))
    try:
        with pytest.raises(ValueError,match='contract'):
            list(encoder.embed(['签名绑定消息'],batch_size=1))
    finally:
        close=getattr(encoder,'close',None)
        if close:close()

def test_closed_encoder_refuses_encoding(encoder_module,model):
    encoder=encoder_module.E5CardEncoder(model,mode='query')
    if not hasattr(encoder,'close'):pytest.fail('Query encoder does not yet release owned model handles')
    encoder.close();encoder.close()
    with pytest.raises(ValueError,match='closed'):
        list(encoder.embed(['签名绑定消息'],batch_size=1))

def test_loaded_tokenizer_vocabulary_change_is_rejected(encoder_module,model):
    with encoder_module.E5CardEncoder(model,mode='query') as encoder:
        encoder.tokenizer.add_tokens(['a-new-token-for-guard-drift-check'])
        with pytest.raises(ValueError,match='tokenizer|contract'):
            list(encoder.embed(['签名绑定消息'],batch_size=1))

@pytest.fixture(scope='module')
def native_index(tmp_path_factory):
    value=os.environ.get('SYLPH_TR_E5_MODEL_DIR')
    if not value:pytest.skip('Prepared local official E5 assets required')
    from sylph_tr.rag.card_vector_index import build_card_vector_index
    root=Path(__file__).resolve().parents[2]
    catalog=json.loads((root/'knowledge_base/rag_cards/development/candidate-56-event-message-source-conditions-v1-20261002.json').read_text(encoding='utf-8'))
    catalog['documents']=catalog['documents'][:2]
    base=tmp_path_factory.mktemp('real-e5-session')
    cache=base/'model'
    shutil.copytree(value,cache)
    index=base/'index'
    manifest=build_card_vector_index(catalog=catalog,namespace='development',output_dir=index,
        model_cache=cache,encoder_profile='e5-small',source_ledger_sha256=catalog['source_ledger_sha256'],
        temporary_parent=base,batch_size=4,threads=1)
    return cache,index,catalog,manifest

def open_engine(native_index):
    from sylph_tr.rag.card_vector_index import CardVectorIndex
    from sylph_tr.rag.card_query import CardIndexQueryEngine
    from sylph_tr.hashing import canonical_sha256
    cache,path,catalog,manifest=native_index
    index=CardVectorIndex(path,expected_catalog_sha256=canonical_sha256(catalog),
        expected_encoder_fingerprint=manifest['binding']['encoder_fingerprint'])
    return index,CardIndexQueryEngine(index,model_cache=cache,encoder_profile='e5-small')

@pytest.mark.skipif(os.name!='nt',reason='Windows real-query guard')
def test_real_query_engine_uses_owned_guard_and_closed_engine_rejects(native_index,monkeypatch):
    module=importlib.import_module('sylph_tr.rag.card_query')
    index,engine=open_engine(native_index)
    original=module.card_encoder_fingerprint
    def no_rescan(*_args,**_kwargs):raise AssertionError('query engine still rescans locked model assets')
    monkeypatch.setattr(module,'card_encoder_fingerprint',no_rescan)
    try:
        only={native_index[2]['documents'][0]['document_id']}
        hits=engine.search('验签密钥来源',allowed_document_ids=only,min_score=-1.)
        assert [hit['document_id'] for hit in hits]==list(only)
        engine.close()
        with pytest.raises(ValueError,match='closed'):
            engine.search('验签密钥来源',allowed_document_ids=set())
        with (native_index[0]/'onnx/model.onnx').open('r+b'):pass
    finally:
        monkeypatch.setattr(module,'card_encoder_fingerprint',original)
        if hasattr(engine,'close'):engine.close()
        index.close()

@pytest.mark.skipif(os.name!='nt',reason='Windows runtime model-file lifecycle')
def test_runtime_close_releases_query_encoder_files(native_index):
    from sylph_tr.rag.reviewed_card_runtime import ReviewedCardRuntime
    index,engine=open_engine(native_index)
    runtime=ReviewedCardRuntime(config={},snapshot=None,index=index,query_engine=engine,
        repository_root=Path('.'),config_path=Path('unused'),config_sha256='0'*64)
    try:
        runtime.close()
        with (native_index[0]/'onnx/model.onnx').open('r+b'):pass
    finally:
        if hasattr(engine,'close'):engine.close()
        index.close()

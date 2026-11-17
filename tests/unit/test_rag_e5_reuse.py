"""Synthetic vector fixtures protect development E5 reuse; no real model/gold."""
import hashlib
import importlib
import json
import numpy as np
import pytest
from sylph_tr.hashing import canonical_sha256

def candidate():
    return importlib.import_module('tools.rag.evaluate_e5_candidate')

@pytest.fixture
def reuse_case(tmp_path):
    folder = tmp_path / 'old-e5'
    folder.mkdir()
    views = [{'document_id':'card-a','view_id':'v0','text':'ok',
        'text_sha256':hashlib.sha256(b'ok').hexdigest(),'minilm_token_count':3,'card_sha256':'a'*64}]
    fingerprint = {'model_id':'intfloat/multilingual-e5-small','revision':'614241f622f53c4eeff9890bdc4f31cfecc418b3',
        'model_files_sha256':{'fixture':'0'*64},'runtime':{'fixture':'synthetic'},
        'document_prefix':'passage: ','query_prefix':'query: ','max_input_tokens':512,
        'pooling':'masked_mean','normalization':'L2','dimensions':384,'dtype':'float32','quantization':'none',
        'view_version':'sylph-tr.public-card-encoding-view/1.0'}
    row = {'vector_id':0,'document_id':'card-a','view_id':'v0','text_sha256':views[0]['text_sha256'],
        'e5_encoding_text_sha256':hashlib.sha256(b'passage: ok').hexdigest(),
        'minilm_token_count':3,'e5_token_count':5,'card_sha256':'a'*64}
    vector = np.zeros((1,384),dtype=np.float32)
    vector[0,0] = 1.
    np.save(folder / 'vectors.npy',vector,allow_pickle=False)
    (folder / 'views.jsonl').write_text(json.dumps(row)+'\n',encoding='utf-8')
    spec = {'catalog_sha256':'b'*64,'source_ledger_sha256':'c'*64,'index_manifest_sha256':'d'*64,
        'query_file_sha256':'new-query-file','allowed_document_ids':['card-a'],'view_count':1}
    manifest = {'schema_version':'sylph-tr.e5-development-experiment-index/1.0',
        'namespace':'development_experiment_pending_independent_review','formal_runtime_admission':False,
        'catalog_sha256':'b'*64,'source_ledger_sha256':'c'*64,'query_file_sha256':'old-query-file',
        'minilm_index_manifest_sha256':'d'*64,'comparison_spec_sha256':'e'*64,
        'encoder_fingerprint':fingerprint,'encoder_fingerprint_sha256':canonical_sha256(fingerprint),
        'card_count':1,'view_count':1,'document_token_count_max':5,'query_token_count_max':7,
        'index_files_sha256':{name:hashlib.sha256((folder / name).read_bytes()).hexdigest()
            for name in ('vectors.npy','views.jsonl')}}
    (folder / 'manifest.json').write_text(json.dumps(manifest),encoding='utf-8')
    return folder,views,fingerprint,spec,json.loads(json.dumps(manifest))

def load_case(case, **options):
    folder,views,fingerprint,spec,manifest = case
    return candidate().load_reusable_e5_vectors(folder,views=views,view_token_counts=[5],
        fingerprint=fingerprint,spec=spec,expected_manifest_sha256=canonical_sha256(manifest),**options)

def test_query_change_reuses_verified_document_vectors_and_marks_no_formal_admission(reuse_case):
    vectors,receipt = load_case(reuse_case)
    assert vectors.shape == (1,384) and vectors[0,0] == 1.
    assert receipt['embedded_vectors'] == 0 and receipt['reused_vectors'] == 1
    assert receipt['formal_runtime_admission'] is False

@pytest.mark.parametrize('field,value', [('text','changed'),('view_id','different'),
    ('card_sha256','f'*64),('minilm_token_count',4)])
def test_changed_current_view_cannot_reuse_old_vector(reuse_case,field,value):
    reuse_case[1][0][field] = value
    with pytest.raises(ValueError,match='reuse'):
        load_case(reuse_case)

@pytest.mark.parametrize('field,value', [('query_prefix','other: '),('max_input_tokens',128),
    ('normalization','none')])
def test_encoder_contract_change_cannot_reuse_old_vector(reuse_case,field,value):
    reuse_case[2][field] = value
    with pytest.raises(ValueError,match='reuse'):
        load_case(reuse_case)

def test_vector_corruption_is_fault_not_a_cache_miss(reuse_case):
    (reuse_case[0] / 'vectors.npy').write_bytes(b'corrupt')
    with pytest.raises(ValueError,match='reuse'):
        load_case(reuse_case)

def test_unpinned_cli_reuse_rejected_before_model_reads(tmp_path):
    args = [arg for name in ('catalog','source-ledger','queries','model-dir','index-dir',
        'spec','minilm-report','output-dir','report') for arg in ('--'+name,str(tmp_path/name))]
    with pytest.raises(ValueError,match='reuse'):
        candidate().main([*args,'--reuse-e5-index',str(tmp_path/'old-index')])

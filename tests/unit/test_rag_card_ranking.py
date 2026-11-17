from __future__ import annotations

import pytest
from copy import deepcopy

from sylph_tr.rag.ranking import rank_documents
from sylph_tr.rag.card_ranking import rank_card_subset, validate_card_ranking


def _fixture():
    cards = [{"document_id": "a", "text": "signature transcript"},
             {"document_id": "b", "text": "nonce replay protection"},
             {"document_id": "c", "text": "unrelated state"}]
    lexical = rank_documents(query="signature transcript", documents=cards,
                             id_key="document_id", mode="bm25_rrf")
    return cards, lexical


class FakeEngine:
    def __init__(self):
        self.allowed = []
        self.index = type("Index", (), {"manifest": {"binding": {"namespace": "formal"}}})()

    def search(self, query, *, allowed_document_ids, limit, min_score):
        self.allowed.append(set(allowed_document_ids))
        return [{"document_id": "b", "view_id": "v001", "score": 0.72,
                 "vector_id": 3}]


def test_dense_and_hybrid_rank_only_allowed_cards_and_keep_receipt() -> None:
    cards, lexical = _fixture()
    engine = FakeEngine()
    dense = rank_card_subset(lexical=lexical, documents=cards,
        query_texts={"A": "nonce replay"}, engine=engine, mode="dense",
        candidate_limit=3, min_score=0.4,
        index_manifest_sha256="1" * 64, encoder_fingerprint_sha256="2" * 64)
    assert engine.allowed == [{"a", "b", "c"}]
    assert dense["ordered_ids"][0] == "b"
    assert dense["ranked_candidates"][0]["score"] > 0
    assert validate_card_ranking(dense, lexical=lexical, allowed_document_ids={"a", "b", "c"})
    hybrid = rank_card_subset(lexical=lexical, documents=cards,
        query_texts={"A": "nonce replay"}, engine=engine, mode="bm25_dense_rrf",
        candidate_limit=3, min_score=0.4,
        index_manifest_sha256="1" * 64, encoder_fingerprint_sha256="2" * 64)
    assert hybrid["mode"] == "bm25_dense_rrf"
    assert validate_card_ranking(hybrid, lexical=lexical, allowed_document_ids={"a", "b", "c"})


def test_dense_ranking_rejects_index_hit_outside_allowed_set() -> None:
    cards, lexical = _fixture()
    class Bad(FakeEngine):
        def search(self, query, *, allowed_document_ids, limit, min_score):
            return [{"document_id": "forbidden", "view_id": "v000", "score": 0.9,
                     "vector_id": 0}]
    with pytest.raises(ValueError, match="allowed"):
        rank_card_subset(lexical=lexical, documents=cards,
            query_texts={"A": "test"}, engine=Bad(), mode="dense",
            candidate_limit=3, min_score=0.4,
            index_manifest_sha256="1" * 64, encoder_fingerprint_sha256="2" * 64)


@pytest.mark.parametrize('empty_text',['','   '])
def test_empty_public_projection_keeps_empty_dense_channel_without_encoding(empty_text):
    cards,lexical=_fixture()
    class Forbidden(FakeEngine):
        def search(self,*_args,**_kwargs):
            raise AssertionError('empty projection must never reach the encoder')
    result=rank_card_subset(lexical=lexical,documents=cards,
        query_texts={'interaction':empty_text},engine=Forbidden(),mode='dense',
        candidate_limit=3,min_score=0.4,index_manifest_sha256='1'*64,
        encoder_fingerprint_sha256='2'*64)
    channel=result['dense_evidence']['query_channels']['interaction']
    assert channel['hits']==[] and channel['encoding_skip_reason']=='empty_public_projection'
    assert all(row['score']==0 for row in result['ranked_candidates'])
    assert validate_card_ranking(result,lexical=lexical,allowed_document_ids={'a','b','c'})


def test_empty_public_projection_does_not_discard_other_dense_channels():
    cards,lexical=_fixture()
    result=rank_card_subset(lexical=lexical,documents=cards,
        query_texts={'interaction':'','state_and_threat':'nonce replay'},engine=FakeEngine(),mode='dense',
        candidate_limit=3,min_score=0.4,index_manifest_sha256='1'*64,
        encoder_fingerprint_sha256='2'*64)
    assert result['ranked_candidates'][0]['id']=='b'
    assert result['dense_evidence']['query_channels']['interaction']['hits']==[]
    assert result['dense_evidence']['query_channels']['state_and_threat']['hits'][0]['document_id']=='b'
    assert validate_card_ranking(result,lexical=lexical,allowed_document_ids={'a','b','c'})


@pytest.mark.parametrize('hit', [
    {'document_id':'b','score':0.399999},
    {'document_id':'b','score':float('nan')},
    {'document_id':'b','score':float('inf')},
    {'document_id':'b','score':1.1},
    {'document_id':'b','score':True},
    {'document_id':'b'},
    None,
])
def test_engine_cannot_promote_invalid_or_below_threshold_hit_into_positive_rrf(hit):
    # Ignoring the raw cosine allows a forbidden low score to acquire a positive RRF score.
    cards,lexical=_fixture()
    class Broken(FakeEngine):
        def search(self,*args,**kwargs):
            return [hit]
    with pytest.raises(ValueError,match='score|hit|threshold'):
        rank_card_subset(lexical=lexical,documents=cards,query_texts={'A':'nonce'},
            engine=Broken(),mode='dense',candidate_limit=3,min_score=.4,
            index_manifest_sha256='1'*64,encoder_fingerprint_sha256='2'*64)


@pytest.mark.parametrize('threshold', [-1.1,1.1])
def test_rank_entry_rejects_threshold_outside_cosine_domain_before_search(threshold):
    cards,lexical=_fixture()
    class Forbidden(FakeEngine):
        def search(self,*args,**kwargs):
            raise AssertionError('invalid threshold must not reach query encoding')
    with pytest.raises(ValueError,match='threshold|score'):
        rank_card_subset(lexical=lexical,documents=cards,query_texts={'A':'nonce'},
            engine=Forbidden(),mode='dense',candidate_limit=3,min_score=threshold,
            index_manifest_sha256='1'*64,encoder_fingerprint_sha256='2'*64)


@pytest.mark.parametrize('stage',['ranking','receipt'])
@pytest.mark.parametrize('mutation',['below_threshold','nan','too_large','missing_score','excess_hits','wrong_order'])
def test_dense_score_count_and_order_contract_survives_receipt_validation(stage,mutation):
    cards,lexical=_fixture()
    hits=[{'document_id':'b','score':.72},{'document_id':'c','score':.6}]
    if mutation=='below_threshold': hits[0]['score']=.1
    elif mutation=='nan': hits[0]['score']=float('nan')
    elif mutation=='too_large': hits[0]['score']=1.1
    elif mutation=='missing_score': del hits[0]['score']
    elif mutation=='excess_hits': hits.append({'document_id':'a','score':.5})
    elif mutation=='wrong_order': hits.reverse()
    class Broken(FakeEngine):
        def search(self,*args,**kwargs): return deepcopy(hits)
    with pytest.raises(ValueError,match='score|limit|hit|order|threshold'):
        if stage=='ranking':
            rank_card_subset(lexical=lexical,documents=cards,query_texts={'A':'nonce'},
                engine=Broken(),mode='dense',candidate_limit=2,min_score=.4,
                index_manifest_sha256='1'*64,encoder_fingerprint_sha256='2'*64)
        else:
            result=rank_card_subset(lexical=lexical,documents=cards,query_texts={'A':'nonce'},
                engine=FakeEngine(),mode='dense',candidate_limit=2,min_score=.4,
                index_manifest_sha256='1'*64,encoder_fingerprint_sha256='2'*64)
            result['dense_evidence']['query_channels']['A']['hits']=deepcopy(hits)
            validate_card_ranking(result,lexical=lexical,allowed_document_ids={'a','b','c'})


@pytest.mark.parametrize('field,value',[
    ('min_dense_score',.9),('candidate_limit',0),('rrf_k',61),
    ('weights',{'dense':2.}),('algorithm','invented'),
])
def test_receipt_cannot_claim_threshold_or_fusion_parameters_that_its_hits_do_not_obey(field,value):
    cards,lexical=_fixture()
    result=rank_card_subset(lexical=lexical,documents=cards,query_texts={'A':'nonce'},
        engine=FakeEngine(),mode='dense',candidate_limit=3,min_score=.4,
        index_manifest_sha256='1'*64,encoder_fingerprint_sha256='2'*64)
    result['parameters'][field]=value
    with pytest.raises(ValueError,match='parameter|threshold|score|limit'):
        validate_card_ranking(result,lexical=lexical,allowed_document_ids={'a','b','c'})


def test_equal_threshold_is_inclusive_and_float32_cosine_roundoff_is_not_a_fault():
    cards,lexical=_fixture()
    class Boundary(FakeEngine):
        def search(self,*args,**kwargs):
            return [{'document_id':'b','score':1.0000001192092896},{'document_id':'c','score':.4}]
    result=rank_card_subset(lexical=lexical,documents=cards,query_texts={'A':'nonce'},
        engine=Boundary(),mode='dense',candidate_limit=2,min_score=.4,
        index_manifest_sha256='1'*64,encoder_fingerprint_sha256='2'*64)
    assert result['ordered_ids'][:2]==['b','c']
    assert validate_card_ranking(result,lexical=lexical,allowed_document_ids={'a','b','c'})


@pytest.mark.parametrize('mode',['dense','bm25_dense_rrf'])
def test_valid_empty_dense_result_remains_empty_while_explicit_lexical_fusion_can_recommend(mode):
    cards,lexical=_fixture()
    class Empty(FakeEngine):
        def search(self,*args,**kwargs): return []
    result=rank_card_subset(lexical=lexical,documents=cards,query_texts={'A':'signature transcript'},
        engine=Empty(),mode=mode,candidate_limit=3,min_score=1.,
        index_manifest_sha256='1'*64,encoder_fingerprint_sha256='2'*64)
    assert result['channel_rankings']['dense']==[]
    positive=[row['id'] for row in result['ranked_candidates'] if row['score']>0]
    assert positive==(['a'] if mode=='bm25_dense_rrf' else [])
    assert validate_card_ranking(result,lexical=lexical,allowed_document_ids={'a','b','c'})

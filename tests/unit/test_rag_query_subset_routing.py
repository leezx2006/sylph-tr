"""Per-query route filters apply before BM25 statistics and exact dense search."""
from copy import deepcopy
from types import SimpleNamespace
from pathlib import Path
import os
import subprocess
import sys

import pytest

from sylph_tr.rag.ranking import rank_documents,rank_query_channels
from sylph_tr.rag.card_ranking import rank_card_subset,validate_card_ranking

DOCS=[{"document_id":"concept","text":"nonce unique concept"},
      {"document_id":"mechanism","text":"nonce challenge response"}]
QUERIES={"participants":{"natural_language":"nonce"},"interaction":{"natural_language":"nonce challenge"}}
ALLOWED={"participants":["concept"],"interaction":["mechanism"]}


def lexical():
    return rank_query_channels(queries=QUERIES,documents=DOCS,id_key="document_id",
        query_allowed_document_ids=ALLOWED)


def test_each_lexical_channel_uses_its_exact_prescreened_statistics():
    result=lexical()
    assert result["query_allowed_document_ids"]==ALLOWED
    for channel,index in (("participants",0),("interaction",1)):
        expected=rank_documents(query=QUERIES[channel],documents=[DOCS[index]],id_key="document_id")
        assert result["query_channels"][channel]==expected
    assert set(result["ordered_ids"])=={"concept","mechanism"}


@pytest.mark.parametrize("mode",["dense","bm25_dense_rrf"])
def test_dense_search_receives_same_per_query_allowed_set_as_lexical(mode):
    calls=[]
    def search(text,*,allowed_document_ids,limit,min_score):
        calls.append((text,set(allowed_document_ids)))
        return [{"document_id":identifier,"score":0.7} for identifier in sorted(allowed_document_ids)]
    engine=SimpleNamespace(index=SimpleNamespace(manifest={"binding":{"namespace":"formal"}}),search=search)
    base=lexical()
    result=rank_card_subset(lexical=base,documents=DOCS,query_texts={k:k for k in QUERIES},
        engine=engine,mode=mode,candidate_limit=20,min_score=0.4,index_manifest_sha256="a"*64,
        encoder_fingerprint_sha256="b"*64,query_allowed_document_ids=ALLOWED)
    assert dict(calls)=={k:set(v) for k,v in ALLOWED.items()}
    assert result["dense_evidence"]["query_allowed_document_ids"]==ALLOWED
    validate_card_ranking(result,lexical=base,allowed_document_ids={"concept","mechanism"},
        query_allowed_document_ids=ALLOWED)
    bad=deepcopy(result)
    bad["dense_evidence"]["query_channels"]["participants"]["hits"]=[{"document_id":"mechanism","score":0.7}]
    with pytest.raises(ValueError,match="disallowed|allowed|route"):
        validate_card_ranking(bad,lexical=base,allowed_document_ids={"concept","mechanism"},
            query_allowed_document_ids=ALLOWED)


@pytest.mark.parametrize("mapping",[{"participants":["concept"]},
    {"participants":["forbidden"],"interaction":["mechanism"]},
    {"participants":["concept","concept"],"interaction":["mechanism"]}])
def test_query_allowlists_are_exact_unique_and_host_subset_only(mapping):
    with pytest.raises(ValueError,match="query|subset|allowed"):
        rank_query_channels(queries=QUERIES,documents=DOCS,id_key="document_id",query_allowed_document_ids=mapping)


def test_pure_lexical_entry_does_not_import_neural_dependencies_after_hierarchy_addition():
    script='''import sys
class NoNeuralImports:
    def find_spec(self,fullname,path=None,target=None):
        if fullname.split('.')[0] in {'faiss','fastembed','onnxruntime'}:
            raise RuntimeError('Disabled neural dependency imported: '+fullname)
sys.meta_path.insert(0,NoNeuralImports())
from sylph_tr.rag.semantic_action_rag import build_ranked_semantic_action_retrieval
result=build_ranked_semantic_action_retrieval(natural_language='sign challenge',atomic_only=True,ranking_mode='bm25_rrf')
assert result['ranking']['mode']=='bm25_rrf'
print('Pure lexical semantic-action entry: no neural dependency imports.')
'''
    root=Path(__file__).resolve().parents[2]
    result=subprocess.run([sys.executable,"-c",script],cwd=root,
        env={**os.environ,"PYTHONPATH":str(root/"src"),"PYTHONDONTWRITEBYTECODE":"1"},
        text=True,encoding="utf-8",capture_output=True)
    assert result.returncode==0,result.stdout+result.stderr

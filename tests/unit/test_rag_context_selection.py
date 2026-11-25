"""Behavioral tests for complete mechanism admission and exact shared units."""
from copy import deepcopy
import hashlib
import json
import sqlite3

import pytest

from sylph_tr.rag.context_packages import ContextPackager
from sylph_tr.rag.context_selection import select_complete_context


def source_fixture(tmp_path, *, missing_producer=False, attached_lemma=False):
    text = ('theory T\nbegin\nbuiltins: hashing\n'
            'rule Make: [ Fr(x) ] --> [ State(x) ]\n'
            'rule Use: [ State(x) ] --[ Used(x) ]-> [ Out(x) ]\n'
            'rule Other: [ State(x) ] --> [ Out(h(x)) ]\n'
            'lemma Bound: "All x #i. Used(x)@i ==> Ex #j. OtherEvent(x)@j"\nend')
    digest = hashlib.sha256(text.encode()).hexdigest()
    root = {'chunk_id':'root', 'context_type':'code_example', 'source_path':'T.spthy',
            'source_sha256':digest, 'kind':'rule', 'text':'rule Use: [ State(x) ] --[ Used(x) ]-> [ Out(x) ]',
            'score':0.1, 'governance':{'document_id':'model:T','source_repository':'fixture'}}
    active = tmp_path/'knowledge_base/active'
    active.mkdir(parents=True)
    with sqlite3.connect(active/'tamarin_rag.sqlite3') as c:
        c.execute('CREATE TABLE chunks(metadata_json,source_path,source_sha256,chunk_id)')
        c.execute('INSERT INTO chunks VALUES(?,?,?,?)',(json.dumps(root),'T.spthy',digest,'root'))
        other={**root,'chunk_id':'other','text':'rule Other: [ State(x) ] --> [ Out(h(x)) ]'}
        c.execute('INSERT INTO chunks VALUES(?,?,?,?)',(json.dumps(other),'T.spthy',digest,'other'))
    edges=[('produces_fact','rule:Absent' if missing_producer else 'rule:Make','fact:State','State'),
           ('consumes_fact','fact:State','rule:Use','State'),
           ('consumes_fact','fact:State','rule:Other','State')]
    if attached_lemma:
        edges += [('emits_action','rule:Use','action:Used','Used'),
                  ('supports_lemma','action:Used','lemma:Bound','Used'),
                  ('supports_lemma','action:OtherEvent','lemma:Bound','OtherEvent')]
    with sqlite3.connect(active/'model_catalog.sqlite3') as c:
        c.execute('CREATE TABLE models(model_id,source_path,metadata_json)')
        c.execute('INSERT INTO models VALUES(?,?,?)',('T','T.spthy',json.dumps({'source_sha256':digest})))
        c.execute('CREATE TABLE dependency_edges(model_id,relation,from_node,to_node,symbol)')
        c.executemany('INSERT INTO dependency_edges VALUES(?,?,?,?,?)',[('T',*row) for row in edges])
    (tmp_path/'source.spthy').write_bytes(text.encode())
    manifest=tmp_path/'recovered.json'
    manifest.write_text(json.dumps({'sources':[{'status':'restored','path':'source.spthy',
        'source_path':'T.spthy','content_sha256':digest}]}),encoding='utf-8')
    return ContextPackager(tmp_path,'fixture',recovered_manifest=manifest),root,other


class Governed:
    def govern_hit(self, hit):
        return None if hit.get('forbidden') else deepcopy(hit)


def test_a_root_that_fits_does_not_make_an_omitted_mechanism_complete(tmp_path):
    packager,root,_=source_fixture(tmp_path)
    full=packager.package(root,token_budget=1000,require_complete=True)
    root_cost=full['context_package']['units'][0]['estimated_tokens']
    bounded=packager.package(root,token_budget=root_cost)
    strict=packager.package(root,token_budget=root_cost,require_complete=True)
    assert bounded['context_package']['eligible']
    assert bounded['context_package']['omitted_chunk_ids']
    assert not strict['context_package']['eligible']
    assert strict['context_package']['ineligibility_reason']=='catalog_dependency_closure_incomplete'


def test_shared_dependencies_are_bound_to_exact_preceding_source_units(tmp_path):
    packager,root,other=source_fixture(tmp_path)
    first=packager.package(root,token_budget=1000,require_complete=True)
    keys={u['unit_id'] for u in first['context_package']['units']}
    second=packager.package(other,token_budget=1000,shared_units=keys,require_complete=True)
    assert second['context_package']['eligible']
    assert second['context_package']['shared_unit_references']
    assert {u['unit_id'] for u in second['context_package']['shared_unit_references']} <= keys
    assert 'rule Make:' in first['text'] and 'rule Make:' not in second['text']
    assert 'rule Other:' in second['text']
    assert second['context_package']['mechanism_adoption_eligible'] is False


def test_attached_lemma_requires_all_its_event_producers(tmp_path):
    packager,root,_=source_fixture(tmp_path,attached_lemma=True)
    out=packager.package(root,token_budget=10000,require_complete=True)
    assert not out['context_package']['eligible']
    assert 'action:OtherEvent' in out['context_package']['unresolved_symbols']


@pytest.mark.parametrize('policy',['complete_ranked','complete_cost'])
def test_selection_never_uses_a_missing_producer_to_spend_less_budget(tmp_path,policy):
    packager,root,_=source_fixture(tmp_path,missing_producer=True)
    selected,used,counts,trace=select_complete_context([root],policy=policy,governance=Governed(),
        packager=packager,token_budget=1000,limit=8,model_chunk_cap=2,source_diversity=True)
    assert not selected and used==0
    assert counts['dependency_or_source_incomplete']==1
    assert trace[0]['reason']=='dependency_or_source_incomplete'


def test_union_budget_counts_shared_text_once_and_all_references_resolve(tmp_path):
    packager,root,other=source_fixture(tmp_path)
    full=packager.package(root,token_budget=1000,require_complete=True)
    other_full=packager.package(other,token_budget=1000,require_complete=True)
    separate_cost=sum(x['context_package']['estimated_tokens'] for x in (full,other_full))
    budget=separate_cost-5
    selected,used,_,_=select_complete_context([root,other],policy='complete_ranked',governance=Governed(),
        packager=packager,token_budget=budget,limit=8,model_chunk_cap=2,source_diversity=True)
    assert len(selected)==2 and used<=budget<separate_cost
    available=set()
    for hit in selected:
        p=hit['context_package']
        assert p['catalog_dependency_complete'] and not p['omitted_chunk_ids']
        assert all(u['unit_id'] in available for u in p['shared_unit_references'])
        available.update(u['unit_id'] for u in p['units'])


def test_source_rejection_precedes_dependency_loading(tmp_path):
    class NoReads:
        def package(self,*args,**kwargs):
            raise AssertionError('forbidden source read')
    selected,_,counts,_=select_complete_context([{'chunk_id':'x','forbidden':True}],
        policy='complete_ranked',governance=Governed(),packager=NoReads(),
        token_budget=1000,limit=8,model_chunk_cap=2,source_diversity=True)
    assert not selected and counts['source_governance']==1


def test_catalog_cost_cache_never_reuses_query_scores_or_mutable_receipts(tmp_path):
    packager,root,other=source_fixture(tmp_path)
    first=packager.catalog_package(root)
    first['context_package']['units'].clear()
    again=packager.catalog_package({**root,'score':42})
    assert again['score']==42 and again['context_package']['units']
    packager._catalog_cache_max_entries=1
    packager.catalog_package(other)
    assert len(packager._catalog_cache)==1
    assert packager._catalog_cache_bytes<=packager._catalog_cache_max_bytes

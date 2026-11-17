"""Catch inflated scores, missing audit rows, and stale source/candidate reviews."""
from copy import deepcopy
from importlib import import_module
import sys
from pathlib import Path
import pytest

sys.path.insert(0,str(Path(__file__).resolve().parents[2]/'tools/evaluation'))
from sylph_tr.hashing import canonical_sha256, text_sha256


def score(*args):
    try:module=import_module('layer1_experiment_metrics')
    except ModuleNotFoundError:pytest.fail('experiment metric implementation is absent')
    return module.summarize_audit(*args)


def sample():
    source='Alice signs N. Bob verifies the signature.'
    candidate={'structure':{'objects':[{'id':'Alice','kind':'role'}],
        'modules':{'cryptography':{'facts':[{'id':'sign','kind':'operation'},
                                         {'id':'verify','kind':'operation'}]}},
        'sections':{}}}
    gold={'source_sha256':text_sha256(source),'claims':[
        {'id':'c1','critical':True,'source_evidence':[{'start':0,'end':14,'quote':'Alice signs N.'}]},
        {'id':'c2','critical':True,'source_evidence':[{'start':15,'end':42,'quote':'Bob verifies the signature.'}]}]}
    audit={'source_sha256':text_sha256(source),'candidate_sha256':canonical_sha256(candidate),
        'reference_sha256':canonical_sha256(gold),'independent_source_review_completed':False,
        'claim_results':[
            {'claim_id':'c1','verdict':'preserved','evidence_paths':['/structure/modules/cryptography/facts/0'],'reason':'signs N'},
            {'claim_id':'c2','verdict':'partial','evidence_paths':[],'reason':'verification target not preserved'}],
        'fact_results':[
            {'path':'/structure/modules/cryptography/facts/0','verdict':'supported','reason':'source-backed'},
            {'path':'/structure/modules/cryptography/facts/1','verdict':'inconclusive','reason':'binding unclear'}],
        'object_results':[{'path':'/structure/objects/0','verdict':'supported','reason':'actor'}],
        'section_results':[]}
    return gold,audit,source,candidate


def test_partial_claim_is_not_counted_as_preserved():
    got=score(*sample())
    assert got['claims']=={'total':2,'preserved':1,'partial':1,'omitted':0,'inconclusive':0,'recall':0.5}
    assert got['critical_claims']['preserved']==1


def test_inconclusive_fact_has_a_precision_interval_not_an_automatic_pass():
    got=score(*sample())
    assert got['facts']['precision_lower']==0.5
    assert got['facts']['precision_upper']==1.0
    assert got['semantic_fidelity_passed'] is False


def test_zero_output_has_zero_recall_and_no_precision_value():
    gold,audit,source,_=sample();candidate=None
    audit.update(candidate_sha256=canonical_sha256(candidate),fact_results=[],object_results=[])
    for row in audit['claim_results']:row.update(verdict='omitted',evidence_paths=[])
    got=score(gold,audit,source,candidate)
    assert got['claims']['recall']==0
    assert got['facts']['precision_lower'] is None


@pytest.mark.parametrize('mutation',['source','candidate','gold','quote'])
def test_stale_bindings_or_invalid_source_quotes_are_rejected(mutation):
    gold,audit,source,candidate=sample()
    if mutation=='source':source+=' Changed.'
    if mutation=='candidate':candidate['structure']['objects'][0]['id']='Charlie'
    if mutation=='gold':gold['claims'][0]['critical']=False
    if mutation=='quote':
        gold['claims'][0]['source_evidence'][0]['quote']='Alice hashes N.'
        audit['reference_sha256']=canonical_sha256(gold)
    with pytest.raises(ValueError):score(gold,audit,source,candidate)


@pytest.mark.parametrize('bucket',['claim_results','fact_results','object_results'])
def test_missing_audit_rows_cannot_shrink_the_denominator(bucket):
    gold,audit,source,candidate=sample();audit[bucket].pop()
    with pytest.raises(ValueError):score(gold,audit,source,candidate)


def test_duplicate_rows_are_rejected():
    gold,audit,source,candidate=sample();audit['claim_results'].append(deepcopy(audit['claim_results'][0]))
    with pytest.raises(ValueError):score(gold,audit,source,candidate)


def test_claim_preservation_requires_real_candidate_evidence():
    gold,audit,source,candidate=sample();audit['claim_results'][0]['evidence_paths']=['/structure/missing']
    with pytest.raises(ValueError):score(gold,audit,source,candidate)


def trial_pair():
    base={'run_id':'p_r1','case_id':'p','repetition':1,'source_sha256':'s','reference_sha256':'g',
          'status':'provider_call_failed','first_pass_observed':False}
    retry={**base,'run_id':'p_r1_balance_resume1','original_trial_id':'p_r1',
           'status':'extraction_rejected','first_pass_observed':True}
    return base,retry


def test_balance_retry_replaces_only_an_unobserved_trial_without_adding_a_repetition():
    original,retry=trial_pair()
    got=import_module('layer1_experiment_metrics').select_trial_results([original],[retry])
    assert len(got)==1 and got[0]['run_id']==retry['run_id']
    assert original['status']=='provider_call_failed'


def test_retry_cannot_select_a_better_output_after_observing_the_original():
    original,retry=trial_pair();original.update(status='extraction_rejected',first_pass_observed=True)
    with pytest.raises(ValueError):import_module('layer1_experiment_metrics').select_trial_results([original],[retry])


def test_retry_with_changed_source_is_rejected():
    original,retry=trial_pair();retry['source_sha256']='different'
    with pytest.raises(ValueError):import_module('layer1_experiment_metrics').select_trial_results([original],[retry])


def test_duplicate_retry_cannot_inflate_trial_denominator():
    original,retry=trial_pair()
    with pytest.raises(ValueError):import_module('layer1_experiment_metrics').select_trial_results([original],[retry,retry])


def test_conditional_semantic_score_excludes_provider_unobserved_outputs():
    summary=score(*sample())
    observed={'measurement_status':'parsed_candidate','summary':summary}
    missing={'measurement_status':'no_parsed_candidate','summary':summary}
    got=import_module('layer1_experiment_metrics').combine_semantic_summaries([observed,missing])
    assert got['observed_candidates']==1 and got['excluded_no_candidate']==1
    assert got['claims']['total']==2 and got['claims']['recall']==0.5
    assert got['facts']['precision_lower']==0.5 and got['facts']['precision_upper']==1.0
    assert got['semantic_fidelity_passed'] is False

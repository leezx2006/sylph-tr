"""Behavioral contrasts across real requirement entrypoints, without inference."""
from copy import deepcopy
import json

import pytest

from sylph_tr.hashing import canonical_sha256
from sylph_tr.requirements.structured_requirement_review import (
    build_review, resolve_review, inherit_name_resolutions,
)
from unit.test_structured_requirement_review import semantic_proposal, review_request, SOURCE
from tools.evaluation.check_requirement_support import run


@pytest.mark.parametrize('subject', ['key', 'value', 'state'])
@pytest.mark.parametrize('malformed', [False, True])
def test_known_session_boundary_survives_unrelated_unknowns_and_schema_errors(subject, malformed):
    proposal = semantic_proposal()
    plan = proposal['semantic_plan']
    plan['authentications'][0]['verification_trust_source'] = None
    if malformed:
        plan['messages'][0]['fields'].append({'private_field': 'cannot_be_evidence'})
    if subject == 'key':
        plan['shared_keys'] = [dict(key_id='K1', owners=['Alice', 'Bob'], kind='initial',
                                   initialization='at_most_once', instance_scope='session')]
        target = 'shared_keys/K1'
    elif subject == 'value':
        plan['base_values'].append(dict(value_id='seed', kind='nonce', source='initial', source_role='Alice',
            initialization=dict(policy='at_most_once', instance_scope='session', holders=['Alice'])))
        target = 'base_values/seed'
    else:
        plan['states'][0].update(initial=True, initialization='at_most_once',
                                 initialization_scope='session', session_ref='challenge')
        target = 'states/PendingChallenge'
    if subject != 'state':
        proposal['provenance'].append(dict(target=target, quotes=[SOURCE]))
    before = deepcopy(proposal)
    draft = build_review(review_request(), proposal)
    assert proposal == before
    issues = [i for i in draft['issues'] if i['kind'] == 'unsupported_semantics' and i['target'].startswith(target)]
    assert len(issues) == 1
    issue = issues[0]
    assert issue['target'].endswith('scope')
    assert issue['recovery'] == 'review_support_boundary'
    assert issue['relation_context']['source_spans']
    assert not draft['accepted'] and not draft['semantic_fidelity_passed'] and not draft['ready_to_resolve']
    assert plan['authentications'][0]['verification_trust_source'] is None
    if malformed:
        assert issue['schema_rejected']
        assert draft['provenance'] == {}  # Display-only quotes gain no admission authority.


def test_missing_provisioning_is_an_actionable_unknown_not_a_protocol_error():
    proposal = semantic_proposal()
    proposal['semantic_plan']['base_values'].append(dict(value_id='seed', kind='nonce', source='initial', source_role='Alice'))
    proposal['provenance'].append(dict(target='base_values/seed', quotes=[SOURCE]))
    draft = build_review(review_request(), proposal)
    issue = next(i for i in draft['issues'] if i['code'] == 'requirement_plan.value_initialization_unknown')
    assert issue['kind'] == 'needs_clarification'
    assert issue['target'] == 'base_values/seed/initialization'
    assert issue['recovery'] == 'clarify_requirement'
    assert 'initialization' not in draft['semantic_plan']['base_values'][-1]
    result = resolve_review(draft, dict(draft_sha256=draft['draft_sha256'], confirmed=True, patches=[]))
    assert result['generation_input'] is None


def test_unsupported_declaration_retains_exact_source():
    proposal = semantic_proposal()
    proposal['semantic_plan']['shared_keys'] = [dict(key_id='K1', owners=['Alice', 'Bob'], kind='derived', derivation_ref='challenge')]
    proposal['provenance'].append(dict(target='shared_keys/K1', quotes=[SOURCE]))
    draft = build_review(review_request(), proposal)
    issue = next(i for i in draft['issues'] if i['kind'] == 'unsupported_semantics')
    assert issue['target'] == 'shared_keys/K1'
    assert issue['relation_context']['source_spans'][0]['quote'] == SOURCE
    assert not draft['ready_to_resolve']


@pytest.mark.parametrize('holders', [[{}], 'invalid_container', [None]])
def test_nested_invalid_holder_cannot_erase_known_scope_or_invent_provisioning(holders):
    proposal = semantic_proposal()
    declaration = dict(policy='at_most_once', instance_scope='session', holders=holders)
    proposal['semantic_plan']['base_values'].append(dict(value_id='seed', kind='nonce', source='initial',
        source_role='Alice', initialization=declaration))
    proposal['provenance'].append(dict(target='base_values/seed', quotes=[SOURCE]))
    draft = build_review(review_request(), proposal)
    assert draft['semantic_plan']['base_values'][-1]['initialization'] == declaration
    assert any(i['kind'] == 'unsupported_semantics' and i['target'] == 'base_values/seed/initialization/instance_scope'
               for i in draft['issues'])
    assert not any(i['code'] == 'requirement_plan.value_initialization_unknown' for i in draft['issues'])
    assert not draft['ready_to_resolve'] and not draft['accepted']


def test_recomputed_hash_cannot_restore_old_diagnostic_authority():
    draft = build_review(review_request(), semantic_proposal())
    draft['diagnostic_policy_version'] = 'sylph-tr.review-diagnostics/10.0'
    draft['draft_sha256'] = canonical_sha256({k: v for k, v in draft.items() if k != 'draft_sha256'})
    saved = json.dumps(draft)
    restored = json.loads(saved)
    with pytest.raises(ValueError, match='needs_revalidation'):
        resolve_review(restored, dict(draft_sha256=restored['draft_sha256'], confirmed=True, patches=[]))
    assert json.dumps(restored) == saved


@pytest.mark.parametrize('quotes', [['invented quote'], 'not an excerpt array', [SOURCE]])
def test_schema_rejected_citation_never_gains_provenance_or_uses_duplicate_addresses(quotes):
    proposal = semantic_proposal()
    proposal['semantic_plan']['shared_keys'] = [dict(key_id='K1', owners=['Alice', 'Bob'], kind='initial',
        initialization='at_most_once', instance_scope='session')]
    proposal['semantic_plan']['messages'][0]['fields'].append({})
    proposal['provenance'].extend([dict(target='shared_keys/K1', quotes=quotes),
                                  dict(target='shared_keys/K1', quotes=[SOURCE])])
    draft = build_review(review_request(), proposal)
    issue = next(i for i in draft['issues'] if i['kind'] == 'unsupported_semantics')
    assert not issue['relation_context']['source_spans']
    assert draft['provenance'] == {}
    assert not draft['ready_to_resolve']


def test_dependency_change_retains_only_independent_historical_confirmation():
    draft = build_review(review_request(), semantic_proposal())
    parent = resolve_review(draft, dict(draft_sha256=draft['draft_sha256'], confirmed=True, patches=[]))
    proposal = semantic_proposal()
    proposal['semantic_plan']['base_values'][2]['kind'] = 'nonce'
    child = build_review(review_request(), proposal)
    inherit_name_resolutions(parent, child)
    impact = child['confirmation_impact']
    assert 'roles/Alice' in impact['unchanged']
    assert 'base_values/challenge' in impact['needs_reconfirmation']
    assert 'security_intents/InjectiveAgreement' in impact['needs_reconfirmation']
    assert not child['accepted'] and not child['semantic_fidelity_passed']


def test_hand_authored_paired_support_matrix_matches_real_layers():
    report = run()
    assert report['passed'], {r['case_id']: r['mismatches'] for r in report['cases'] if r['mismatches']}
    cases = {r['case_id']: r for r in report['cases']}
    assert {r['category'] for r in report['cases']} >= {'legal', 'violates_requirement', 'unsupported', 'ambiguous', 'historical'}
    for name in ('supported_signature', 'paraphrase', 'irrelevant_wording', 'internal_identifier_rename'):
        assert cases[name]['stages']['independent_check']['status'] == 'accepted'
        assert cases[name]['stages']['final_acceptance']['status'] == 'blocked'
    assert cases['supported_signature']['stages']['compilation']['model_sha256'] == cases['paraphrase']['stages']['compilation']['model_sha256']
    assert cases['supported_signature']['source_sha256'] != cases['paraphrase']['source_sha256']
    for name in ('text_negation_requires_fidelity', 'text_role_swap_requires_fidelity'):
        assert cases[name]['natural_language_entailment'] == 'not_evaluated'
        assert cases[name]['stages']['clarification']['independent_fidelity_passed'] is False
    for version in ('1', '2'):
        assert cases['historical_v' + version]['stages']['elaboration']['status'] == 'accepted'
        assert cases['historical_v' + version]['stages']['canonical_admission']['status'] == 'rejected'


def test_internal_rename_changes_names_but_preserves_actual_rule_structure():
    from tools.evaluation.check_requirement_support import CORPUS, materialize
    from sylph_tr.requirements.requirement_semantic_plan import elaborate_requirement_semantic_plan
    from sylph_tr.generation.planning.semantic_action_plan import compile_semantic_action_plan
    corpus = json.loads(CORPUS.read_text(encoding='utf-8'))
    def actual(case_id):
        case = next(c for c in corpus['cases'] if c['id'] == case_id)
        value = materialize(case, corpus)
        env = elaborate_requirement_semantic_plan(value['requirement_semantic_plan'], source_text=value['source_text'])['requirement_environment']
        return compile_semantic_action_plan(value['semantic_action_plan'], env)['compiled_protocol']['codegen_units']
    original = json.dumps(actual('supported_signature'), sort_keys=True)
    renamed = json.dumps(actual('internal_identifier_rename'), sort_keys=True)
    assert original != renamed
    assert original == renamed.replace('sessionToken', 'challenge')

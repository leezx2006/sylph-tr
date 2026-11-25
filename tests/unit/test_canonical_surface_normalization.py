from copy import deepcopy
import re
import pytest
from unit.test_canonical_kernel_bridge import fixture
from sylph_tr.hashing import canonical_sha256, text_sha256
from sylph_tr.verification.canonical_kernel_bridge import lower_candidate
from sylph_tr.verification.canonical_source_obligations import check_source_obligations, BridgeRejected


def changed(projection, change):
    candidate=deepcopy(projection)
    c=candidate['compiled_protocol']
    c['model_spthy']=change(c['model_spthy'])
    c['model_sha256']=text_sha256(c['model_spthy'])
    c['external_model_candidate']=True
    return candidate


@pytest.mark.parametrize('variant', ['header_space','comments','theory_name'])
def test_actual_representation_preserves_original_identity_and_obligations(variant):
    env,plan,projection=fixture()
    def transform(text):
        if variant=='header_space': return text.replace('begin\n','begin\n\n')
        if variant=='comments': return '// public model\n'+text.replace('begin\n','begin\n/* comment: rule Fake: */\n')+'// trailing\n'
        return re.sub(r'^theory \w+', 'theory PublicDisplayName', text)
    candidate=changed(projection,transform)
    before=deepcopy(candidate)
    check_source_obligations(candidate,env,plan)
    lowered=lower_candidate(env,plan,projection=candidate)
    assert lowered['binding']['model_sha256']==text_sha256(candidate['compiled_protocol']['model_spthy'])
    assert candidate==before


def test_unmeasured_human_work_is_not_zero(tmp_path):
    import json
    from pathlib import Path
    from sylph_tr.evaluation.semantic_repair_study import prepare
    prepare(Path(__file__).resolve().parents[2], tmp_path/'prepared')
    row=json.loads((tmp_path/'prepared/result-template.json').read_text())
    assert row['human_interventions'] is None
    assert row['human_measurement']=='not_measured'

def alpha_candidate(env, plan, projection):
    from sylph_tr.requirements.semantic_action_environment import validate_requirement_environment
    from sylph_tr.verification.surface_normalization import VERSION, _rule_inventory
    c=changed(projection, lambda text: text)
    compiled=c['compiled_protocol']
    head,separator,tail=compiled['model_spthy'].partition('restriction ')
    head=re.sub(r'\bchallenge\b','local_nonce',head)
    head=re.sub(r'\bStep_([A-Za-z0-9_]+)(?=\s*:)',r'Display_\1',head)
    compiled['model_spthy']=head+separator+tail
    compiled['model_sha256']=text_sha256(compiled['model_spthy'])
    rows=[]
    for unit in compiled['codegen_units']:
        if unit['kind']!='rule': continue
        inventory=_rule_inventory(unit)
        binders=[dict(actual='local_nonce',canonical='challenge',sort=inventory['challenge'])] if 'challenge' in inventory else []
        rows.append(dict(actual=unit['name'].replace('Step_','Display_',1),canonical=unit['name'],binders=binders))
    compiled['surface_mapping']=dict(schema_version=VERSION,model_sha256=compiled['model_sha256'],
        environment_sha256=canonical_sha256(validate_requirement_environment(env).normalized),
        source_plan_sha256=canonical_sha256(plan),rules=rows)
    return c


def test_explicit_alpha_and_rule_identity_mapping_reaches_actual_kernel_gate():
    from unit.test_canonical_kernel_bridge import check
    from sylph_tr.verification.canonical_kernel_bridge import verify_report_binding
    env,plan,projection=fixture()
    candidate=alpha_candidate(env,plan,projection)
    frozen=deepcopy(candidate)
    check_source_obligations(candidate,env,plan)
    result=check(env,plan,candidate)
    assert result['status']=='passed'
    assert result['kernel_authority']=='test_double'
    assert not result['full_refinement_proved']
    assert verify_report_binding(result,candidate,env,plan)
    assert result['witness']['surface_normalization']['authority']=='checked_representation_mapping_only'
    assert candidate==frozen
    forged=deepcopy(result)
    forged['witness']['surface_normalization']['rules'][1]['canonical']='Unrelated'
    with pytest.raises(ValueError, match='numeric witness'):
        verify_report_binding(forged,candidate,env,plan)


@pytest.mark.parametrize('variant',['sort','capture','wrong_source','stale_bytes','collapse_rules','constants','persistence','event_order','guard','extra_restriction'])
def test_mapping_never_authorizes_semantic_changes(variant):
    from sylph_tr.verification.canonical_kernel_bridge import check_canonical_kernel
    env,plan,projection=fixture()
    c=alpha_candidate(env,plan,projection)
    compiled=c['compiled_protocol']; mapping=compiled['surface_mapping']
    binder=next(row['binders'][0] for row in mapping['rules'] if row['binders'])
    if variant=='sort': binder['sort']='message' if binder['sort']=='fresh' else 'fresh'
    elif variant=='capture':
        row=next(row for row in mapping['rules'] if row['canonical']=='Step_AliceResponse')
        row['binders'][0]['canonical']='auth_transcript'
    elif variant=='wrong_source': mapping['source_plan_sha256']='0'*64
    elif variant=='stale_bytes': compiled['model_spthy']+='\n'
    elif variant=='collapse_rules': mapping['rules'][1]['canonical']=mapping['rules'][0]['canonical']
    else:
        text=compiled['model_spthy']
        if variant=='constants': text=text.replace("'alice_id'", "'bob_id'",1)
        elif variant=='persistence': text=text.replace('State_PendingChallenge(', '!State_PendingChallenge(',1)
        elif variant=='event_order':
            text=text.replace("Event_AliceRunning('alice_id', 'bob_id'", "Event_AliceRunning('bob_id', 'alice_id'",1)
        elif variant=='guard': text=text.replace('Eq(verified_auth, true)', 'Eq(verified_auth, false)')
        else: text=text.replace('\nend', '\nrestriction Extra:\n  "F"\n\nend')
        assert text!=compiled['model_spthy'], variant
        compiled['model_spthy']=text
        mapping['model_sha256']=text_sha256(text)
        from sylph_tr.verification.canonical_formula_surface import actual_units
        compiled['codegen_units']=actual_units({'model_spthy':text},env['protocol_id'])[0]
    compiled['model_sha256']=text_sha256(compiled['model_spthy'])
    # No external kernel may be reached for any malformed mapping/deviation.
    class Forbidden:
        def evaluate_bool_checked(self,*a,**k): pytest.fail('invalid candidate reached kernel')
    result=check_canonical_kernel(c,env,plan,kernel=Forbidden())
    assert result['status'] in {'rejected','unsupported'}
    assert not result['passed']
    if variant in {'constants','persistence','guard'}:
        assert result['diagnostics'][0]['code']=='source.event_compilation'
    elif variant=='event_order':
        assert result['diagnostics'][0]['code']=='source.fact_inventory'
    elif variant=='extra_restriction':
        assert result['diagnostics'][0]['code']=='model.restriction'


def test_comment_lexer_preserves_quoted_atoms_and_rejects_unclosed_comments():
    from sylph_tr.verification.surface_trivia import mask_comments
    text="'a/*b*/' // hidden\n/* header */ 'https://example.org'"
    masked=mask_comments(text)
    assert len(masked)==len(text) and masked.count('\n')==1
    assert "'a/*b*/'" in masked and "'https://example.org'" in masked
    with pytest.raises(ValueError, match='comment'): mask_comments('/* open')
    with pytest.raises(ValueError, match='comment'): mask_comments('/* nested /* */')


@pytest.mark.parametrize('replacement', ['~chal lenge', '~chal/* boundary */lenge', 'p/* boundary */k('])
def test_trivia_cannot_join_distinct_identifier_tokens(replacement):
    from sylph_tr.verification.tamarin_surface_parser import TamarinSurfaceError
    env,plan,projection=fixture()
    original='pk(' if replacement.startswith('p') else '~challenge'
    candidate=changed(projection, lambda t:t.replace(original,replacement,1))
    assert candidate['compiled_protocol']['model_spthy']!=projection['compiled_protocol']['model_spthy']
    with pytest.raises((TamarinSurfaceError, BridgeRejected), match='term|syntax'):
        lower_candidate(env,plan,projection=candidate)


def test_comment_delimiters_do_not_spend_term_depth_budget():
    env,plan,projection=fixture()
    candidate=changed(projection, lambda t:'// '+('('*100)+'\n'+t.replace('pk(', 'pk/* between tokens */( '))
    actual=lower_candidate(env,plan,projection=candidate)
    reference=lower_candidate(env,plan,projection=projection)
    assert actual['witness']['surface']==reference['witness']['surface']
    assert actual['binding']['model_sha256']!=reference['binding']['model_sha256']


def test_let_header_cannot_silently_discard_trailing_tokens():
    from sylph_tr.verification.tamarin_surface_parser import TamarinSurfaceError
    env,plan,projection=fixture()
    candidate=changed(projection, lambda t:t.replace('  let\n','  let UNCONSUMED\n',1))
    assert candidate['compiled_protocol']['model_spthy']!=projection['compiled_protocol']['model_spthy']
    with pytest.raises((TamarinSurfaceError, BridgeRejected), match='let'):
        lower_candidate(env,plan,projection=candidate)
    control=changed(projection, lambda t:t.replace('  let\n','  let // supported comment\n',1))
    lower_candidate(env,plan,projection=control)


def test_unparsed_representation_is_not_a_semantic_or_tool_failure():
    from sylph_tr.verification.canonical_kernel_bridge import check_canonical_kernel, verify_report_binding
    env,plan,projection=fixture()
    candidate=changed(projection, lambda t:t.replace('  let\n', '  let UNCONSUMED\n',1))
    class Forbidden:
        def evaluate_bool_checked(self,*a,**k): pytest.fail('unparsed input reached kernel')
    result=check_canonical_kernel(candidate,env,plan,kernel=Forbidden())
    assert result['status']=='unsupported'
    assert result['diagnostics'][0]['code']=='surface.unparsed_representation'
    assert 'kernel_execution' not in result
    assert verify_report_binding(result,candidate,env,plan)


def test_changed_crypto_declarations_cannot_hide_behind_equal_rule_metadata():
    from sylph_tr.verification.canonical_kernel_bridge import check_canonical_kernel
    env,plan,projection=fixture()
    candidate=changed(projection, lambda t:t.replace('builtins: signing','functions: mac/2'))
    class Forbidden:
        def evaluate_bool_checked(self,*a,**k): pytest.fail('changed crypto declaration reached kernel')
    result=check_canonical_kernel(candidate,env,plan,kernel=Forbidden())
    assert result['status']=='rejected'
    assert result['diagnostics'][0]['code']=='model.crypto_declarations'

@pytest.mark.real_lean
def test_actual_alpha_inventory_has_closed_lean_evidence(tmp_path):
    import json
    from sylph_tr.verification.canonical_kernel_bridge import check_canonical_kernel, verify_report_binding, _declarations
    from sylph_tr.verification.lean_kernel_client import render_probe_source
    env,plan,projection=fixture()
    candidate=alpha_candidate(env,plan,projection)
    material=lower_candidate(env,plan,projection=candidate)
    source=render_probe_source(_declarations(material['state'],material['witness']), 'true')
    assert 'theorem actualAlphaSameLowering' in source
    assert material['witness']['actual_numeric_surface']==material['witness']['surface']
    result=check_canonical_kernel(candidate,env,plan)
    assert result['status']=='passed',result['diagnostics']
    assert result['kernel_authority']=='lean_kernel'
    assert not result['full_refinement_proved'] and not result['protocol_security_proved']
    assert verify_report_binding(result,candidate,env,plan)
    (tmp_path/'alpha-instance.lean').write_text(source,encoding='utf-8')
    (tmp_path/'alpha-result.json').write_text(json.dumps(result,indent=2),encoding='utf-8')

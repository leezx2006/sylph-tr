"""Frozen generation controls and source-led, preliminary evaluation.

This module validates supplied decisions; it does not decide English entailment
or grant production review authority. No function makes a provider call.
"""
from collections import Counter
from copy import deepcopy

from sylph_tr.hashing import canonical_sha256, text_sha256
from sylph_tr.requirements.object_registry import validate_registry
from layer1_semantic_evaluation import VERDICTS, validate_rows, aggregate_rows, verified_edges

VERSION = 'sylph-tr.layer1-controlled-comparison/1.0'
EXECUTED = {'executed_candidate', 'executed_no_candidate'}
RULES = {
    'reference_authority': 'model_assisted_source_interpretation_not_independent_gold',
    'verdicts': { 'preserved': 'All declared meaning retained in actual fields/relations.',
        'partial': 'Some meaning retained; identify missing facets.',
        'omitted': 'Required meaning absent from a readable candidate.',
        'changed': 'Object, condition, direction, strength or scope changed.',
        'unsupported': 'Unsupported assertion or interpretation added.',
        'context_insufficient': 'Input lacks necessary context.',
        'representation_unsupported': 'Current contract cannot carry the meaning.',
        'undecided': 'A disputed meaning still needs adjudication.',
        'unavailable': 'Execution occurred but no readable candidate exists.'},
    'planned_but_not_executed': 'Do not score as unavailable or omission.',
    'semantic_accuracy_without_independent_review': None,
    'preservation_evidence': 'Real candidate fields/relations and retained facets, not quotes or model accounting alone.',
    'treatment': 'G1 source checklist plus accounting plus output wrapper; joint treatment, not checklist-only causality.',
    'primary_denominator': 'Source-led frozen units; failed outputs stay in execution/availability totals.',
    'repair_selection': {'production': 'Existing deterministic authorization and diagnostic order.',
        'isolated': 'After persisting first assessment; sort source position/code/sorted paths/item ID; inspect first ten eligible items, try their first existing leaf/cell path, select first legal host task. No semantic-optimality claim.',
        'scope': 'Existing leaf/cell permissions; no additions or removals from automatic selection.',
        'max_root_rounds': 2, 'unconfirmed_authority': 'isolated_only'},
    'error_verdicts_for_repair': ['omitted','changed','unsupported'],
    'context_or_representation_resolution': 'Report separately; never automatically count as error correction.',
    'historical_results': 'Background only; not treatment outcomes or new control responses.',
    'data_role': 'Development evaluation; not unseen-protocol blind test.',
}


def _bound(body, field):
    return body.get(field) == canonical_sha256({k:v for k,v in body.items() if k != field})


def validate_plan(plan):
    if plan.get('schema_version') != VERSION or not _bound(plan, 'plan_sha256'):
        raise ValueError('comparison.binding: changed experiment plan')
    if plan.get('authorized_provider_attempts') != 0:
        raise ValueError('comparison.authority: authorization is separate from the zero-budget frozen plan')
    return plan


def audit_template(plan, run):
    case = next(c for c in plan['cases'] if c['case_id'] == run['case_id'])
    unavailable = run['status'] == 'executed_no_candidate'
    return [{'unit_id': u['unit_id'], 'source_sha256': case['source_sha256'],
        'candidate_sha256': run.get('candidate_sha256'), 'important': u['important'],
        'verdict': 'unavailable' if unavailable else None,
        'reason': 'Executed; no readable candidate returned.' if unavailable else '',
        'evidence_paths': [], 'preserved_facets': [], 'missing_or_changed_facets': [],
        'authority': 'model_assisted_preliminary', 'human_decision': None}
        for u in case['units']]


def freeze_plan(cases, *, code_versions):
    ids = [c['case_id'] for c in cases]
    if not cases or len(ids) != len(set(ids)):
        raise ValueError('comparison.duplicate: nonempty distinct cases required')
    controlled, schedule = [], []
    models = set()
    for index, original in enumerate(cases):
        c = deepcopy(original); source = c['request']['natural_language']
        if c['source_sha256'] != text_sha256(source):
            raise ValueError('comparison.source: stale pinned source')
        if any(u.get('human_decision') is not None or
               u.get('reference_authority') != RULES['reference_authority'] for u in c['units']):
            raise ValueError('comparison.authority: keep preliminary reference and human review separate')
        if not c['units']:
            raise ValueError('comparison.coverage: source-led units required')
        dummy = {'case_id': c['case_id'], 'status': 'executed_no_candidate',
                 'candidate_sha256': canonical_sha256(None)}
        preliminary = {'cases': [c]}
        validate_rows(c['units'], audit_template(preliminary, dummy), source, None)
        request = c['request']
        if request.get('provider') != 'deepseek' or request.get('task_mode') != 'model_existing':
            raise ValueError('comparison.control: existing-protocol DeepSeek request required')
        request.update(outline_format='structured_v2_3', source_agreement_gate=False,
                       object_registry_gate=True, confirm_model_calls=True)
        request.pop('execution_mode', None)
        models.add((request['provider'], request['model']))
        if c['registry'] is None:
            c['registry_status'] = 'missing'
        else:
            validate_registry(c['registry'], source)
            c['registry_status'] = 'frozen_historical_unreviewed'
        c['registry_control_sha256'] = canonical_sha256(c['registry'])
        c['units_sha256'] = canonical_sha256(c['units'])
        c['request_sha256'] = canonical_sha256(request)
        controlled.append(c)
        order = ('G0','G1') if index % 2 == 0 else ('G1','G0')
        for arm in order:
            schedule.append({'sample_id': c['case_id']+'--'+arm,
                'case_id': c['case_id'], 'protocol': c['protocol'], 'arm': arm,
                'statement_generation_mode': 'off' if arm == 'G0' else 'on',
                'source_sha256': c['source_sha256'], 'request_sha256': c['request_sha256'],
                'registry_sha256': c['registry_control_sha256'], 'units_sha256': c['units_sha256'],
                'sequence': len(schedule)+1})
    if len(models) != 1:
        raise ValueError('comparison.control: freeze one common provider/model')
    plan = {'schema_version': VERSION, 'cases': controlled, 'schedule': schedule,
        'code_versions': dict(code_versions), 'rules': deepcopy(RULES),
        'rules_sha256': canonical_sha256(RULES), 'provider_model': list(next(iter(models))),
        'planned_first_outputs': len(schedule),
        'evaluation_unit_denominator_per_arm': sum(len(c['units']) for c in controlled),
        'important_unit_denominator_per_arm': sum(u['important'] for c in controlled for u in c['units']),
        'repeat_count': 1, 'selection_rule': 'All frozen cases; inventory order; alternating arm order.',
        'authorized_provider_attempts': 0, 'authorized_fee_cny': 0,
        'max_provider_attempts_proposed': 3*len(schedule),
        'call_breakdown_proposed': {'frozen_object_controls_new_calls': 0,
            'source_model_screening': 0, 'first_generations': len(schedule),
            'production_and_isolated_repairs_shared_maximum': 2*len(schedule),
            'extra_transport_retries': 0},
        'generation_parameters': {'temperature': 0, 'max_tokens': 32000, 'timeout_seconds': 180,
            'response_format':'json_object','strict_provider_schema':False},
        'new_model_effect': 'not_executed', 'independent_reference': False}
    plan['plan_sha256'] = canonical_sha256(plan)
    return plan


def blank_runs(plan):
    validate_plan(plan)
    return [{**deepcopy(s), 'plan_sha256': plan['plan_sha256'], 'status': 'not_executed',
        'candidate': None, 'candidate_sha256': None, 'external_provider_calls': 0,
        'provider_evidence_verified': False, 'elapsed_seconds': None, 'usage': None,
        'cost_cny': None, 'origin': 'prepared_only', 'repairs': []}
        for s in plan['schedule']]


def summarize(plan, runs, audits):
    validate_plan(plan)
    expected = {s['sample_id']:s for s in plan['schedule']}
    if len(runs) != len(expected) or {r['sample_id'] for r in runs} != set(expected):
        raise ValueError('comparison.coverage: preserve all planned trials exactly once')
    by_run = {}
    for r in runs:
        planned = expected[r['sample_id']]
        if (r.get('plan_sha256') != plan['plan_sha256']
                or any(r.get(k) != planned[k] for k in planned)
                or r['status'] not in EXECUTED|{'not_executed','prerequisite_missing'}):
            raise ValueError('comparison.binding: stale or altered trial')
        if r['status'] in EXECUTED and r['candidate_sha256'] != canonical_sha256(r['candidate']):
            raise ValueError('comparison.binding: changed output candidate')
        if (r['status'] == 'executed_candidate') != (r['candidate'] is not None):
            raise ValueError('comparison.availability: candidate and status disagree')
        by_run[r['sample_id']] = r
    audited, all_rows = set(), []
    for audit in audits:
        rid = audit['sample_id']
        if rid in audited or rid not in by_run or by_run[rid]['status'] not in EXECUTED:
            raise ValueError('comparison.coverage: assessment needs one executed parent')
        run = by_run[rid]; case = next(c for c in plan['cases'] if c['case_id'] == run['case_id'])
        validate_rows(case['units'], audit['rows'], case['request']['natural_language'], run['candidate'])
        audited.add(rid); all_rows.extend(audit['rows'])
    protocols = {}
    for c in plan['cases']:
        p = protocols.setdefault(c['protocol'], {'planned':0,'executed':0,'failed':0,'awaiting_assessment':0})
        these = [r for r in runs if r['case_id'] == c['case_id']]
        p['planned'] += len(these)
        p['executed'] += sum(r['status'] in EXECUTED for r in these)
        p['failed'] += sum(r['status'] == 'executed_no_candidate' for r in these)
        p['awaiting_assessment'] += sum(r['status'] in EXECUTED and r['sample_id'] not in audited for r in these)
    by_arm = {}
    for arm in ('G0','G1'):
        ids = {r['sample_id'] for r in runs if r['arm'] == arm}
        rows = [row for a in audits if a['sample_id'] in ids for row in a['rows']]
        by_arm[arm] = {'planned_outputs': len(ids), 'assessed_outputs': len(ids & audited),
            'source_unit_denominator_planned': plan['evaluation_unit_denominator_per_arm'],
            'counts': aggregate_rows(rows) if rows else None}
    calls=lambda r:r.get('external_provider_calls',0)+r.get('repair_external_provider_calls',0)
    verified_calls=sum(calls(r) for r in runs if r.get('provider_evidence_verified'))
    gain=[]
    for case in plan['cases']:
        paired=[r for r in runs if r['case_id']==case['case_id']]
        if all(r['sample_id'] in audited and r.get('origin')=='real_provider' and
               r.get('provider_evidence_verified') for r in paired):
            counts={r['arm']:aggregate_rows(next(a['rows'] for a in audits if a['sample_id']==r['sample_id'])) for r in paired}
            gain.append({'case_id':case['case_id'],'counts':counts,
                'preserved_unit_difference_G1_minus_G0':counts['G1']['all_units']['preserved']-counts['G0']['all_units']['preserved']})
    return {'plan_sha256':plan['plan_sha256'],'planned_first_outputs':len(runs),
        'executed_first_outputs':sum(r['status'] in EXECUTED for r in runs),
        'not_executed_first_outputs':sum(r['status'] not in EXECUTED for r in runs),
        'failed_first_outputs':sum(r['status']=='executed_no_candidate' for r in runs),
        'assessed_first_outputs':len(audited), 'semantic_unit_counts':aggregate_rows(all_rows) if all_rows else None,
        'protocols':protocols, 'arms':by_arm,
        'external_provider_calls':verified_calls,
        'unverified_declared_provider_calls':sum(calls(r) for r in runs if not r.get('provider_evidence_verified')),
        'cost_cny':None if verified_calls else 0,
        'cost_basis':'No provider invoice received; reservations are reported separately.',
        'elapsed_seconds_observed':sum(r.get('elapsed_seconds') or 0 for r in runs)+sum(r.get('repair_elapsed_seconds') or 0 for r in runs),
        'generation_gain':{'paired_inputs':len(gain),'planned_inputs':len(plan['cases']),
            'source':'model_assisted_preliminary','pairs':gain,'joint_treatment_only':True} if gain else None,
        'automatic_repair_gain':None,
        'independent_semantic_accuracy':None,'semantic_fidelity_passed':False,
        'limit':'Supplied model-assisted assessments only. No automatic entailment or authority promotion.'}


def verified_repair_pairs(plan,run):
    """Check recorded ancestry/receipts; hashes do not certify English meaning."""
    validate_plan(plan)
    case=next(c for c in plan['cases'] if c['case_id']==run['case_id'])
    if run.get('plan_sha256')!=plan['plan_sha256']:
        raise ValueError('comparison.binding: parent belongs to another plan')
    first=run.get('first_record',{})
    known={run.get('candidate_sha256'):('extraction-0',run.get('candidate'))}
    repairs=run.get('repairs',[]);pairs=[];rejected=[]
    records=[first,*[r for r in repairs if r.get('role')=='automatic_repair']]
    edges=verified_edges(records,case['source_sha256'])
    for row in repairs:
        origin=row.get('origin');stage=row.get('stage_id','unknown')
        if origin not in {'real_provider','provider_double'}:
            rejected.append({'stage_id':stage,'reason':'Non-model origin; excluded from automatic model repair.'});continue
        if row.get('role')=='automatic_repair':
            edge=next((e for e in edges if e['child_attempt_sha256']==row.get('attempt_sha256')),None)
            if edge is None:
                rejected.append({'stage_id':stage,'reason':'No applied production receipt/ancestry.'});continue
            parent_hash=edge['parent_candidate_sha256'];child_hash=edge['child_candidate_sha256']
            patch_hash=edge['patch_sha256'];child=row['candidate'];kind='production'
        elif row.get('role')=='isolated_model_repair':
            host=row.get('host_result',{});prepared=row.get('prepared',{});proposal=row.get('proposal',{})
            ctx=prepared.get('context',{});receipt=host.get('receipt',{})
            parent_hash=host.get('parent_candidate_sha256');child_hash=host.get('candidate_sha256')
            patch_hash=proposal.get('patch_sha256');child=host.get('candidate');kind='isolated'
            valid=(host.get('status')=='applied_isolated' and _bound(host,'result_sha256')
                and _bound(prepared,'prepared_sha256') and _bound(ctx,'context_sha256')
                and proposal.get('origin')=='provider_response' and isinstance(row.get('raw_result'),dict)
                and canonical_sha256(prepared.get('parent'))==parent_hash
                and canonical_sha256(child)==child_hash and canonical_sha256(proposal.get('patch'))==patch_hash
                and host.get('prepared_sha256')==prepared.get('prepared_sha256')
                and host.get('patch_sha256')==patch_hash and receipt.get('patch_sha256')==patch_hash
                and proposal.get('patch',{}).get('context_sha256')==ctx.get('context_sha256')
                and text_sha256(prepared.get('source',''))==case['source_sha256']
                and ctx.get('source_sha256')==receipt.get('source_sha256')==case['source_sha256']
                and ctx.get('parent_candidate_sha256')==receipt.get('parent_candidate_sha256')==parent_hash
                and receipt.get('candidate_sha256')==child_hash
                and receipt.get('original_response_sha256')==ctx.get('original_response_sha256')
                ==canonical_sha256(prepared.get('original_response'))
                and receipt.get('allowed_scope_sha256')==ctx.get('allowed_scope_sha256')
                and host.get('handoff_authorized') is False and host.get('human_decision') is None)
            if not valid:
                rejected.append({'stage_id':stage,'reason':'No bound applied isolated receipt/permissions/source.'});continue
        else:
            rejected.append({'stage_id':stage,'reason':'Not an automatic repair stage.'});continue
        if parent_hash not in known or canonical_sha256(known[parent_hash][1])!=parent_hash:
            rejected.append({'stage_id':stage,'reason':'Parent is not reachable from this first extraction.'});continue
        parent_stage,parent=known[parent_hash]
        pairs.append({'sample_id':run['sample_id'],'parent_stage_id':parent_stage,'child_stage_id':stage,
            'parent_candidate_sha256':parent_hash,'child_candidate_sha256':child_hash,
            'parent_candidate':deepcopy(parent),'child_candidate':deepcopy(child),'patch_sha256':patch_hash,
            'origin':origin,'kind':kind,'mechanical_applied':True,'semantic_fidelity_passed':False})
        known[child_hash]=(stage,child)
    return {'pairs':pairs,'rejected_pairing':rejected,'attempts':len(repairs)}


def summarize_repairs(plan,runs,audits):
    """Compare supplied before/after judgments; never generate audit answers."""
    lookup={}
    for a in audits:
        key=(a['sample_id'],a['stage_id'])
        if key in lookup:raise ValueError('comparison.coverage: duplicate stage assessment')
        lookup[key]=a['rows']
    pairs=[];rejections=[];attempts=0;transitions=Counter();details=[]
    evaluated_keys=set()
    for run in runs:
        case=next(c for c in plan['cases'] if c['case_id']==run['case_id'])
        checked=verified_repair_pairs(plan,run);pairs.extend(checked['pairs'])
        rejections.extend({'sample_id':run['sample_id'],**r} for r in checked['rejected_pairing']);attempts+=checked['attempts']
        for pair in checked['pairs']:
            keys=[(run['sample_id'],pair['parent_stage_id']),(run['sample_id'],pair['child_stage_id'])]
            if not all(k in lookup for k in keys):continue
            before,after=(lookup[k] for k in keys)
            for key,rows,candidate in zip(keys,(before,after),(pair['parent_candidate'],pair['child_candidate'])):
                validate_rows(case['units'],rows,case['request']['natural_language'],candidate);evaluated_keys.add(key)
            transitions['assessed_pairs']+=1
            b={r['unit_id']:r for r in before}
            for row in after:
                old=b[row['unit_id']]['verdict'];new=row['verdict'];transitions['paired_source_units']+=1
                if old=='preserved' and new=='preserved':transitions['previously_preserved_kept']+=1
                if old!='preserved' and new=='preserved':transitions['improved_to_preserved']+=1
                if old=='preserved' and new!='preserved':transitions['previously_preserved_lost']+=1
                if old not in {'omitted','changed','unsupported'} and new in {'omitted','changed','unsupported'}:
                    transitions['new_error_verdict']+=1
                if old in {'omitted','changed','unsupported'} and new=='preserved':transitions['error_to_preserved']+=1
                if new in {'partial','omitted','changed','unsupported'}:transitions['remaining_nonpreserved']+=1
                if new in {'undecided','context_insufficient','representation_unsupported'}:transitions['uncertain_or_limited']+=1
                details.append({'sample_id':run['sample_id'],'child_stage_id':pair['child_stage_id'],
                    'unit_id':row['unit_id'],'before':old,'after':new,'origin':pair['origin']})
    if set(lookup)-evaluated_keys:
        # An assessed first stage with no applied child is valid; unmatched
        # child judgments are not allowed to invent favorable pairings.
        unused_children=[k for k in set(lookup)-evaluated_keys if k[1]!='extraction-0']
        if unused_children:raise ValueError('comparison.pairing: assessment has no verified applied child')
    real=[p for p in pairs if p['origin']=='real_provider']
    real_details=[d for d in details if d['origin']=='real_provider']
    return {'planned_first_outputs':len(plan['schedule']),'repair_attempts':attempts,'verified_applied_pairs':len(pairs),
        'real_provider_pairs':len(real),'provider_double_pairs':sum(p['origin']=='provider_double' for p in pairs),
        'transitions':{k:transitions[k] for k in ('assessed_pairs','paired_source_units','previously_preserved_kept',
            'improved_to_preserved','previously_preserved_lost','new_error_verdict','error_to_preserved',
            'remaining_nonpreserved','uncertain_or_limited')},'unit_transitions':details,
        'automatic_repair_gain':{'source':'model_assisted_preliminary','unit_transitions':real_details} if real_details else None,
        'pairs':pairs,'rejected_pairing':rejections,'independent_semantic_accuracy':None,
        'limit':'Partial-to-preserved differs from confirmed-error resolution; fixture transitions are never real-model gains.'}

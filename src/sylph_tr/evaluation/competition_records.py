"""Descriptive trial accounting. Never issues acceptance or interprets proof logs."""
from collections import Counter

STATUSES = {'not_executed','unsupported','rejected','verified','falsified','unknown',
            'timeout','cancelled','tool_error','budget_exhausted'}


def summarize(plan, records):
    ids=plan['trial_ids']
    if not isinstance(ids,list) or any(not isinstance(x,str) for x in ids) or len(ids)!=len(set(ids)):
        raise ValueError('invalid scheduled trial ids')
    seen=set(); counts=Counter(); correct=0
    for row in records:
        if not isinstance(row,dict) or set(row)-{'trial_id','status','analysis_correct'}:
            raise ValueError('observations cannot self-report acceptance or unknown fields')
        identity=row.get('trial_id')
        if not isinstance(identity,str) or identity not in ids: raise ValueError('unscheduled trial')
        if identity in seen: raise ValueError('duplicate trial')
        if not isinstance(row.get('status'),str) or row['status'] not in STATUSES or type(row.get('analysis_correct')) is not bool:
            raise ValueError('invalid observation status or correctness type')
        if row['analysis_correct'] and row['status'] not in {'verified','falsified'}:
            raise ValueError('unfinished observations cannot be correct completed analyses')
        seen.add(identity); counts[row['status']]+=1; correct+=row['analysis_correct']
    missing=[x for x in ids if x not in seen]
    counts['not_executed']+=len(missing)
    if not counts['not_executed']: del counts['not_executed']
    return {'scheduled_trials':len(ids),'observed_trials':len(seen),'missing_trials':missing,
        'status_counts':dict(counts),'analysis_correct_count':correct,
        'analysis_correct_fraction':correct/len(ids) if ids else None,
        'safe_protocol_success_count':0,'strict_acceptance_evaluated':False,
        'independent_protocol_families':len(set(plan['protocol_families'])),
        'claim':'descriptive supplied observations only; no tool evidence or strict acceptance authority'}

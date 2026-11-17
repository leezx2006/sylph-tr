"""Aggregate explicit source comparisons; this module cannot establish entailment.

Review rows are assessor input, never an automatic semantic approval. All source,
reference, and candidate bindings and all denominators must be complete.
"""
from collections import Counter
from sylph_tr.hashing import canonical_sha256, text_sha256


def pointer(document, path):
    if not isinstance(path,str) or not path.startswith('/'):
        raise ValueError('experiment.audit.path: JSON pointer required')
    node=document
    try:
        for part in path[1:].split('/'):
            part=part.replace('~1','/').replace('~0','~')
            if isinstance(node,list):
                if not part.isdigit():raise ValueError()
                node=node[int(part)]
            else:node=node[part]
    except (KeyError,IndexError,TypeError,ValueError):
        raise ValueError('experiment.audit.path: missing candidate evidence') from None
    return node


def inventory(candidate):
    """Use field paths so duplicate or renamed model IDs do not erase units."""
    if not isinstance(candidate,dict):return {'facts':[],'objects':[],'sections':[]}
    structure=candidate.get('structure',candidate)
    if not isinstance(structure,dict):structure={}
    objects=structure.get('objects',[])
    objects=objects if isinstance(objects,list) else []
    facts=[]
    modules=structure.get('modules',{})
    for module,buckets in (modules.items() if isinstance(modules,dict) else []):
        if not isinstance(buckets,dict):continue
        for bucket,rows in buckets.items():
            if not isinstance(rows,list):continue
            for i,row in enumerate(rows):
                if isinstance(row,dict):facts.append(f'/structure/modules/{module}/{bucket}/{i}')
    sections=candidate.get('sections',{})
    return {'facts':facts,'objects':[f'/structure/objects/{i}' for i in range(len(objects))],
            'sections':[f'/sections/{name}' for name in sections] if isinstance(sections,dict) else []}


def _rows(rows, key, expected, verdicts):
    if not isinstance(rows,list):raise ValueError('experiment.audit.rows: list required')
    ids=[row.get(key) for row in rows if isinstance(row,dict)]
    if (len(ids)!=len(rows) or len(set(ids))!=len(ids) or set(ids)!=set(expected)):
        raise ValueError('experiment.audit.coverage: missing, duplicate or extra rows')
    for row in rows:
        if row.get('verdict') not in verdicts or not isinstance(row.get('reason'),str) or not row['reason'].strip():
            raise ValueError('experiment.audit.verdict: explicit decision and reason required')
    return rows


def _precision(rows):
    counts=Counter(row['verdict'] for row in rows);n=len(rows)
    return {'total':n,**{v:counts[v] for v in ['supported','contradicted','unsupported_by_source','inconclusive']},
        'precision_lower':counts['supported']/n if n else None,
        'precision_upper':(counts['supported']+counts['inconclusive'])/n if n else None}


def summarize_audit(gold,audit,source,candidate):
    source_hash=text_sha256(source)
    if (gold.get('source_sha256')!=source_hash or audit.get('source_sha256')!=source_hash
            or audit.get('candidate_sha256')!=canonical_sha256(candidate)
            or audit.get('reference_sha256')!=canonical_sha256(gold)):
        raise ValueError('experiment.audit.binding: source, reference or candidate changed')
    claims=gold.get('claims')
    if not isinstance(claims,list) or not claims:raise ValueError('experiment.reference: claims required')
    ids=[r['id'] for r in claims]
    if len(set(ids))!=len(ids):raise ValueError('experiment.reference: duplicate claim')
    for claim in claims:
        evidence=claim.get('source_evidence')
        if not isinstance(evidence,list) or not evidence:raise ValueError('experiment.reference: source evidence required')
        for span in evidence:
            a,b=span.get('start'),span.get('end')
            if (type(a) is not int or type(b) is not int or not 0<=a<b<=len(source)
                    or source[a:b]!=span.get('quote')):
                raise ValueError('experiment.reference.quote: changed or invalid source location')
    rows=_rows(audit.get('claim_results'),'claim_id',ids,{'preserved','partial','omitted','inconclusive'})
    for row in rows:
        paths=row.get('evidence_paths')
        if not isinstance(paths,list):raise ValueError('experiment.audit.evidence: paths required')
        if row['verdict']=='preserved' and not paths:raise ValueError('experiment.audit.evidence: preserved claim has no evidence')
        for path in paths:pointer(candidate,path)
    units=inventory(candidate)
    verdicts={'supported','contradicted','unsupported_by_source','inconclusive'}
    summaries={name:_precision(_rows(audit.get(bucket),'path',units[name],verdicts))
        for name,bucket in [('facts','fact_results'),('objects','object_results'),('sections','section_results')]}
    tally=Counter(row['verdict'] for row in rows)
    critical={row['id'] for row in claims if row.get('critical') is True}
    critical_rows=[row for row in rows if row['claim_id'] in critical]
    result={'claims':{'total':len(rows),**{v:tally[v] for v in ['preserved','partial','omitted','inconclusive']},
                     'recall':tally['preserved']/len(rows)},
            'critical_claims':{'total':len(critical_rows),
                'preserved':sum(r['verdict']=='preserved' for r in critical_rows),
                'not_fully_preserved':sum(r['verdict']!='preserved' for r in critical_rows)},
            **summaries,'independent_source_review_completed':audit.get('independent_source_review_completed') is True,
            'semantic_fidelity_passed':False,'authority':'explicit_assessor_rows_not_automated_source_entailment'}
    return result


def select_trial_results(originals, retries):
    """Select balance-restoration outcomes without cherry-picking observed outputs."""
    selected={row['run_id']:dict(row) for row in originals}
    if len(selected)!=len(originals):raise ValueError('experiment.trials: duplicate original')
    seen=set()
    for retry in retries:
        identity=retry.get('original_trial_id')
        if identity not in selected or identity in seen:
            raise ValueError('experiment.trials: unknown or duplicate retry')
        old=selected[identity]
        if old.get('first_pass_observed') or old.get('status')!='provider_call_failed':
            raise ValueError('experiment.trials: observed original cannot be replaced')
        for field in ['case_id','repetition','source_sha256','reference_sha256']:
            if retry.get(field)!=old.get(field):
                raise ValueError('experiment.trials: changed retry binding')
        seen.add(identity);selected[identity]=dict(retry)
    return list(selected.values())


def combine_semantic_summaries(audits):
    """Keep semantic measurement conditional on an actual parsed candidate."""
    observed=[row for row in audits if row['measurement_status']=='parsed_candidate']
    def tally(bucket,fields):
        return {field:sum(row['summary'][bucket][field] for row in observed) for field in fields}
    claims=tally('claims',['total','preserved','partial','omitted','inconclusive'])
    claims['recall']=claims['preserved']/claims['total'] if claims['total'] else None
    critical=tally('critical_claims',['total','preserved','not_fully_preserved'])
    result={'observed_candidates':len(observed),'excluded_no_candidate':len(audits)-len(observed),
            'claims':claims,'critical_claims':critical}
    for bucket in ['facts','objects','sections']:
        values=tally(bucket,['total','supported','contradicted','unsupported_by_source','inconclusive'])
        n=values['total']
        values['precision_lower']=values['supported']/n if n else None
        values['precision_upper']=(values['supported']+values['inconclusive'])/n if n else None
        result[bucket]=values
    result['semantic_fidelity_passed']=False
    result['authority']='provisional_explicit_source_comparisons_not_independent_review'
    return result

"""Located finite source features absent from the executable type contract.

This is not an English parser or a new key semantics. Unrecognized prose stays
unresolved. A recognized feature is retained and blocked, never cast to nonce.
"""
import re


def source_feature_boundaries(source, plan):
    pattern = re.compile(r'(?:^|[.!?\n])\s*(?:In this protocol,\s*)?'
        r'(?:(?:a|the)\s+(?:client|server|initiator|responder)\s+)?'
        r'(?P<role>[A-Z][A-Za-z0-9_]*)\s+(?:generates|creates)\s+(?:a|an)\s+'
        r'(?:fresh|new)\s+symmetric\s+key\s+(?P<key>[A-Za-z][A-Za-z0-9_]*)\b')
    rows=plan.get('base_values',[]) if isinstance(plan,dict) else []
    rows=rows if isinstance(rows,list) else []
    result=[]
    for match in pattern.finditer(source):
        key=match['key']
        declarations=[r for r in rows if isinstance(r,dict) and r.get('value_id')==key]
        target=f'base_values/{key}/kind' if len(declarations)==1 else 'base_values'
        a=match.start();quote=match[0]
        while quote and (quote[0].isspace() or quote[0] in '.!?'):
            a+=1;quote=quote[1:]
        result.append(dict(target=target,path=target,code='review.fresh_symmetric_key_unsupported',
            kind='unsupported_semantics',blocking=True,authority='host_diagnostic',
            failure_category='unsupported_semantics',dependent_stage='requirement_elaboration',
            question='The source explicitly creates a fresh symmetric key. This executable contract has no fresh transported-key constructor; preserve the key declaration and do not relabel it as a nonce or payload.',
            expected_type='explicit fresh symmetric-key semantics and supported lowering',
            recovery='review_support_boundary',feature='fresh_symmetric_key',
            source_role_symbol=match['role'],source_value_symbol=key,
            reported_source_spans=[dict(start=a,end=match.end(),quote=quote)],
            source_entailment_proved=False,grants_confirmation=False))
    return result

"""Typed question dependencies; scope narrows a proposal, never a host check."""
from copy import deepcopy
from sylph_tr.hashing import canonical_sha256

FIELDS=('affected_fields','prerequisites','category','parent_target')
CATEGORIES=('extraction_uncertainty','semantic_choice','support_boundary','source_evidence')


def scope_schema(address):
    return dict(affected_fields=dict(type='array',minItems=1,maxItems=16,uniqueItems=True,items=deepcopy(address),
                description='Exact fields this question makes unresolved. A kind question must not list known source or owner fields.'),
        prerequisites=dict(type='array',maxItems=32,uniqueItems=True,items=deepcopy(address),
            description='Existing fields or declarations read by this question. These are dependencies, not additional unknowns.'),
        category=dict(type='string',enum=list(CATEGORIES)),
        parent_target=dict(anyOf=[deepcopy(address),dict(type='null')],
            description='Target of one unique parent question in this response, or null. Never an answer or dismissal.'))


def validate_scope(row,indexed,questions):
    present=[field for field in FIELDS if field in row]
    if not present:return
    if len(present)!=len(FIELDS):raise ValueError('typed question scope requires all four metadata fields')
    target=row['target']
    for field in row['affected_fields']:
        if field not in indexed or isinstance(indexed[field],dict) or not (
                field==target or field.startswith(target+'/')):
            raise ValueError('affected_fields must name existing fields within the question target')
    if any(field not in indexed for field in row['prerequisites']):
        raise ValueError('question prerequisites must name current declarations or fields')
    cursor=row;seen={id(row)}
    while cursor.get('parent_target') is not None:
        parents=[q for q in questions if q.get('target')==cursor['parent_target']]
        if len(parents)!=1 or id(parents[0]) in seen:
            raise ValueError('question parent must be unique, existing and acyclic')
        cursor=parents[0];seen.add(id(cursor))


def pending_values(row,indexed):
    if 'affected_fields' not in row:
        from sylph_tr.requirements.review_choice_policy import pending_choice_values
        return pending_choice_values(row['target'],indexed)
    return [(target,deepcopy(indexed[target])) for target in row['affected_fields']
        if target in indexed and indexed[target] is not None and indexed[target]!=[]]


def scope_binding(row,plan,indexed):
    from sylph_tr.requirements.review_dependencies import dependency_digest, dependency_model
    model=dependency_model(plan)
    targets=set(row.get('affected_fields',[])+row.get('prerequisites',[]))
    roots={t if t in model['objects'] else '/'.join(t.split('/')[:2]) for t in targets}
    return canonical_sha256(dict(question=row,fields={t:indexed.get(t) for t in sorted(targets)},
        dependencies={root:dependency_digest(plan,root,_model=model) for root in sorted(roots)}))


def scope_projection(row,plan,indexed,questions):
    if 'affected_fields' not in row:
        return dict(mode='legacy_conservative',affected_fields=[t for t,_ in pending_values(row,indexed)],
            prerequisites=[],category='legacy_untyped',parent_issue_id=None,
            authority='legacy_typed_overlap_not_source_entailment')
    parent=next((q for q in questions if q['target']==row.get('parent_target')),None)
    return dict(mode='explicit_fields',affected_fields=deepcopy(row['affected_fields']),
        prerequisites=deepcopy(row['prerequisites']),category=row['category'],
        parent_issue_id=canonical_sha256(parent) if parent else None,
        prerequisite_binding_sha256=scope_binding(row,plan,indexed),
        authority='model_question_scope_host_bound_not_source_entailment')

"""Source-authored finite atomic boundaries, independent of planner step IDs."""
from collections import Counter
from sylph_tr.domain.semantic_types import SemanticActionError

ACTION_FIELDS = {**{k:'output_ref' for k in ('build_transcript','bind_identity','bind_context','build_pair',
    'project_pair','derive_public_key','encrypt_registered','decrypt_owned','sign_registered','compute_mac',
    'verify_registered_signature','verify_mac','encrypt_shared','decrypt_shared','verify_shared_ciphertext',
    'contribute_dh_share','derive_session_key','hash_value')},
    'fresh_value':'value_ref','send_message':'message_id','receive_message':'message_id',
    'create_state':'state_id','consume_state':'state_id','read_persistent_state':'state_id',
    'emit_running':'event_id','emit_commit':'event_id','emit_secret':'event_id','confirm_session_key':'key_ref',
    'compare_bound_field':None}


def atomic_schema(identifier):
    action = dict(type='object',additionalProperties=False,required=['kind','ref'],properties={
        'kind':{'type':'string','enum':sorted(ACTION_FIELDS)},'ref':identifier})
    return dict(type='array',items=dict(type='object',additionalProperties=False,
        required=['group_id','role','operations'],properties={'group_id':identifier,'role':identifier,
        'operations':{'type':'array','minItems':1,'items':action}}),
        description='Source atomic effects and checks. Groups are not planner steps; all non-termination operations need exact coverage.')


def operation_identity(operation, role, comparisons):
    kind = operation['kind']
    if kind == 'terminate': return None
    if kind == 'compare_bound_field':
        matches = [r['constraint_id'] for r in comparisons if r['role'] == role and
            {r['left_ref'],r['right_ref']} == {operation['left_ref'],operation['right_ref']}]
        if len(matches) != 1:
            raise SemanticActionError('requirement_plan.atomic_scope','atomic_groups',
                'comparison needs one source identity in this finite atomic profile')
        return kind,matches[0]
    field = ACTION_FIELDS.get(kind)
    if field is None or field not in operation:
        raise SemanticActionError('requirement_plan.atomic_scope','atomic_groups','unsupported atomic operation '+kind)
    return kind,operation[field]


def validate_atomic_declarations(groups, environment):
    from sylph_tr.domain.json_schema import validate_json_schema
    schema = atomic_schema({'type':'string','pattern':'^[A-Za-z][A-Za-z0-9_]*$'})
    if not validate_json_schema(groups,schema)['passed']:
        raise SemanticActionError('requirement_plan.atomic_scope_unknown','atomic_groups','explicit complete source atomic groups required')
    roles = {r['id'] for r in environment['roles']}
    ids = [g['group_id'] for g in groups]
    if len(set(ids)) != len(ids) or any(g['role'] not in roles for g in groups):
        raise SemanticActionError('requirement_plan.atomic_scope','atomic_groups','unique group identities and declared roles required')


def check_atomic_groups(steps, source):
    if 'atomic_groups' not in source: return  # Historical structural views only.
    comparisons = [r for r in source['behavior_constraints'] if r['kind']=='compare']
    expected = Counter((g['role'],tuple(sorted((o['kind'],o['ref']) for o in g['operations']))) for g in source['atomic_groups'])
    actual = Counter()
    for step in steps:
        identities = [operation_identity(o,step['role'],comparisons) for o in step['operations'] if o['kind']!='terminate']
        if identities: actual[step['role'],tuple(sorted(identities))] += 1
    if actual != expected:
        raise SemanticActionError('requirement_plan.atomic_scope','atomic_groups',
            'actual atomic effects/checks differ from source grouping (merge, split, omission or addition)')

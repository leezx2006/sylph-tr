"""Explicit provisioning and closed, input-derived state initializers.

An initial value is one registration shared by its declared holders. A state
initializer may read those registrations and public values, or construct a
tuple/hash/pair from them. It cannot replace a network input or runtime fresh
generation with an unrelated atom.
"""
from copy import deepcopy
from sylph_tr.domain.semantic_types import SemanticActionError, _dsl_type, parse_semantic_type


def initialization_schema(identifier):
    return dict(type='object', additionalProperties=False, required=['policy','instance_scope','holders'], properties={
        'policy': {'type':'string','enum':['at_most_once','repeatable']},
        'instance_scope': {'type':'string','enum':['global','transition','session']},
        'holders': {'type':'array','items':identifier,'minItems':1,'uniqueItems':True}})


def validate_initial_values(values, roles):
    memberships = {v['id']: sorted(r['id'] for r in roles if v['id'] in r['initial_values']) for v in values}
    for value in values:
        ref, source = value['id'], value.get('source')
        holders = memberships[ref]
        if source is not None and holders and source not in {'initial','public'}:
            raise SemanticActionError('requirement.value_source','values/'+ref,
                'role-initial knowledge requires an explicitly provisioned initial value, not '+source)
        declaration = value.get('initialization')
        if declaration is None:
            continue  # Historical structure is readable, never canonical.
        if (source != 'initial' or not isinstance(declaration,dict)
                or set(declaration) != {'policy','instance_scope','holders'}
                or declaration['policy'] not in {'repeatable','at_most_once'}
                or not isinstance(declaration['holders'],list)
                or any(not isinstance(r,str) for r in declaration['holders'])
                or len(set(declaration['holders'])) != len(declaration['holders'])
                or sorted(declaration['holders']) != holders or value['creator'] not in holders):
            raise SemanticActionError('requirement.value_initialization','values/'+ref,
                'explicit provisioning policy and exact initial holders must agree with every role')
        if declaration['instance_scope'] == 'session':
            raise SemanticActionError('requirement.semantics_unsupported','values/'+ref,
                'session-bound provisioning requires explicit instance-carrying state')
        if (declaration['policy'],declaration['instance_scope']) not in {
                ('at_most_once','global'),('repeatable','transition')}:
            raise SemanticActionError('requirement.value_initialization','values/'+ref,
                'fixed global input requires at_most_once; repeatable inputs select per transition')
        declaration['holders'] = sorted(declaration['holders'])


def initial_state_terms(environment):
    """Return typed construction recipes; no initializer introduces Fr."""
    from sylph_tr.requirements.association_instances import validate_association_environment
    association_starts = validate_association_environment(environment)['initial_states']
    values = {v['id']:v for v in environment['values']}
    roles = {r['id']:set(r['initial_values']) for r in environment['roles']}
    relations = environment.get('semantic_relations',{})
    result = {}
    for state in environment['states']:
        if not state['initial'] or state['id'] in association_starts:
            continue
        def term(ref, stack=()):
            value = values[ref]
            if ref in stack:
                raise SemanticActionError('requirement.initializer_cycle','states/'+state['id'],ref)
            source = value.get('source')
            if value['public']:
                return {'kind':'public_constant','value':ref,'type':_dsl_type(parse_semantic_type(value['type'],path=ref))}
            if ref in roles[state['owner']] and source in {None,'initial'}:
                return {'kind':'variable','name':ref,'type':_dsl_type(parse_semantic_type(value['type'],path=ref))}
            if source == 'derived':
                nested = lambda r: term(r,(*stack,ref))
                if ref in relations.get('transcripts',{}):
                    return {'kind':'tuple','items':[nested(r) for r in relations['transcripts'][ref]]}
                binding = relations.get('hash_bindings',{}).get(ref)
                if binding:
                    return {'kind':'hash','term':nested(binding['input_ref'])}
                binding = relations.get('pairs',{}).get(ref)
                if binding:
                    return {'kind':'tuple','items':[nested(binding['left_ref']),nested(binding['right_ref'])]}
            # Old source-less structure remains inspectable, but never gains
            # canonical admission. Even there, do not invent an unknown input.
            raise SemanticActionError('requirement.initializer_source_unsupported','states/'+state['id']+'/'+ref,
                'initializer needs public or authorized provisioned inputs and a supported construction; '+str(source))
        result[state['id']] = {ref:term(ref) for ref in state['fields']}
    return result

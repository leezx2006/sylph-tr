"""Explicit hash-derived shared-key identities; no pre-shared initialization.

The key declaration names a hash binding output. This is a source typing
choice, not secrecy, equality between two local evaluations, or KDF security.
"""
from sylph_tr.domain.semantic_types import SemanticType,SemanticActionError

def key_type_for_output(keys,output):
    matches=[key for key in keys if key.get('derivation_ref')==output]
    if len(matches)>1:
        raise SemanticActionError('requirement.derived_key_alias','keys','one hash output cannot silently declare several key identities')
    if not matches:return None
    key=matches[0]
    return SemanticType('SharedKey',owners=tuple(key['owners']),key_ref=key['id'])

def check_derived_key_environment(keys,types,hash_relations):
    seen=set()
    for key in keys:
        if key.get('trust_source')!='derived' and 'derivation_ref' not in key:continue
        if (key.get('kind')!='shared' or key.get('trust_source')!='derived'
                or set(key)&{'initialization','instance_scope','association_id','key_instance_ref'}):
            raise SemanticActionError('requirement.derived_key_origin','keys','derived shared keys cannot use initial registration or association aliases')
        output=key.get('derivation_ref')
        if output in seen or output not in hash_relations or output not in types:
            raise SemanticActionError('requirement.derived_key_binding','keys','derived keys require unique explicit hash binding outputs')
        seen.add(output)
        expected=SemanticType('SharedKey',owners=tuple(key['owners']),key_ref=key['id'])
        if types[output]!=expected:
            raise SemanticActionError('requirement.derived_key_type','keys','derived-key value and declaration must have identical identity and owners')

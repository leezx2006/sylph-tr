"""Resolve a signature relation through its checked evidence key identity.

Owner identifies a principal, never a key. Unique-owner fallback is restricted
to structurally readable legacy evidence which lacks an explicit key reference.
The complete candidate still passes the compiler and independent checker.
"""
from sylph_tr.domain.semantic_types import SemanticActionError, _verification_private_pair


def signature_relation_keys(environment, authentication):
    evidence = environment.values[authentication['evidence_ref']]
    owner = authentication['producer_role']
    private = evidence.key_ref
    if private is None:
        candidates = [kid for kid, key in environment.keys.items()
                      if key['kind'] == 'signing_private' and key['owner'] == owner]
        if len(candidates) != 1:
            raise SemanticActionError('planning.signature_key_ambiguous', 'semantic_relations.authentications',
                                      'signature evidence needs an explicit signing key identity')
        private = candidates[0]
    key = environment.keys.get(private)
    if evidence.kind != 'Signature' or not key or key['kind'] != 'signing_private' or key['owner'] != owner:
        raise SemanticActionError('planning.signature_key_identity', 'semantic_relations.authentications',
                                  'signature evidence must select its producer-owned signing private key')
    public = [kid for kid, key in environment.keys.items()
              if key['kind'] == 'verification_public' and key['owner'] == owner
              and key['trust_source'] in {'registered', 'certificate', 'initial'}
              and _verification_private_pair(environment.keys, kid) == private]
    if len(public) != 1:
        raise SemanticActionError('planning.verification_key_ambiguous', 'semantic_relations.authentications',
                                  'one trusted verification declaration paired with the selected signing key is required')
    return private, public[0]

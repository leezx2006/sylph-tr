"""Bounded proposals assembled from frozen source groups and typed relations.

This is planning only: no groups, comparisons, key identities or permissions
are inferred here. Every proposal still enters the complete elaborator and
independent source/model checks.
"""
from copy import deepcopy
from sylph_tr.domain.semantic_types import SemanticActionError


def propose_source_atomic_plan(environment):
    source = environment.normalized['source_semantics']
    relations = environment.semantic_relations or {}
    auths = relations.get('authentications',{})
    comparisons = {r['constraint_id']:r for r in source['behavior_constraints'] if r['kind']=='compare'}
    def unique(rows, description):
        if len(rows)!=1: raise SemanticActionError('planning.atomic_unsupported','atomic_groups','unambiguous '+description+' required')
        return rows[0]
    steps=[]
    for group in source['atomic_groups']:
        operations=[]
        for selector in group['operations']:
            kind,ref=selector['kind'],selector['ref']
            op={'kind':kind}
            if kind=='fresh_value': op['value_ref']=ref
            elif kind in {'send_message','receive_message'}: op['message_id']=ref
            elif kind in {'create_state','consume_state','read_persistent_state'}: op['state_id']=ref
            elif kind in {'emit_running','emit_commit','emit_secret'}: op['event_id']=ref
            elif kind=='build_transcript':
                if ref not in relations.get('transcripts',{}):
                    raise SemanticActionError('planning.atomic_unsupported','atomic_groups','explicit transcript recipe required')
                op.update(output_ref=ref,components=list(relations['transcripts'][ref]))
            elif kind=='compare_bound_field':
                if ref not in comparisons: raise SemanticActionError('planning.atomic_unsupported','atomic_groups','explicit comparison required')
                op.update({k:comparisons[ref][k] for k in ('left_ref','right_ref')})
            elif kind in {'encrypt_shared', 'decrypt_shared', 'verify_shared_ciphertext'}:
                selector_field = {'encrypt_shared': 'evidence_ref', 'decrypt_shared': 'decrypted_ref'}
                rows = [(out, a) for out, a in auths.items() if a['kind'] == 'aead'
                    and (out if kind == 'verify_shared_ciphertext' else a[selector_field[kind]]) == ref]
                _, auth = unique(rows, 'shared AEAD relation')
                op.update(output_ref=ref, key_ref=auth['key_ref' if kind == 'encrypt_shared' else 'verification_key_ref'])
                if kind == 'encrypt_shared':
                    op['message_ref'] = auth['message_ref']
                else:
                    op['ciphertext_ref'] = auth['evidence_ref']
                    if kind == 'verify_shared_ciphertext': op['message_ref'] = auth['decrypted_ref']
            elif kind in {'sign_registered','compute_mac','verify_registered_signature','verify_mac'}:
                verifying=kind.startswith('verify_')
                rows=[(out,a) for out,a in auths.items() if (out if verifying else a['evidence_ref'])==ref]
                output,auth=unique(rows,'authentication relation')
                op.update(output_ref=ref,message_ref=auth['message_ref'])
                if 'mac' in kind:
                    op['key_ref']=auth['verification_key_ref' if verifying else 'key_ref']
                    if verifying: op['mac_ref']=auth['evidence_ref']
                else:
                    from sylph_tr.generation.planning.signature_key_selection import signature_relation_keys
                    private, public = signature_relation_keys(environment, auth)
                    op['key_ref'] = public if verifying else private
                    if verifying: op['signature_ref']=auth['evidence_ref']
            else:
                raise SemanticActionError('planning.atomic_unsupported','atomic_groups',kind+' requires another checked planner; source is retained')
            operations.append(op)
        if not any(o['kind']=='create_state' and not environment.states[o['state_id']]['persistent'] for o in operations):
            operations.append({'kind':'terminate'})
        steps.append(dict(step_id=group['group_id'],role=group['role'],operations=operations))
    return dict(schema_version='sylph-tr.semantic-action-plan/1.0',protocol_id=environment.protocol_id,steps=steps)

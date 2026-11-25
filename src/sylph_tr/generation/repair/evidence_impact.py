"""Conservative source-location impact, not a theorem authorizing proof reuse."""
from collections import defaultdict
from sylph_tr.hashing import canonical_sha256


def repair_evidence_impact(parent, candidate):
    before = {step['step_id']: step for step in parent['steps']}
    after = {step['step_id']: step for step in candidate['steps']}
    changed = sorted(key for key in before.keys() | after.keys()
                     if before.get(key) != after.get(key))
    locations = []
    for key in changed:
        old = before.get(key, {}).get('operations', [])
        new = after.get(key, {}).get('operations', [])
        for index in range(max(len(old), len(new))):
            a = old[index] if index < len(old) else None
            b = new[index] if index < len(new) else None
            if a != b:
                locations.append({'step_id': key, 'operation_index': index,
                    'before_sha256': canonical_sha256(a), 'after_sha256': canonical_sha256(b)})
    # Take both graphs: removing an edge must not hide its former consumers.
    producers, consumers = defaultdict(set), defaultdict(set)
    for plan in (parent, candidate):
        for step in plan['steps']:
            for op in step['operations']:
                kind = op['kind']
                if kind in {'send_message', 'receive_message'}:
                    resource = 'message:' + op['message_id']
                    side = producers if kind == 'send_message' else consumers
                elif kind in {'create_state', 'consume_state', 'read_persistent_state'}:
                    resource = 'state:' + op['state_id']
                    side = producers if kind == 'create_state' else consumers
                else:
                    continue
                side[resource].add(step['step_id'])
    edges = defaultdict(set)
    for resource, owners in producers.items():
        for owner in owners:
            edges[owner].update(consumers[resource])
    affected = set(changed)
    frontier = list(changed)
    while frontier:
        for successor in edges[frontier.pop()] - affected:
            affected.add(successor)
            frontier.append(successor)
    return {'schema_version': 'sylph-tr.repair-evidence-impact/1.0',
        'changed_steps': changed, 'changed_operation_slots': locations,
        'possibly_affected_steps': sorted(affected),
        'scope': 'union of old/new declared message/state dependencies; not cross-session independence',
        'local_evidence_reuse_authorized': False, 'proof_reuse_authorized': False,
        'required_action': 'invalidate candidate proofs/review and fully revalidate'}

"""Bounded premise checks over host public facts; never execution permission.

Only declared transcript construction can supply a missing value. Trust,
verification evidence, fresh values, messages and state are never invented.
"""
from copy import deepcopy


def _role_scope(role, environment, dependencies):
    if dependencies and dependencies.get('candidate_status') != 'not_generated':
        rows = [r for r in dependencies.get('operation_frontiers', []) if r.get('role') == role
                and r.get('step_id') == dependencies.get('failed_step_id')]
        failed = [r for r in rows if r.get('checked') is False]
        # A patch replaces the entire selected step. If it has no failed op,
        # use its entry, never another step's future output or terminal scope.
        row = failed[0] if len(failed) == 1 else min(rows, key=lambda r:r['operation_index']) if rows else None
        return None if row is None else set(row['before_scope']), row
    roles = [r for r in environment.get('roles', []) if r.get('id') == role]
    if len(roles) != 1:
        return None, None
    public = {v['id'] for v in environment.get('values', []) if v.get('public') is True
              and v.get('type', {}).get('kind') not in {'Verified', 'RunningEvent', 'CommitEvent'}}
    return set(roles[0].get('initial_values', [])) | public, None


def assess_applicability(requirements, *, environment=None, dependency_context=None,
                         allow_dependency_completion=False):
    env = environment or {}
    if type(allow_dependency_completion) is not bool:
        raise ValueError('applicability: host dependency permission must be boolean')
    if requirements is not None and (not isinstance(requirements, list) or not 1 <= len(requirements) <= 64):
        raise ValueError('applicability: require 1..64 explicit premises')
    decisions, witnesses = [], []
    values = {v['id']: v for v in env.get('values', [])}
    transcripts = env.get('semantic_relations', {}).get('transcripts', {})
    producer_cache = {}

    def produce(ref, known, role, trail=()):
        if ref in known:
            return []
        cache_key = (role, ref, frozenset(known), len(trail))
        if cache_key in producer_cache:
            return producer_cache[cache_key]
        if (not allow_dependency_completion or ref in trail or len(trail) >= 8
                or values.get(ref, {}).get('type', {}).get('kind') != 'Transcript'):
            return None
        inputs = transcripts.get(ref)
        if not isinstance(inputs, list) or not 2 <= len(inputs) <= 64 or any(v not in values for v in inputs):
            return None
        result = []
        for child in inputs:
            nested = produce(child, known, role, (*trail, ref))
            if nested is None:
                return None
            result.extend(w for w in nested if w not in result)
        result.append({'operator': 'construct_transcript', 'role': role, 'output': ref,
                       'inputs': list(inputs), 'basis': 'declared_ordered_transcript_relation'})
        producer_cache[cache_key] = result
        return result

    for req in requirements or []:
        if not isinstance(req, dict):
            raise ValueError('applicability: premise must be an object')
        kind = req.get('kind')
        expected = {'kind', 'role', 'ref'} if kind == 'value' else {'kind', 'ref', 'property', 'equals'} if kind == 'key' else {'kind', 'role', 'ref', 'persistent'} if kind == 'state' else set()
        if not expected or set(req) != expected or not isinstance(req['ref'], str) or not req['ref']:
            raise ValueError('applicability: unsupported or malformed premise')
        state, reason = 'unknown', 'premise_not_established'
        if kind == 'value':
            if not isinstance(req['role'], str):
                raise ValueError('applicability: role must be an explicit ID')
            known, _ = _role_scope(req['role'], env, dependency_context)
            # Control evidence cannot be obtained from a data-availability premise.
            if values.get(req['ref'], {}).get('type', {}).get('kind') in {'Verified', 'RunningEvent', 'CommitEvent'}:
                reason = 'verification_evidence_requires_its_own_host_check'
            elif known is not None and req['ref'] in values:
                if req['ref'] in known:
                    state, reason = 'ready', 'present_in_current_role_scope'
                else:
                    chain = produce(req['ref'], known, req['role'])
                    if chain:
                        witnesses.extend(w for w in chain if w not in witnesses)
                        state, reason = 'needs_dependency', 'declared_dependency_chain'
        elif kind == 'key':
            if req['property'] not in {'owner', 'kind', 'trust_source', 'paired_with'} or not isinstance(req['equals'], str) or not req['equals']:
                raise ValueError('applicability: unsupported key predicate')
            key = next((k for k in env.get('keys', []) if k['id'] == req['ref']), {})
            actual = key.get(req['property'])
            if actual not in (None, 'unknown', ''):
                state = 'ready' if actual == req['equals'] else 'conflict'
                reason = 'explicit_key_property'
        else:
            if not isinstance(req['role'], str) or type(req['persistent']) is not bool:
                raise ValueError('applicability: explicit state role and lifecycle required')
            resource = next((s for s in env.get('states', []) if s['id'] == req['ref']), {})
            known, frontier = _role_scope(req['role'], env, dependency_context)
            if type(resource.get('persistent')) is bool and resource['persistent'] != req['persistent']:
                state, reason = 'conflict', 'explicit_state_lifecycle'
            elif resource and resource.get('persistent') == req['persistent']:
                local = req['role'] == resource.get('owner') or req['role'] in resource.get('access_roles', [])
                present = req['ref'] in frontier.get('before_states', {}) if frontier else resource.get('initial') is True and known is not None
                if local and present:
                    state, reason = 'ready', 'current_state_resource'
        decisions.append({'premise': deepcopy(req), 'state': state, 'reason': reason})
    states = {r['state'] for r in decisions}
    state = ('conflict' if 'conflict' in states else 'unknown' if not decisions or 'unknown' in states
             else 'needs_dependency' if 'needs_dependency' in states else 'ready')
    return {'state': state, 'premises': decisions, 'dependency_witnesses': witnesses,
            'execution_authorized': False, 'proof_authority': 'none',
            'scope': 'encoded_local_premises_only_not_full_protocol_compatibility'}

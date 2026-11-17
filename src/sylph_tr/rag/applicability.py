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


def validate_requirements(requirements, *, parameterized=False, host_operations=False):
    from sylph_tr.rag.operation_premise_binding import validate_reference
    if type(parameterized) is not bool:
        raise ValueError('applicability: parameterized premise switch must be boolean')
    if type(host_operations) is not bool or host_operations and not parameterized:
        raise ValueError('applicability: host operation checks require a versioned parameterized contract')
    if requirements is not None and (not isinstance(requirements,list) or not 1<=len(requirements)<=64):
        raise ValueError('applicability: require 1..64 explicit premises')
    for req in requirements or []:
        if not isinstance(req,dict):
            raise ValueError('applicability: premise must be an object')
        kind=req.get('kind')
        if kind=='host_operation':
            from sylph_tr.generation.planning.semantic_action_context import PUBLIC_OPERATION_REFERENCE_KINDS
            kinds=req.get('operation_kinds')
            if (not host_operations or set(req)!={'kind','operation_kinds','checked'}
                    or req.get('checked') is not True or not isinstance(kinds,list)
                    or not 1<=len(kinds)<=16
                    or any(not isinstance(k,str) or k not in PUBLIC_OPERATION_REFERENCE_KINDS for k in kinds)
                    or len(set(kinds))!=len(kinds)):
                raise ValueError('applicability: closed version1.2 host operation predicate required')
            continue
        expected=({'kind','role','ref'} if kind=='value' else {'kind','role','ref','persistent'} if kind=='state'
            else {'kind','ref','property','one_of' if parameterized and 'one_of' in req else 'equals'} if kind=='key' else set())
        if not expected or set(req)!=expected:
            raise ValueError('applicability: unsupported or malformed premise')
        if parameterized:
            validate_reference(req['ref'],kind if kind in {'key','state'} else 'value')
            if kind in {'value','state'}:
                validate_reference(req['role'],'role')
        elif not isinstance(req['ref'],str) or not req['ref'] or kind in {'value','state'} and not isinstance(req['role'],str):
            raise ValueError('applicability: legacy premise requires literal object and role IDs')
        if kind=='key':
            values=req.get('one_of',[req.get('equals')])
            if (req['property'] not in {'owner','kind','trust_source','paired_with'} or not isinstance(values,list)
                    or not 1<=len(values)<=16 or any(not isinstance(value,str) or not value for value in values)
                    or len(set(values))!=len(values)):
                raise ValueError('applicability: unsupported key predicate')
        if kind=='state' and type(req['persistent']) is not bool:
            raise ValueError('applicability: explicit state role and lifecycle required')
    if host_operations and sum(req.get('kind')=='host_operation' for req in requirements or [])!=1:
        raise ValueError('applicability: version1.2 requires one explicit current host operation check')


def assess_applicability(requirements, *, environment=None, dependency_context=None,
                         allow_dependency_completion=False, parameterized=False, host_operations=False):
    env = environment or {}
    if type(allow_dependency_completion) is not bool:
        raise ValueError('applicability: host dependency permission must be boolean')
    validate_requirements(requirements,parameterized=parameterized,host_operations=host_operations)
    if parameterized:
        from sylph_tr.rag.operation_premise_binding import current_operation,resolve_reference
        operation_frontier=current_operation(env,dependency_context)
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
        kind = req.get('kind')
        bindings={}
        if kind=='host_operation':
            state,reason='unknown','current_operation_binding_not_established'
            frontier=operation_frontier
            if frontier is not None:
                operation=frontier['public_operation_bindings']
                if operation.get('kind') not in req['operation_kinds']:
                    reason='current_operation_kind_not_established'
                else:
                    bindings['operation']={field:deepcopy(frontier[field]) for field in
                        ('step_id','role','operation_index','operation_sha256','checked')}
                    bindings['operation'].update(kind=operation['kind'],
                        basis='host_observed_current_operation_local_compile_only')
                    state='ready' if frontier['checked'] is True else 'unknown'
                    reason='host_operation_locally_checked' if state=='ready' else 'host_operation_not_locally_checked'
            decisions.append({'premise':deepcopy(req),'state':state,'reason':reason,'bindings':bindings})
            continue
        if parameterized:
            original=deepcopy(req)
            req=deepcopy(req)
            for field,domain in [('ref',kind if kind in {'key','state'} else 'value')]+([('role','role')] if kind in {'value','state'} else []):
                req[field],bound=resolve_reference(req[field],domain,environment=env,frontier=operation_frontier)
                if bound is not None:
                    bindings[field]=bound
            if any(req[field] is None for field in ('ref','role') if field in req):
                decisions.append({'premise':original,'state':'unknown','reason':'current_operation_binding_not_established','bindings':bindings})
                continue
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
            key = next((k for k in env.get('keys', []) if k['id'] == req['ref']), {})
            actual = key.get(req['property'])
            if actual not in (None, 'unknown', ''):
                state = 'ready' if actual in req.get('one_of',[req.get('equals')]) else 'conflict'
                reason = 'explicit_key_property'
        else:
            if not isinstance(req['role'], str) or type(req['persistent']) is not bool:
                raise ValueError('applicability: explicit state role and lifecycle required')
            resource = next((s for s in env.get('states', []) if s['id'] == req['ref']), {})
            known, frontier = _role_scope(req['role'], env, dependency_context)
            if type(resource.get('persistent')) is bool and resource['persistent'] != req['persistent']:
                state, reason = 'conflict', 'explicit_state_lifecycle'
            elif resource and resource.get('persistent') == req['persistent']:
                access = resource.get('access_roles')
                local = (req['role'] == resource.get('owner')
                         or isinstance(access, list) and req['role'] in access)
                roles = {row['id'] for row in env.get('roles', [])}
                access_explicit = (resource.get('owner') in roles and req['role'] in roles
                                   and isinstance(access, list) and all(role in roles for role in access))
                # The compiler records every state ID, including unavailable
                # ones. Membership alone must never discharge a state premise.
                present = (frontier.get('before_states', {}).get(req['ref']) is True if frontier
                           else resource.get('initial') is True and known is not None)
                if not local and access_explicit:
                    state, reason = 'conflict', 'explicit_state_access_denied'
                elif local and present:
                    state, reason = 'ready', 'current_state_resource'
        decisions.append({'premise': deepcopy(req), 'state': state, 'reason': reason,
            **({'bindings':bindings} if parameterized else {})})
    states = {r['state'] for r in decisions}
    state = ('conflict' if 'conflict' in states else 'unknown' if not decisions or 'unknown' in states
             else 'needs_dependency' if 'needs_dependency' in states else 'ready')
    return {'state': state, 'premises': decisions, 'dependency_witnesses': witnesses,
            'execution_authorized': False, 'proof_authority': 'none',
            'scope': 'encoded_local_premises_only_not_full_protocol_compatibility'}

"""Review-only unknowns and pending choices; never infer source entailment."""
from copy import deepcopy
from sylph_tr.hashing import canonical_sha256

AUTH_STRENGTHS = ('noninjective_agreement', 'injective_agreement')


def verification_dependency_sha256(plan, target, selected, provenance=None):
    """Bind a human relation choice to its transitive semantic inputs."""
    from sylph_tr.requirements.review_dependencies import dependency_digest
    bound = deepcopy(plan)
    goal = next((r for r in bound.get('security_intents', [])
                 if target == f"security_intents/{r.get('goal_id')}/verified_ref"), None)
    if goal is None:
        raise ValueError('review.choice.target: current goal verification field required')
    # Selection itself has not been patched in the parent yet. Bind the same
    # selected interpretation before and after that atomic user transaction.
    goal['verified_ref'] = selected
    return dependency_digest(bound, target.rsplit('/', 1)[0], provenance)


def is_auth_choice(target):
    parts = target.split('/')
    return len(parts) == 3 and parts[0] == 'security_intents' and parts[2] == 'kind'


def needs_explicit_answer(target, indexed):
    return any(is_auth_choice(path) for path, _ in pending_choice_values(target, indexed))


def review_items(issues, plan, source_sha256):
    """Group only explicitly linked diagnostics within this input version.

    This is a display projection, never a replacement for admission diagnostics.
    """
    result, by_issue = [], {}
    for position, issue in enumerate(issues):
        if issue.get('code') == 'review.unresolved_choice': continue
        item = dict(item_id=canonical_sha256([source_sha256, plan, position, issue]),
            target=issue['target'], diagnostics=[deepcopy(issue)], blocking=bool(issue.get('blocking')),
            issue_id=issue.get('issue_id'), question=issue['question'])
        result.append(item)
        if issue.get('issue_id'): by_issue.setdefault(issue['issue_id'], []).append(item)
    for issue in issues:
        if issue.get('code') != 'review.unresolved_choice': continue
        matches = [r for r in by_issue.get(issue.get('source_issue_id'), [])
            if issue['target'] == r['target'] or issue['target'].startswith(r['target'] + '/')]
        if len(matches) == 1:
            matches[0]['diagnostics'].append(deepcopy(issue))
        else:
            result.append(dict(item_id=canonical_sha256([source_sha256, plan, issue]), target=issue['target'],
                diagnostics=[deepcopy(issue)], blocking=bool(issue.get('blocking')), question=issue['question']))
    for item in result:
        pending = [i for i in item['diagnostics'] if i.get('code') == 'review.unresolved_choice' and is_auth_choice(i['target'])]
        if len(pending) == 1 and item['target'] == pending[0]['target'] and pending[0]['proposed_value'] in AUTH_STRENGTHS:
            item.update(control='authentication_strength', proposal=pending[0]['proposed_value'], effective_value=None,
                options=list(AUTH_STRENGTHS), question='认证强度待确认')
        elif item['target'].startswith('security_intents/') and item['target'].endswith('/verified_ref'):
            item.update(control='verification_relation', effective_value=None,
                question='这个认证目标依赖哪一次验证成功？')
    return result


def verification_candidates(plan, target, provenance, context=None):
    """Conservative structural compatibility, not source entailment.

    Goal participants, source session and acceptance policy are declared first.
    A user must state the same context before connecting a witness; candidate
    selection never supplies missing goal context or forces a linear policy.
    """
    goal = next((r for r in plan.get('security_intents', []) if target == f"security_intents/{r.get('goal_id')}/verified_ref"), None)
    if not goal: return []
    transcripts = {r['transcript_id']: r.get('components') for r in plan.get('transcripts', [])}
    bases = {r['value_id']: r for r in plan.get('base_values', [])}
    roles = {r['role_id'] for r in plan.get('roles', [])}
    def contents(ref, seen=()):
        if ref in seen: return set(), False
        if ref in bases: return {ref}, True
        if ref not in transcripts or not isinstance(transcripts[ref], list): return set(), False
        total, known = {ref}, True
        for child in transcripts[ref]:
            values, ok = contents(child, (*seen, ref))
            total.update(values); known &= ok
        return total, known
    def cited(path):
        row = provenance.get(path, {})
        return bool(row.get('source_spans') or row.get('supplement_spans') or row.get('review_status') == 'user_confirmed')
    output = []
    counts = {}
    for auth in plan.get('authentications', []):
        ref = auth.get('verified_ref'); counts[ref] = counts.get(ref, 0) + 1
    for auth in plan.get('authentications', []):
        unknown, incompatible = [], []
        ref = auth.get('verified_ref')
        if not isinstance(ref, str): continue
        fields, known = contents(auth.get('message_ref'))
        agreement = goal.get('agreement_fields')
        if not known or not isinstance(agreement, list) or not agreement or any(not isinstance(f, str) for f in agreement):
            unknown.append('目标字段或被验证内容尚不完整／当前辅助器不支持该复合结构')
        elif not set(agreement) <= fields: incompatible.append('验证内容没有覆盖目标要求的绑定字段')
        if counts[ref] != 1: incompatible.append('验证标识不唯一')
        if auth.get('kind') not in ('signature', 'mac'): unknown.append('验证操作种类未明确或不支持')
        if auth.get('producer_role') not in roles or auth.get('verifier_role') not in roles:
            unknown.append('认证参与者未完整声明')
        if not goal.get('claimant_role') or not goal.get('verifier_role') or not goal.get('session_ref'):
            unknown.append('安全目标的独立主体或会话范围尚未声明')
        elif auth.get('producer_role') != goal['claimant_role'] or auth.get('verifier_role') != goal['verifier_role']:
            incompatible.append('验证依据与独立声明的目标参与方不一致')
        if auth.get('verification_trust_source') not in ('registered', 'certificate', 'initial'):
            unknown.append('密钥信任来源未明确')
        paths = [target.rsplit('/', 1)[0], f"authentications/{auth['authentication_id']}"]
        paths += [f'transcripts/{f}' if f in transcripts else f'base_values/{f}' for f in fields]
        if not all(cited(p) for p in paths): unknown.append('目标、认证关系或数据缺少可定位来源')
        acceptance = next((r for r in plan.get('behavior_constraints', [])
            if r.get('constraint_id') == goal.get('acceptance_id') and r.get('kind') == 'accept'), {})
        policy = acceptance.get('state_access')
        states = [s for s in plan.get('states', []) if s.get('owner') == auth.get('verifier_role')
            and s.get('state_id') == acceptance.get('state_id')
            and policy in ('consume_state', 'read_persistent_state')
            and s.get('lifecycle') == ('persistent' if policy == 'read_persistent_state' else 'linear')
            and goal.get('session_ref') in (s.get('fields') or [])
            and auth.get('verifier_role') in s.get('access_roles', [s.get('owner')])
            and cited(f"states/{s.get('state_id')}")]
        if not states: unknown.append('无法确定验证方持有的当前会话状态；需要补充或人工专项审核')
        if goal.get('session_ref'):
            states = [s for s in states if goal['session_ref'] in (s.get('fields') or [])]
            if not states: incompatible.append('验证状态未绑定目标明确声明的会话范围')
        structurally_compatible = not unknown and not incompatible
        expected_keys = {'producer_role', 'verifier_role', 'kind', 'message_ref', 'state_id'}
        if context is None:
            unknown.append('目标尚未独立确认参与者、验证内容与会话状态')
        elif not isinstance(context, dict) or set(context) != expected_keys:
            incompatible.append('用户目标上下文必须包含精确的参与者、种类、消息与状态字段')
        else:
            if any(context[k] != auth.get(k) for k in expected_keys - {'state_id'}): incompatible.append('候选与用户明确的目标主体或验证内容不一致')
            if context['state_id'] not in [s['state_id'] for s in states]: incompatible.append('候选与用户明确的会话状态不一致')
        output.append(dict(verified_ref=ref, authentication_id=auth['authentication_id'],
            producer_role=auth.get('producer_role'), verifier_role=auth.get('verifier_role'), kind=auth.get('kind'),
            message_ref=auth.get('message_ref'), binding_fields=sorted(fields), state_ids=[s['state_id'] for s in states],
            label=f"{auth.get('verifier_role')} 验证 {auth.get('producer_role')} 的{'签名' if auth.get('kind') == 'signature' else 'MAC'}；内容：{', '.join(sorted(fields))}",
            status='incompatible' if incompatible else 'needs_clarification' if unknown else 'compatible',
            structurally_compatible=structurally_compatible,
            reasons=incompatible + unknown, source_paths=paths,
            scope='structural compatibility only; source entailment and execution correspondence unproved'))
    return output


def normalize_unknown_policies(plan):
    # Unlike internal names, initialization changes possible executions. Missing
    # and explicit unknown must both remain holes in the human-review pipeline.
    for group in ('authentications', 'encryptions'):
        rows = plan.get(group, [])
        if not isinstance(rows, list): continue
        for row in rows:
            if isinstance(row, dict) and (group == 'encryptions' or row.get('kind') == 'signature'):
                row.setdefault('key_initialization', None)
                if group == 'authentications': row.setdefault('key_pair_id', None)
            if isinstance(row, dict) and group == 'authentications' and row.get('kind') == 'mac':
                row.setdefault('shared_key_id', None)
                row.setdefault('verification_key_id', None)
    for row in plan.get('security_intents', []) if isinstance(plan.get('security_intents'), list) else []:
        if isinstance(row, dict) and row.get('kind') in ('injective_agreement', 'noninjective_agreement', 'session_key_consistency'):
            for field in ('claimant_role', 'verifier_role', 'session_ref', 'acceptance_id'):
                row.setdefault(field, None)
    for row in plan.get('shared_keys', []) if isinstance(plan.get('shared_keys'), list) else []:
        if isinstance(row, dict) and row.get('kind') == 'initial':
            for field in ('initialization', 'instance_scope'):
                row.setdefault(field, None)
    for row in plan.get('states', []) if isinstance(plan.get('states'), list) else []:
        if isinstance(row, dict) and row.get('initial') is True:
            row.setdefault('initialization', None)
            row.setdefault('initialization_scope', None)


def pending_choice_values(target, indexed):
    """Typed overlap, not a claim to understand a free-text question.

    A row-level question conservatively leaves its decision fields pending.
    A field-level question affects only that field. A human may explicitly
    dismiss an erroneous question via the existing bound review operation.
    """
    fields = {
        'security_intents': ('kind', 'agreement_fields', 'received_agreement_fields'),
        'authentications': ('verification_trust_source', 'key_initialization'),
        'encryptions': ('encryption_trust_source', 'key_initialization'),
        'base_values': ('source', 'source_role'),
        'states': ('lifecycle', 'initial', 'access_roles'),
    }
    parts = target.split('/')
    if len(parts) not in (2, 3): return []
    group, identity = parts[:2]
    result = []
    for field in fields.get(group, ()):
        path = f'{group}/{identity}/{field}'
        value = indexed.get(path)
        if (len(parts) == 2 or parts[2] == field) and value is not None and value != []:
            result.append((path, deepcopy(value)))
    return result

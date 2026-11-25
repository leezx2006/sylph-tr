"""Closed attacker capabilities; text alone never grants or removes a reveal.

The legacy bridge recognizes only explicit uncompromised-key descriptions.
New compromise conditions must select an authentication key and an exact
timing in the reviewed requirement plan. Unknown timing is a blocking hole.
"""
from copy import deepcopy
import re

from sylph_tr.domain.semantic_types import SemanticActionError
from sylph_tr.requirements.threat_text_analysis import (
    analyze_threat_text, source_policy_relevance, source_policy_continuation, source_policy_text_units, source_key_policy_clauses,
)


def _error(code, path, message):
    raise SemanticActionError('requirement_plan.threat_' + code, path, message)


def check_source_adversary_declarations(source_text, threat_model, *, role_names=()):
    """Screen adversary clauses and key-policy continuations, not NL entailment.

    The legacy threat parser expects threat-only statements. Applying it to an
    entire protocol mistakes honest signing operations and explanatory examples
    for adversary capabilities. This narrow screen preserves original clauses
    and delegates their negation/scope handling to that parser. Other prose
    remains subject to human clarification and independent fidelity review.
    """
    # Select adversary clauses, not entire protocol paragraphs: an honest
    # signature in an adjacent clause must not become attacker forgery.
    actor = re.compile(r'\b(?:attacker|adversary|intruder)\b|攻击者|对手|敌手', re.I)
    names = [re.escape(r) for r in role_names if isinstance(r,str) and r.casefold() not in ('attacker','adversary','intruder')]
    honest_subject = re.compile(r'^\s*(?:'+'|'.join(names)+r')\b',re.I) if names else None
    direct = []
    previous_actor = False
    previous_policy = False
    policy_text = '\n'.join(source_policy_text_units(source_text))
    for fragment in re.finditer(r'([^.!?。！？;；\n]+)([.!?。！？;；\n]*|$)', policy_text):
        sentence, punctuation = fragment.groups()
        if not sentence.strip():
            continue
        honest = bool(honest_subject and honest_subject.search(sentence))
        relevant = source_policy_relevance(sentence)
        if any(mark in punctuation for mark in '?？') and (actor.search(sentence) or relevant or
                previous_policy and source_policy_continuation(sentence)):
            _error('unknown', 'source_text', 'a source threat question is not a confirmed attacker policy')
        # Resolve only an immediately preceding explicit adversary subject.
        # Other antecedents/qualifications stay unresolved and block instead
        # of granting an assumed weaker attacker. Honest named subjects reset
        # discourse context; key disclosure remains relevant regardless of actor.
        pronoun = re.match(r'^\s*(?:it|he|she|they)\b', sentence, re.I)
        if not actor.search(sentence) and previous_actor and pronoun and not honest:
            sentence = 'The attacker' + sentence[pronoun.end():]
        elif not actor.search(sentence):
            if relevant:
                direct.extend(clause.strip() for clause in source_key_policy_clauses(sentence)
                              if source_policy_relevance(clause))
            elif previous_policy and source_policy_continuation(sentence) and not honest:
                explicit_timing = re.fullmatch(r'\s*(?:its|their|the)\s+(?:explicit\s+)?structured\s+timing\s+is\s+(any_time|after_commit)\s*',sentence,re.I)
                policies = threat_model['compromises']
                if explicit_timing and policies and all(row['timing']==explicit_timing[1].lower() for row in policies):
                    pass  # Exact enum reference checked against the whole explicit contract.
                else:
                    _error('unknown', 'source_text', 'unresolved continuation of source threat policy requires structured clarification')
            previous_actor = False
            previous_policy = relevant
            continue
        previous_actor = bool(re.match(r'^\s*(?:the\s+|an?\s+)?(?:attacker|adversary|intruder)\b|^\s*(?:攻击者|对手|敌手)',sentence,re.I))
        previous_policy = True
        # A closed passive network frame with only ordinary DY operations.
        # Unrecognized additions do not match and still require clarification.
        if re.fullmatch(r'\s*the network is controlled by an? (?:active )?Dolev[- ]Yao (?:attacker|adversary|intruder)'
            r'(?: who (?:may|can) observe, block, replay, and construct messages using known terms and the declared symbolic signature operations)?\s*', sentence, re.I):
            continue
        outer_condition = bool(re.match(r'\s*(?:if|unless|provided|when|only if)\b',sentence,re.I))
        active_subject = False
        for clause in re.split(r'[,，]|\b(?:and|but)\b', sentence, flags=re.I):
            is_honest = bool(honest_subject and honest_subject.search(clause))
            if is_honest:
                active_subject = False
                if not actor.search(clause): continue
                if (re.fullmatch(r'\s*[A-Za-z][A-Za-z0-9_]*\s+(?:sends?|transmits?|returns?|signs?)\b.+\b(?:to|for)\s+(?:the\s+)?(?:attacker|adversary|intruder)\s*',clause,re.I)
                        and not re.search(r'\b(?:private|secret|shared|signing)\s+keys?\b',clause,re.I)):
                    continue
            elif actor.search(clause):
                active_subject = True
            elif active_subject and clause.strip():
                # Preserve elliptical coordinated claims without guessing a
                # verb list. Unknown claims still go to structured clarification.
                clause = 'The attacker ' + clause.strip()
            else:
                continue
            # Preserve conditional scope even when its antecedent is in a
            # preceding clause. Uncertain sensitive claims require a decision.
            if outer_condition or re.search(r'\b(?:if|unless|provided|when|only|except|after|before)\b',clause,re.I):
                _error('unknown', 'source_text', 'scoped adversary declaration requires structured clarification')
            direct.append(clause.strip())
    for clause in direct:
        status = analyze_threat_text([clause])
        if status.unsupported:
            _error('unsupported', 'source_text', 'explicit source adversary capability is outside the supported model')
        if status.positive and not threat_model['compromises']:
            _error('conflict', 'source_text', 'explicit source key access contradicts the empty compromise contract')
        if status.no_compromise and threat_model['compromises']:
            _error('conflict', 'source_text', 'explicit source key protection contradicts configured compromises')
        if status.needs_clarification:
            _error('unknown', 'source_text', 'direct source adversary declaration needs a clarified supported interpretation')


def threat_model_contract():
    identifier = {'type': 'string', 'pattern': '^[A-Za-z][A-Za-z0-9_]*$'}
    common = {'timing': {'type': 'string', 'enum': ['any_time', 'after_commit']},
              'goal_id': {'anyOf': [identifier, {'type': 'null'}]}}
    def capability(field):
        return {'type': 'object', 'additionalProperties': False,
                'properties': {field: identifier, **deepcopy(common)}, 'required': [field, 'timing', 'goal_id']}
    return {'type': 'object', 'additionalProperties': False,
        'properties': {
            'network': {'type': 'string', 'enum': ['active_dolev_yao']},
            'compromises': {'type': 'array', 'items': {'anyOf': [capability('authentication_id'), capability('key_id')]}},
        }, 'required': ['network', 'compromises'],
        'description': ('Explicit reviewed attacker model. Empty compromises means explicitly uncompromised keys. '
            'after_commit permits reveal only after some occurrence of the named public agreement goal commit; '
            'it is not a per-session or per-key-instance completion guarantee. Unknown scope/timing must remain '
            'a clarification, never select a weaker attacker to obtain a proof.')}


_AFTER_COMPLETION = re.compile(r'\bafter\b.{0,100}\b(?:session|commit|completion|completes|completed)\b|会话.{0,12}(?:后|结束)|完成.{0,8}后', re.I)


def elaborate_threat_model(plan, keys, goals):
    """Resolve reviewed relation IDs to host-owned key/event IDs."""
    texts = [*plan.get('threat_assumptions', []), *plan.get('modeling_abstractions', [])]
    if any(not isinstance(item, str) for item in texts):
        _error('unknown', 'threat_assumptions', 'complete threat descriptions are required')
    status = analyze_threat_text(texts, key_rows=keys)
    no_compromise, positive, unsupported = status.no_compromise, status.positive, status.unsupported
    raw = plan.get('threat_model')
    private_keys = {row['id']: row for row in keys if row['kind'] in ('signing_private', 'shared', 'decryption_private')}
    if raw is None:
        if unsupported or positive:
            _error('unsupported', 'threat_model', 'textual compromise/timing requires an explicit supported threat_model; it cannot remain audit-only')
        if plan.get('schema_version') == 'sylph-tr.requirement-semantic-plan/2.0':
            _error('unknown', 'threat_model', 'current semantics require an explicit network and compromise contract; the legacy text bridge cannot fill this choice')
        if status.needs_clarification:
            _error('unknown', 'threat_assumptions', 'conditional, scoped or uncertain key protection requires a clarified structured interpretation')
        if private_keys and not no_compromise:
            _error('unknown', 'threat_model', 'state explicitly whether keys can be revealed; network control alone does not answer this question')
        return {'network': 'active_dolev_yao', 'compromises': []}
    if not isinstance(raw, dict) or set(raw) != {'network', 'compromises'}:
        _error('unknown', 'threat_model', 'complete network and compromise fields are required')
    if raw['network'] != 'active_dolev_yao':
        _error('unsupported', 'threat_model/network', 'only the active symbolic Dolev-Yao network is supported')
    if not isinstance(raw['compromises'], list):
        _error('unknown', 'threat_model/compromises', 'explicit compromise list required')
    if unsupported:
        _error('unsupported', 'threat_assumptions', 'declared attacker capability exceeds the supported symbolic long-term/shared-key model')
    if no_compromise and raw['compromises']:
        _error('conflict', 'threat_model/compromises', 'reveal capabilities contradict an explicit uncompromised-key assumption')
    if positive and not raw['compromises']:
        _error('conflict', 'threat_model/compromises', 'compromise text cannot be compiled as uncompromised keys')
    if _AFTER_COMPLETION.search(' '.join(texts)) and any(isinstance(row, dict) and row.get('timing') == 'any_time' for row in raw['compromises']):
        _error('conflict', 'threat_model/compromises', 'unrestricted reveal conflicts with a declared completion condition')
    if status.needs_clarification:
        _error('unknown', 'threat_assumptions', 'conditional, scoped or uncertain key protection requires clarification; a matching phrase is not a global assumption')
    auths = {row['authentication_id']: row for row in plan.get('authentications', [])}
    goal_map = {row['id']: row for row in goals}
    result, seen = [], set()
    for index, row in enumerate(raw['compromises']):
        path = f'threat_model/compromises/{index}'
        if not isinstance(row, dict) or set(row) not in ({'authentication_id', 'timing', 'goal_id'}, {'key_id', 'timing', 'goal_id'}):
            _error('unknown', path, 'one explicit authentication or shared-key reference, timing and goal_id required')
        if 'key_id' in row:
            key_id = row['key_id']
            declared = {k['key_id'] for k in [*plan.get('shared_keys', []), *plan.get('shared_associations', [])]}
            if not isinstance(key_id, str) or key_id not in declared:
                _error('reference', path + '/key_id', 'key_id must reference an explicitly declared shared key')
        else:
            if not isinstance(row['authentication_id'], str):
                _error('unknown', path + '/authentication_id', 'complete authentication reference required')
            auth = auths.get(row['authentication_id'])
            if auth is None:
                _error('reference', path + '/authentication_id', 'unknown authentication relation')
            if auth['kind'] == 'signature':
                key_id = str(auth.get('key_pair_id') or auth['authentication_id']) + 'SigningPrivateKey'
            elif auth['kind'] in {'mac', 'aead'}:
                key_id = auth.get('shared_key_id', auth['authentication_id'] + 'SharedKey')
            else:
                _error('unsupported', path, 'only declared signature, MAC or shared AEAD keys can be revealed here')
        if key_id not in private_keys:
            _error('reference', path, 'authentication does not resolve to a private/shared key')
        if private_keys[key_id].get('derivation_ref'):
            _error('unsupported',path,'derived-key disclosure needs an explicit local/session-state capability; no persistent pre-shared reveal fallback')
        if key_id in seen:
            _error('conflict', path, 'one explicit reveal policy per key is required')
        seen.add(key_id)
        capability = {'id': 'ThreatReveal_' + key_id, 'key_id': key_id, 'timing': row['timing']}
        if row['timing'] == 'after_commit':
            goal = goal_map.get(row['goal_id']) if isinstance(row['goal_id'], str) else None
            if goal is None or not goal.get('commit_event'):
                _error('reference', path + '/goal_id', 'after_commit requires a named agreement goal with a commit event')
            capability['after_event'] = goal['commit_event']
        elif row['timing'] != 'any_time' or row['goal_id'] is not None:
            _error('unsupported', path, 'select any_time with null goal_id, or after_commit with an explicit agreement goal; other timing remains unsupported')
        result.append(capability)
    return {'network': raw['network'], 'compromises': result}


def validate_environment_threat_model(raw, keys, events, *, audit_texts=()):
    """Validate imported host environments as strictly as elaborated plans."""
    if not isinstance(raw, dict) or set(raw) != {'network', 'compromises'} or raw.get('network') != 'active_dolev_yao':
        _error('unsupported', 'threat_model', 'unsupported or incomplete symbolic attacker model')
    if not isinstance(raw['compromises'], list):
        _error('unknown', 'threat_model/compromises', 'explicit compromise list required')
    status = analyze_threat_text(audit_texts, key_rows=keys.values())
    no_compromise, positive, unsupported = status.no_compromise, status.positive, status.unsupported
    if unsupported:
        _error('unsupported', 'threat_model', 'imported audit text declares unsupported attacker capabilities')
    if no_compromise and raw['compromises'] or positive and not raw['compromises']:
        _error('conflict', 'threat_model', 'executable attacker contradicts the bound threat description')
    if _AFTER_COMPLETION.search(' '.join(audit_texts)) and any(isinstance(row, dict) and row.get('timing') == 'any_time' for row in raw['compromises']):
        _error('conflict', 'threat_model', 'completion timing cannot be discarded on import')
    if status.needs_clarification:
        _error('unknown', 'threat_model', 'bound threat text contains unresolved condition, scope or negation; clarify it before import')
    seen, ids = set(), set()
    for index, row in enumerate(raw['compromises']):
        path = f'threat_model/compromises/{index}'
        if not isinstance(row, dict) or set(row) != ({'id', 'key_id', 'timing', 'after_event'} if row.get('timing') == 'after_commit' else {'id', 'key_id', 'timing'}):
            _error('unknown', path, 'invalid capability fields')
        key = keys.get(row['key_id']) if isinstance(row['key_id'], str) else None
        if key is None or key['kind'] not in ('signing_private', 'shared', 'decryption_private'):
            _error('reference', path + '/key_id', 'reveal requires a declared private/shared key')
        if key.get('derivation_ref'):
            _error('unsupported',path,'derived-key disclosure has no supported local/session-state capability')
        if not isinstance(row['id'], str) or re.fullmatch(r'[A-Za-z][A-Za-z0-9_]*', row['id']) is None:
            _error('reference', path + '/id', 'invalid capability identifier')
        if row['key_id'] in seen or row['id'] in ids:
            _error('conflict', path, 'duplicate key policy or capability ID')
        seen.add(row['key_id']); ids.add(row['id'])
        if row['timing'] == 'after_commit':
            if not isinstance(row['after_event'], str) or row['after_event'] not in events or events[row['after_event']]['kind'] != 'commit':
                _error('reference', path + '/after_event', 'completion gate must name a declared commit event')
        elif row['timing'] != 'any_time':
            _error('unsupported', path + '/timing', 'unsupported reveal timing')
    return deepcopy(raw)


def project_threat_capabilities(environment):
    threat = environment.normalized.get('threat_model', {'compromises': []})
    return [{'id': row['id'], 'key_id': row['key_id'],
        'kind': 'reveal_shared_key' if environment.keys[row['key_id']]['kind'] == 'shared' else 'reveal_long_term_key',
        **({'after_event': row['after_event']} if row['timing'] == 'after_commit' else {})}
        for row in threat['compromises'] if environment.keys[row['key_id']].get('instance_scope') != 'association']

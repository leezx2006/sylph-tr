"""Conservative citation coverage signals, never natural-language entailment.

Exact span checking remains in the review boundary. These public bilingual
concepts catch obviously irrelevant/underspecified citations and ask a human to
repair or supplement them. A lexical match cannot certify a relation or grant
the independent fidelity authority needed at final acceptance.
"""
import re

EVIDENCE_POLICY_VERSION = 'sylph-tr.relation-evidence/3.2'
CONCEPTS = {
    'identity': ('identity', 'identities', 'agent', 'principal', '身份', '标识'),
    'session_id': ('session', '会话'),
    'nonce': ('nonce', 'challenge', '随机数', '挑战'),
    'challenge': ('challenge', 'nonce', '挑战', '随机数'),
    'request': ('request', '请求'),
    'payload': ('payload', 'data', 'message', 'context', '载荷', '数据', '消息', '上下文'),
    'public': ('public', '公开', '公共'),
    'fresh': ('fresh', 'generat', 'creat', 'new nonce', '新鲜', '生成', '新建', '随机'),
    'initial': ('initial', 'pre-shared', 'pinned', 'preconfigur', '预置', '初始', '预配'),
    'received': ('receiv', 'claim', '接收', '声称', '声明身份'),
    'transcript': ('transcript', 'bind', 'contain', 'both identities', '签署', '签名', '转录', '绑定', '包含'),
    'signature': ('sign', '签名', '签署'),
    'public_key': ('public key', 'public-key', 'verification key', '公钥', '验签公钥'),
    'mac': ('mac', 'message authentication code', '消息认证码'),
    'dh': ('diffie', 'dh ', 'dh-', 'key exchange', '密钥交换', '共享秘密'),
    'hash': ('hash', 'digest', '哈希', '散列', '摘要'),
    'pair': ('pair', 'tuple', 'concat', '元组', '二元', '配对', '拼接'),
    'projection': ('project', 'field', 'component', 'extract', '分量', '字段', '提取', '投影'),
    'encryption': ('encrypt', 'ciphertext', '加密', '密文'),
    'message_flow': ('send', 'sent', 'return', 'receiv', 'transmit', 'deliver', '发送', '返回', '接收', '传输'),
    'state': ('state', 'stor', 'consum', 'pending', 'linear', 'persistent', '状态', '保存', '存储', '消费', '持久', '线性'),
    'acceptance': ('accept', 'commit', '接受', '接纳', '提交'),
    'behavior_order': ('before', 'after', 'then', '先', '之后', '之前', '然后', '失败', 'failure'),
    'comparison': ('equal', 'compar', 'match', '相等', '比较', '匹配', '一致'),
    'agreement': ('agreement', 'authentication', 'authenticat', '一致', '认证'),
    'secrecy': ('secrecy', 'secret', 'confidential', '保密', '秘密', '机密'),
    'exists_trace': ('executab', 'reachab', 'trace', '可执行', '可达', '轨迹'),
    'threat': ('dolev', 'yao', 'attacker', 'adversar', 'network', 'compromise', '泄露', '攻击', '网络'),
    'abstraction': ('symbolic', 'abstraction', 'ideal', 'algebra', 'model', '符号', '抽象', '理想', '代数', '模型'),
}


def _contains(text, word):
    # Controlled stems start at a word boundary. "assigns" is not "signs".
    if re.search('[A-Za-z]', word):
        if word == 'sign':
            return bool(re.search(r'\b(?:sign|signs|signed|signing|signature|signatures)\b',text,re.I))
        stems = {'generat','creat','preconfigur','receiv','contain','sign','project','encrypt',
                 'stor','consum','accept','executab','reachab','compar','authenticat','adversar',
                 'send','return','transmit','deliver','initial','bind','equal','match','public',
                 'hash','digest','pair','tuple','concat','field','component','extract','commit','secret'}
        return bool(re.search(r'(?<![A-Za-z0-9_])' + re.escape(word) +
                              (r'[A-Za-z]*\b' if word in stems else r'(?![A-Za-z0-9_])'), text, re.I))
    return word in text


def _symbol_contains(text, symbol):
    """Protocol symbols are case-sensitive tokens, never possessive suffixes."""
    matches = re.finditer(r"(?<![A-Za-z0-9_'’])" + re.escape(symbol) + r'(?![A-Za-z0-9_])', text)
    for match in matches:
        if symbol == 'A':
            # The indefinite article is not an occurrence of protocol role A.
            following = re.match(r'\s+([a-z]+)\b', text[match.end():])
            if following and following[1] not in {'sends','send','receives','receive','signs','sign',
                    'generates','generate','creates','create','knows','encrypts','decrypts','verifies',
                    'accepts','stores','consumes','returns','transmits','does','never','cannot',
                    'and','or','to','is','has','uses','compares','checks'}:
                continue
        return True
    return False


def _role_aliases(source):
    """Exact explicit role descriptions only; ambiguous aliases remain unusable."""
    result = {}
    pattern = r'\b(client|server|initiator|responder|sender|receiver)\s+([A-Z][A-Za-z0-9_]*)\b'
    for match in re.finditer(pattern, source, re.I):
        alias, symbol = match[1].lower(), match[2]
        if not symbol[0].isupper():
            continue
        prefix = re.split(r'[.!?\n]', source[:match.start()])[-1]
        if re.search(r'\b(?:not|never|neither|without)\b', prefix, re.I):
            continue
        result.setdefault(alias, {}).setdefault(symbol, []).append(dict(
            start=match.start(), end=match.end(), quote=match[0]))
    return result


def _role_matches(text, role, source):
    if _symbol_contains(text, role):
        return dict(matched_terms=[role], basis='relation_quote')
    matches = [(alias, members[role]) for alias, members in _role_aliases(source).items()
               if len(members)==1 and role in members and _contains(text, alias)]
    if matches:
        return dict(matched_terms=[a for a,_ in matches], basis='source_bound_role_alias',
            alias_declarations=[span for _,spans in matches for span in spans],
            source_entailment_proved=False)
    return None


def _sensitive_form(group, row, text):
    """Recognize only explicit finite forms; never a general scope parser."""
    if not isinstance(row, dict): return None
    if group == 'base_values' and row.get('source') == 'fresh' and isinstance(row.get('source_role'),str):
        actor = re.escape(row['source_role'])
        if re.search(r'\b'+actor+r'\s+(?:does not|never|must not|cannot)\s+(?:generates?|creates?)\b',text,re.I):
            return 'explicit_negative'
        if any(re.search(r'\b'+actor+r'\s+(?:generates?|creates?)\b',s,re.I) and
            re.search(r'\b(?:if|unless|provided that)\b',s,re.I)for s in re.split(r'[.!?\n]',text)):
            return 'scope_requires_review'
    if group == 'authentications' and row.get('kind') == 'signature':
        actor = re.escape(str(row.get('producer_role', '')))
        if re.search(r'\b' + actor + r'\s+(?:does\s+not|never|must\s+not|cannot)\s+signs?\b', text, re.I):
            return 'explicit_negative'
        if any(re.search(r'\b'+actor+r'\s+signs?\b', sentence, re.I) and
            re.search(r'\b(?:if|unless|provided that|not necessarily)\b', sentence, re.I)
            for sentence in re.split(r'[.!?\n]', text)):
            return 'scope_requires_review'
    if group == 'messages':
        actor = re.escape(str(row.get('sender', '')))
        if re.search(r'\b'+actor+r'\s+(?:does not|never|must not|cannot)\s+(?:sends?|transmits?|returns?)\b', text,re.I):
            return 'explicit_negative'
        if any(re.search(r'\b'+actor+r'\s+(?:sends?|transmits?|returns?)\b', sentence,re.I) and
            re.search(r'\b(?:if|unless|provided that)\b',sentence,re.I) for sentence in re.split(r'[.!?\n]',text)):
            return 'scope_requires_review'
        arrows = re.findall(r'\b([A-Za-z][A-Za-z0-9_]*)\s*(?:--?>|→)\s*([A-Za-z][A-Za-z0-9_]*)\s*:', text)
        if len(arrows) == 1 and tuple(arrows[0]) != (row.get('sender'), row.get('receiver')):
            return 'direction_conflict'
        flows = re.findall(r'\b([A-Z][A-Za-z0-9_]*)\s+(?:sends|transmits|returns)\b[^.!?\n]{0,120}?\bto\s+([A-Z][A-Za-z0-9_]*)\b',text)
        if len(flows)==1 and tuple(flows[0]) != (row.get('sender'),row.get('receiver')):
            return 'direction_conflict'
    return None


def relation_evidence_review(target, row, spans, *, source_text, explicit_user=False, field_evidence=None):
    """Return auditable coverage signals and missing lexical requirements.

Only public semantic fields and attached excerpts are inspected. In particular,
neither host-derived IDs nor a source hash is semantic evidence.
"""
    group = target.split('/')[0]
    text = ' '.join(span['quote'] for span in spans)
    sensitive_form = _sensitive_form(group, row, text)
    # Only unique explicit aliases are substituted in a temporary diagnostic
    # view. Original quotes and the protocol AST remain unchanged.
    alias_text = text
    for alias, members in _role_aliases(source_text).items():
        if len(members)==1:
            alias_text=re.sub(r'\b(?:the\s+)?'+re.escape(alias)+r'\b',next(iter(members)),alias_text,flags=re.I)
    sensitive_form = sensitive_form or _sensitive_form(group, row, alias_text)
    requirements, matches, role_fields = [], [], ()
    field_evidence = field_evidence or {}
    if group == 'roles' and isinstance(row, dict):
        requirements.append(('participant', [row['role_id']]))
    elif group == 'base_values' and isinstance(row, dict):
        concept = 'identity' if row.get('kind') == 'agent' else row.get('kind')
        # Value/output IDs are addresses, never source terminology or type evidence.
        aliases = list(CONCEPTS.get(concept, ()))
        if aliases:
            requirements.append(('value_subject', aliases))
        if row.get('source') in CONCEPTS:
            requirements.append(('value_source', CONCEPTS[row['source']]))
    else:
        concept = {'transcripts': 'transcript', 'pairs': 'pair', 'pair_projections': 'projection',
            'dh_exchanges': 'dh', 'hash_bindings': 'hash', 'encryptions': 'encryption',
            'public_key_values': 'public_key',
            'messages': 'message_flow', 'states': 'state', 'threat_assumptions': 'threat',
            'threat_model': 'threat', 'modeling_abstractions': 'abstraction',
            'shared_keys': 'initial', 'behavior_constraints': 'message_flow' if isinstance(row, dict) and row.get('kind') == 'message_occurrence' else 'comparison' if isinstance(row, dict) and row.get('kind') == 'compare' else 'state' if isinstance(row, dict) and row.get('kind') == 'state_order' else 'acceptance' if isinstance(row, dict) and row.get('kind') == 'accept' else 'behavior_order'}.get(group)
        if group == 'authentications' and isinstance(row, dict):
            concept = row.get('kind')
        if group == 'security_intents' and isinstance(row, dict):
            kind = row.get('kind')
            concept = 'agreement' if kind in ('injective_agreement', 'noninjective_agreement', 'session_key_consistency') else kind
        if concept in CONCEPTS:
            requirements.append(('relation_semantics', CONCEPTS[concept]))

    # A citation naming different participants is suspicious when the actual
    # participant is named in the original text. Never guess a renamed entity.
    if isinstance(row, dict):
        role_fields = ('producer_role',) if group == 'authentications' else ('sender', 'receiver') if group == 'messages' else ('owner',) if group == 'states' else ()
        for field in role_fields:
            role = row.get(field)
            if isinstance(role, str) and _symbol_contains(source_text, role):
                requirements.append((field, [role]))

    # A field citation can support only the concept controlled by that field.
    # In particular a source clarification cannot establish the identity/type,
    # participant, or operation semantics of the whole enclosing relation.
    concept_fields = {'value_source': ('source',), 'value_subject': ('kind',)}
    if group in ('authentications', 'security_intents'):
        concept_fields['relation_semantics'] = ('kind',)
    for field in ('producer_role', 'sender', 'receiver', 'owner'):
        concept_fields[field] = (field,)
    for name, aliases in requirements:
        if name in ('participant','producer_role','sender','receiver','owner'):
            evidence = _role_matches(text, aliases[0], source_text)
            if evidence:
                matches.append(dict(concept=name, **evidence))
                continue
            words = []
        else:
            words = [word for word in aliases if _contains(text, word)]
        if name == 'relation_semantics' and group == 'messages' and re.search(r'(?:--?>|→)\s*\w+\s*:', text):
            words.append('explicit_arrow_notation')
        if name == 'relation_semantics' and group == 'pairs' and re.search(r'<[^<>]+,[^<>]+>|\([^()]+,[^()]+\)', text):
            words.append('explicit_tuple_notation')
        if sensitive_form and ((group == 'authentications' and name == 'relation_semantics') or
                sensitive_form == 'explicit_negative' and (group == 'messages' and name == 'relation_semantics'
                    or group == 'base_values' and name == 'value_source')):
            words = []
        if words:
            matches.append(dict(concept=name, matched_terms=sorted(set(words)), basis='relation_quote'))
            continue
        for field in concept_fields.get(name, ()):
            evidence = field_evidence.get(field)
            if not evidence:
                continue
            field_text = ' '.join(span['quote'] for span in evidence.get('spans', []))
            terms = [word for word in aliases if (_symbol_contains(field_text,word)
                if name in ('participant','producer_role','sender','receiver','owner') else _contains(field_text,word))]
            if terms:
                matches.append(dict(concept=name, matched_terms=sorted(set(terms)),
                    basis='field_quote', field_target=evidence['target'], origin=evidence['origin'],
                    source_entailment_proved=False))
                break
    missing = [name for name, _ in requirements if name not in {m['concept'] for m in matches}]
    # Pending supplemental text remains a proposal, but the human can explicitly
    # confirm it through the existing bound review flow. Source evidence is not
    # fabricated to turn user instructions into an original protocol quotation.
    observed_missing = list(missing)
    if explicit_user:
        status, missing = 'explicit_user_interpretation', []
    else:
        status = 'insufficient' if missing else 'lexically_plausible'
    if sensitive_form:
        status = 'contradicted' if sensitive_form in ('explicit_negative', 'direction_conflict') else 'scope_requires_review'
    fields = {'value_subject': 'kind', 'value_source': 'source', 'participant': 'role_id',
              'relation_semantics': 'kind', **{f: f for f in role_fields}} if isinstance(row, dict) else {}
    clarifications = [dict(target=target+'/'+fields[name] if isinstance(row, dict) and fields.get(name) in row else target,
        concept=name, question=('请明确此值的类型并提供相应原文或用户补充；已知来源不因此丢弃。' if name == 'value_subject'
            else '请提供此字段的原文依据或明确补充解释；其他已知字段保持不变。')) for name in missing]
    return dict(policy_version=EVIDENCE_POLICY_VERSION, relation_target=target,
        status=status, review_status='pending_human_review',
        sensitive_form=sensitive_form, lexical_gaps_are_advisory=True,
        required_concepts=[name for name, _ in requirements], matched_concepts=matches,
        missing_concepts=missing, observed_missing_concepts=observed_missing, clarifications=clarifications,
        source_entailment_proved=False,
        authority='lexical_coverage_signal_only', independent_fidelity_review_required=True)

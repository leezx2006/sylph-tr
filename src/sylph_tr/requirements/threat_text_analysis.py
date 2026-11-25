"""Conservative lexical checks for the finite legacy attacker-text bridge.

This is not a natural-language entailment checker.  It recognizes a small set
of unconditional key-protection statements.  Conditional, scoped or uncertain
statements require a reviewed structured interpretation; matching a protection
phrase never removes the surrounding conditions or additional capabilities.
"""
from dataclasses import dataclass
import json
import re


_KEY = r'(?:(?:long[- ]term|private|secret|signing|shared|decryption)\s+)*keys?'
_LOSS = r'(?:compromised|revealed|leaked|disclosed|exposed|corrupted)'
_ACCESS = r'(?:steal|obtain|access|learn|extract|expose)'
_ADVERSARY = r'(?:attacker|adversary|intruder)'
_NO_COMPROMISE = re.compile(
    rf'\b(?:without|no)\s+{_KEY}\s+compromise\b'
    rf'|\bno\s+{_KEY}\s+(?:is|are|can be|will be)\s+(?:ever\s+)?{_LOSS}\b'
    rf'|\buncompromised\s+{_KEY}\b'
    rf'|\b(?:without|no)\s+(?:compromise|disclosure|reveal|leakage)\s+of\s+(?:(?:the|any|our)\s+)?{_KEY}\b'
    rf'|\b{_KEY}\s+(?:(?:is|are|remain|remains|stay|stays)\s+uncompromised)\b'
    rf'|\b{_KEY}\s+(?:(?:is|are|will be|must be)\s+(?:not|never)\s+|(?:can(?:not| not)|must not|will not|may not)\s+be\s+|(?:will|must|can)\s+never\s+be\s+){_LOSS}\b'
    rf'|\b{_KEY}\s+never\s+(?:leak|leaks)\b'
    rf'|\b{_ADVERSARY}\s+(?:can(?:not| not)|must not|will not|may not)\s+(?:ever\s+)?{_ACCESS}\s+(?:the\s+)?{_KEY}\b'
    r'|(?:私钥|密钥)(?:永远|始终)?(?:永不|绝不|不会|不能|不得|不)(?:被(?:(?:攻击者|对手|敌手))?)?(?:泄露|泄漏|公开|窃取|获取|获得|提取|攻陷|妥协)'
    r'|(?:不允许|禁止)(?:私钥|密钥)(?:泄露|泄漏|妥协)', re.I)
_COMPROMISE = re.compile(
    r'\b(?:compromis\w*|reveal\w*|corrupt\w*|leak\w*|disclos\w*|forward.secrecy|eck|pfs)\b'
    r'|泄露|泄漏|妥协|攻陷|前向保密', re.I)
_PRIVATE_ACCESS = re.compile(
    r'\b(?:steal\w*|obtain\w*|access\w*|learn\w*|expos\w*|extract\w*)\b.{0,100}\b(?:private|secret|signing|long.term|shared|session)\b.{0,40}\bkeys?\b'
    rf'|\b{_KEY}\b.{{0,60}}\b(?:known|available|accessible|public|published|released)\b'
    r'|(?:窃取|获取|获得|知道|掌握|读取|提取).{0,30}(?:私钥|秘密密钥|长期密钥|共享密钥|会话密钥)'
    r'|(?:私钥|密钥).{0,30}(?:公开|发布|公布|可获取|被窃取|被获取|被获得|被提取)', re.I)
_PUBLIC_KEY_NOUN = re.compile(
    r'\b(?:public[- ]+(?:(?:verification|encryption)\s+)?keys?|(?:verification|encryption)\s+(?:public\s+)?keys?)\b|公钥', re.I)
_UNSUPPORTED = re.compile(
    r'\b(?:passive|quantum|computational|adaptive.corruption|ephemeral.key|session.key.reveal)\b'
    r'|被动攻击|量子攻击|计算安全|临时密钥泄露|会话密钥泄露', re.I)
_FORGERY = re.compile(
    r'\b(?:forg\w*|counterfeit\w*|fabricat\w*|manufactur\w*)\b.{0,50}\bsignatures?\b'
    r'|\bsignatures?\b.{0,50}\b(?:forg\w*|counterfeit\w*|fabricat\w*)\b'
    r'|伪造.{0,12}签名|签名.{0,12}伪造', re.I)
_UNKEYED_SIGNATURE = re.compile(
    rf'\b{_ADVERSARY}\b.{{0,60}}\b(?:create|generate|produce|construct|compute)\w*\b.{{0,30}}\bvalid\s+signatures?\b'
    r'|\b(?:create|generate|produce|construct|compute)\w*\b.{0,30}\bsignatures?\b.{0,80}\bwithout\b.{0,50}\b(?:private|signing|secret)\s+keys?\b'
    r'|(?:攻击者|对手|敌手).{0,40}(?:生成|制造|产生|构造).{0,20}(?:合法|有效)签名'
    r'|(?:不持有|不知道|无需|没有).{0,20}(?:私钥|签名密钥).{0,40}(?:生成|制造|产生|构造).{0,20}签名', re.I)
_NO_FORGERY = re.compile(
    rf'\b(?:{_ADVERSARY}\s+)?(?:can(?:not| not)|does not|never|will never|is unable to)\s+forges?\s+(?:valid\s+)?signatures?\b'
    r'|\bno\s+(?:additional\s+)?signature[- ]forging\s+capability\s+is\s+(?:ever\s+)?granted\b'
    r'|\bsignatures?\s+(?:can(?:not| not)|will never)\s+be\s+forged\b'
    r'|(?:(?:攻击者|对手|敌手))?(?:不能|无法|不可)(?:被)?伪造签名|签名(?:不能|无法|不可)(?:被)?伪造', re.I)
_ACTOR = re.compile(rf'\b{_ADVERSARY}\b|攻击者|对手|敌手', re.I)
_SIGNATURE_REFERENCE = re.compile(r'\bsignatures?\b|签名', re.I)
_NEUTRAL_SIGNATURE_CLAUSE = re.compile(
    r'^\s*(?:(?:perfect\s+)?symbolic\s+(?:ordinary\s+)?(?:signatures|cryptography|primitives)(?:\s+and\s+tuples)?'
    r'|signature\s+verification\s+is\s+(?:idealized|symbolic|perfect)|(?:理想|符号|符号化)(?:数字)?签名)\s*$', re.I)
_KNOWN_ACTOR_CLAUSE = re.compile(
    rf'\b{_ADVERSARY}\s+controls?\s+(?:the\s+)?(?:active\s+)?(?:public\s+)?network\b'
    rf'|\b{_ADVERSARY}\s+(?:may|can)\s+(?:reveal|obtain|learn|steal|extract)\s+(?:the\s+)?(?:declared\s+)?{_KEY}\b'
    rf'|\b{_ADVERSARY}\s+(?:may|can)\s+(?:obtain|access|learn|know)\s+(?:the\s+)?(?:public\s+(?:verification\s+|encryption\s+)?|verification\s+public\s+|encryption\s+public\s+)keys?\b'
    r'|(?:攻击者|对手|敌手)(?:可以|能够|可|能)?控制(?:公共|公开)?网络', re.I)
# These cues are checked on intact sentences before consuming any negation.
# The bridge does not choose a session, subset, exception, probability or
# negation scope on the user's behalf, even when a partial phrase looks safe.
_CONDITIONAL = re.compile(
    r'\b(?:if|unless|until|before|after|afterwards|thereafter|once|when|while|except|provided|assuming|during|initially|eventually|temporarily|sometimes|only|some|certain|subset|possibly|probably|perhaps|might|normally|usually)\b'
    r'|(?:之前|之后|以前|以后|前|后|直到|除非|如果|若|仅|只|部分|某些|一些|个别|可能|通常|初始|暂时|首次|第一次|每次)', re.I)
_UNCERTAIN_NEGATION = re.compile(
    r'\b(?:not\s+(?:never|always|uncompromised|true|guaranteed|necessarily|impossible)|cannot\s+guarantee|can\s+not\s+guarantee|no\s+guarantee|cannot\s+rule\s+out|not\s+without)\b'
    r'|\b(?:false|untrue|incorrect|denied|disputed|not\s+the\s+case|may\s+not)\b'
    r'|(?:不能|无法|不)(?:保证|确保|排除)|并非|不是.{0,15}(?:不|永不|不会)|不可能不|未必|不成立|不是真的|错误的', re.I)
_NAMED_SCOPE = re.compile(
    rf"\b[A-Za-z][A-Za-z0-9_]*['’]s\s+(?:{_KEY})\b"
    r'|[A-Za-z][A-Za-z0-9_]*\s*的\s*(?:私钥|密钥)'
    r'|(?:甲方|乙方|发送者|接收者|客户端|服务器|其中一方)(?:的)?(?:签名|长期|共享)?(?:私钥|密钥)', re.I)
_SENSITIVE = re.compile(rf'\b{_KEY}\b|\b{_ADVERSARY}\b|私钥|密钥|攻击者|对手', re.I)
_KEY_REFERENCE = re.compile(rf'\b{_KEY}\b|私钥|密钥', re.I)
_CONTINUATION = re.compile(
    r'\b(?:it|its|they|their|them|this|these|those|that|the latter|the claim|the assumption|the statement|afterwards|thereafter|subsequently)\b'
    r'|之后|随后|然后|全部|它们|其|上述|这一点', re.I)
_ANAPHORIC_ASSERTION = re.compile(
    r'^\s*(?:it|its|they|their|them|this|these|those|that|the latter|the claim|the assumption|the statement)\b'
    r'|\b(?:it|they)\s+(?:is|are|was|were|becomes?|can|may|must|will|has|have|holds?|ends?|expires?)\b'
    r'|^\s*(?:它们?|其|上述|这一点|这项|该项)', re.I)
_STRUCTURAL_SUBJECT = re.compile(
    r'^\s*(?:this|that|these|those|the)\s+(?:(?:linear|persistent|local|public|private|session)\s+)*'
    r'(?:states?|messages?|transcripts?|operations?|steps?|edges?|fields?|components?|values?)\b', re.I)
_ANAPHORIC_CAPABILITY = re.compile(
    r'\b(?:reveal|leak|disclose|publish|release|obtain|steal|learn|extract|access)\w*\b\s+(?:it|them|these|those)\b'
    r'|(?:公开|发布|公布|泄露|泄漏|窃取|获取|获得|提取)(?:它们?|其)', re.I)
_SCOPE_FRAGMENT = re.compile(
    r'^\s*(?:(?:but|however|and)\s*[,，:]?\s*)?(?:except|unless|until|before|after|during|once|when|if|only|provided|for)\b'
    r'|^\s*(?:但|不过|而|且)?(?:除非|如果|若|仅|只|之前|之后|以前|以后|直到|会话.{0,10}[前后])', re.I)

# Accept a protection span only in this finite outer frame.  This allowlist
# is deliberately narrower than arbitrary grammatical prose: neither "It is
# false that ..." nor an unrecognized outer predicate can confer a global
# no-compromise assumption merely because a protected phrase occurs inside it.
_NEUTRAL_PROTECTION_FRAME = (
    re.compile(r'\b(?:active\s+)?(?:symbolic\s+)?Dolev[- ]Yao(?:-controlled)?(?:\s+(?:public\s+)?network)?(?:\s+attacker)?\b', re.I),
    re.compile(r'\b(?:perfect\s+)?symbolic\s+(?:signatures|cryptography|primitives|hashes|encryption|tuples|MACs)\b', re.I),
    re.compile(r'\bdeclared\s+(?:signing|private|shared|long-term)[- ]keys?\s+(?:reveal|disclosure|compromise)\b',re.I),
    re.compile(r'^\s*require\s+an?\s+executable\s+(?:trace|run)\s*,?\s*(?:with|under)\b', re.I),
    re.compile(r'^\s*(?:check|verify|prove|require)\s+(?:honest\s+)?(?:executability|injective agreement|noninjective agreement|authentication|secrecy)'
        r'(?:\s*(?:,|and)\s*(?:executability|injective agreement|noninjective agreement|authentication|secrecy))*\s+(?:under|with)\b',re.I),
    re.compile(rf'\b(?:to|by)\s+(?:the\s+)?{_ADVERSARY}\b', re.I),
    re.compile(r'\b(?:at all times|always)\b', re.I),
    re.compile(r'\bno computational(?: or implementation)? claims?\b', re.I),
    re.compile(r'\b(?:the|a|an|all|our|and|with|use|assume|under|in)\b', re.I),
    re.compile(r'(?:所有|全部|假设|且|并且|以及|始终)'),
)


def _is_neutral_protection_frame(residue):
    for pattern in _NEUTRAL_PROTECTION_FRAME:
        residue = pattern.sub(' ', residue)
    return re.fullmatch(r'[\s,:，：()（）&-]*', residue) is not None


def _protected_key_ids(span, private_keys):
    """A class or singular noun must actually cover the generated keys.

    Named-role protections never reach here as global claims.  An unqualified
    no-key-compromise statement covers all supported long-term keys, whereas
    "the signing key" cannot protect several keys or an unrelated shared key.
    "No private key compromise" is a generic class statement, not one key.
    "私钥" is a class noun; it still does not cover a shared key.
    """
    kinds = {'signing_private', 'shared', 'decryption_private'}
    if re.search(r'\bshared\b|共享', span, re.I):
        kinds = {'shared'}
    elif re.search(r'\bsigning\b|签名', span, re.I):
        kinds = {'signing_private'}
    elif re.search(r'\bdecryption\b|解密', span, re.I):
        kinds = {'decryption_private'}
    elif re.search(r'\bprivate\b|私钥', span, re.I):
        kinds = {'signing_private', 'decryption_private'}
    matched = [row['id'] for row in private_keys if row['kind'] in kinds]
    generic = bool(re.search(r'\b(?:without|no)\b|\bkeys\b|私钥|密钥', span, re.I))
    if not generic and len(matched) > 1:
        return set()
    return set(matched)


def _normalize(text):
    # Expand only ordinary negative auxiliary contractions.  No words or
    # punctuation with a bearing on logical scope are discarded.
    text = text.replace('’', "'")
    for contraction, expanded in (("aren't", 'are not'), ("isn't", 'is not'),
                                  ("can't", 'cannot'), ("won't", 'will not')):
        text = re.sub(rf'\b{re.escape(contraction)}\b', expanded, text, flags=re.I)
    return text


def source_policy_text_units(text):
    """Keep prose and JSON string leaves separate, without discarding either.

    Public fixtures may embed their structured contract after the prose. A JSON
    field named ``key`` followed by a different field's ``public`` must not turn
    into a disclosure sentence. String keys/values still undergo screening;
    valid JSON is not an escape hatch for embedded threat prose. Malformed JSON
    stays intact for conservative screening and the normal input review.
    """
    decoder = json.JSONDecoder()
    units, cursor = [], 0
    for match in re.finditer(r'[\[{]', text):
        if match.start() < cursor:
            continue
        try:
            value, end = decoder.raw_decode(text, match.start())
        except (ValueError, RecursionError):
            continue
        if not isinstance(value, (dict,list)):
            continue
        units.append(text[cursor:match.start()])
        stack = [value]
        while stack:
            node = stack.pop()
            if isinstance(node,str):
                units.append(node)
            elif isinstance(node,list):
                stack.extend(reversed(node))
            elif isinstance(node,dict):
                children = []
                for key, value in node.items():
                    if isinstance(value,str) and (_KEY_REFERENCE.search(key) or _ACTOR.search(key)):
                        # Preserve an explicit policy subject/predicate pair,
                        # while never combining unrelated fields.
                        children.append(key+' '+value)
                    else:
                        children.extend((key,value))
                stack.extend(reversed(children))
        cursor = end
    units.append(text[cursor:])
    return units


def source_policy_relevance(sentence):
    """Select policy-bearing key/signature prose without treating honest signing
    or ordinary public-key use as an attacker capability. Selection is not a
    decision: the intact clause still goes through negation/scope analysis.
    """
    sentence = _normalize(sentence)
    private = _PUBLIC_KEY_NOUN.sub(' ', sentence)
    return bool(_NO_COMPROMISE.search(private) or
        (_KEY_REFERENCE.search(private) and (_COMPROMISE.search(private) or _PRIVATE_ACCESS.search(private))) or
        _FORGERY.search(sentence))


def source_key_policy_clauses(sentence):
    """Restore the explicit key subject for coordinated passive predicates.

    Conditions or uncertain negation keep the whole sentence intact. Ordinary
    cryptographic prose in a new clause is still screened separately; e.g. a
    signature not revealing its message is not a private-key reveal.
    """
    subject=re.match(rf'^\s*((?:(?:all|the|our)\s+)?{_KEY})\s+(is|are)\b',sentence,re.I)
    if not subject or _CONDITIONAL.search(sentence) or _UNCERTAIN_NEGATION.search(sentence):
        return [sentence]
    clauses=re.split(r'[,，]|\b(?:and|but)\b',sentence,flags=re.I)
    result=[clauses[0]]
    for clause in clauses[1:]:
        if re.match(rf'^\s*(?:(?:not|never|publicly)\s+)*(?:{_LOSS}|public|published|released|available|accessible)\b',clause,re.I):
            clause=subject[1]+' '+subject[2]+' '+clause.strip()
        result.append(clause)
    return result


def source_policy_continuation(sentence):
    """An omitted subject/qualification requires context, never silent dropping."""
    # Demonstratives with a concrete protocol/document subject do not refer to
    # the preceding key policy. Keep actual disclosure/capability predicates
    # sensitive even when a document or message is their grammatical subject.
    concrete_subject = (_STRUCTURAL_SUBJECT.search(sentence) or re.match(
        r'^\s*(?:this|that|these|those|the)\s+(?:(?:explicit|static-role|symbolic|development|public|source|canonical|test|formal|protocol|reference|authored|complete|bounded|current|proposed)\s+)*'
        r'(?:models?|drafts?|studies|study|examples?|specifications?|controls?)\b', sentence, re.I))
    sensitive = bool(_COMPROMISE.search(sentence) or _PRIVATE_ACCESS.search(sentence) or
                     _FORGERY.search(sentence) or _ACTOR.search(sentence) or _ANAPHORIC_CAPABILITY.search(sentence))
    if concrete_subject and not sensitive:
        return False
    return bool(_SCOPE_FRAGMENT.search(sentence) or _ANAPHORIC_ASSERTION.search(sentence) or
        re.match(r'^\s*(?:he|she|它|他|她)\b', sentence, re.I) or
        (_CONTINUATION.search(sentence) and re.search(
            r'\b(?:public|available|released|published|disclosed)\b|公开|泄露|公布', sentence, re.I)))


@dataclass(frozen=True)
class ThreatTextStatus:
    no_compromise: bool
    positive: bool
    unsupported: bool
    needs_clarification: bool


def analyze_threat_text(texts, *, key_rows=()):
    """Check each original sentence, retaining unconsumed capability words.

    Only recognized protection spans inside the finite neutral outer frame
    above qualify as unconditional.  Unconsumed predicates require review;
    this is an allowlist, not a claim to recognize every possible negation.
    A conditional in a key-protection sentence deliberately fails closed.
    A structured policy can state the supported timing, but cannot establish
    that an ambiguous original sentence means that timing.  The source must be
    clarified as well.  Separate positive declarations remain checked even if
    another sentence explicitly protects all keys.
    """
    texts = [_normalize(text) for text in texts]
    key_rows = tuple(key_rows)
    key_owners = [row.get('owner') for row in key_rows]
    private_keys = [row for row in key_rows if row['kind'] in ('signing_private', 'shared', 'decryption_private')]
    required_keys = {row['id'] for row in private_keys}
    covered_keys = set()
    has_key_context = any(_KEY_REFERENCE.search(text) or _FORGERY.search(text) for text in texts)
    no_compromise = positive = unsupported = needs_clarification = False
    for text in texts:
        if re.search(r'[?？]', text) and (_SENSITIVE.search(text) or _SIGNATURE_REFERENCE.search(text)):
            # A question is not an asserted no-compromise assumption.
            needs_clarification = True
        sentences = re.split(r'[.;。；!?！？\n]+', text)
        for sentence in sentences:
            if not sentence.strip():
                continue
            protected = bool(_NO_COMPROMISE.search(sentence))
            protection_residue = _NO_COMPROMISE.sub(' ', sentence)
            unconditional_frame = _is_neutral_protection_frame(protection_residue)
            if protected and not unconditional_frame:
                needs_clarification = True
            no_forgery = bool(_NO_FORGERY.search(sentence))
            if no_forgery and not _is_neutral_protection_frame(_NO_FORGERY.sub(' ', sentence)):
                needs_clarification = True
            if _SIGNATURE_REFERENCE.search(sentence) and not _NEUTRAL_SIGNATURE_CLAUSE.fullmatch(sentence):
                signature_residue = _NO_COMPROMISE.sub(' ', _NO_FORGERY.sub(' ', sentence))
                if not _is_neutral_protection_frame(signature_residue):
                    # Passive descriptions can grant abilities too: "Valid
                    # signatures are freely available" has no attacker noun.
                    # Unknown signature predicates are not assumed harmless.
                    needs_clarification = True
            if _ACTOR.search(sentence):
                actor_residue = _KNOWN_ACTOR_CLAUSE.sub(' ', sentence)
                actor_residue = _NO_COMPROMISE.sub(' ', actor_residue)
                actor_residue = _NO_FORGERY.sub(' ', actor_residue)
                if not _is_neutral_protection_frame(actor_residue):
                    # Unknown attacker predicates, including a model silently
                    # paraphrasing an unrecognized ability, require review.
                    needs_clarification = True
            scoped = bool(_NAMED_SCOPE.search(sentence))
            for owner in key_owners:
                # Also catch "Alice signing key", without a possessive.
                if isinstance(owner, str) and owner:
                    scoped |= bool(re.search(rf'\b{re.escape(owner)}\s+(?:{_KEY})\b', sentence, re.I))
                    scoped |= bool(re.search(rf'\b(?:for|of|belonging to)\s+{re.escape(owner)}\b', sentence, re.I))
            uncertain = bool(_UNCERTAIN_NEGATION.search(sentence))
            if _SENSITIVE.search(sentence) and (uncertain or _CONDITIONAL.search(sentence) or scoped):
                needs_clarification = True
            # A following sentence/list entry may omit the key noun: "After
            # the first session they become public".  Do not discard that
            # continuation merely because another entry contains a safe span.
            if has_key_context and _CONTINUATION.search(sentence) and not unconditional_frame:
                # An unresolved subject/claim reference can qualify a prior
                # protection.  An object possessive inside a concrete model
                # operation ("the message transports its component") does
                # not, by itself, refer back to keys or attacker policy.
                structural_subject = bool(_STRUCTURAL_SUBJECT.search(sentence))
                sensitive_predicate = bool(_COMPROMISE.search(sentence) or _PRIVATE_ACCESS.search(sentence)
                    or _FORGERY.search(sentence) or _ACTOR.search(sentence))
                unresolved_assertion = bool(_ANAPHORIC_ASSERTION.search(sentence)) and not (
                    structural_subject and not sensitive_predicate)
                if unresolved_assertion or _ANAPHORIC_CAPABILITY.search(sentence):
                    needs_clarification = True
            # Elliptical scope fragments do not need a key noun or pronoun:
            # "No key compromise; except at noon" still limits that claim.
            if has_key_context and _SCOPE_FRAGMENT.search(sentence):
                needs_clarification = True
            # Protected spans are only a lexical observation; the intact
            # condition/negation flags above remain authoritative blockers.
            unconditional = protected and unconditional_frame and not (uncertain or _CONDITIONAL.search(sentence) or scoped)
            no_compromise |= unconditional
            if unconditional:
                for match in _NO_COMPROMISE.finditer(sentence):
                    covered_keys.update(_protected_key_ids(match.group(), private_keys))
            remainder = protection_residue
            remainder = _NO_FORGERY.sub(' ', remainder)
            remainder = re.sub(r'\bno computational(?: or implementation)? claims?\b', '', remainder, flags=re.I)
            unsupported |= bool(_UNSUPPORTED.search(remainder) or _FORGERY.search(remainder) or _UNKEYED_SIGNATURE.search(remainder))
            positive |= bool(_COMPROMISE.search(remainder) or _PRIVATE_ACCESS.search(_PUBLIC_KEY_NOUN.sub(' ', remainder)))
        # Unresolved temporal/role restrictions on a positive reveal cannot be
        # silently mapped to a global, one-key after_commit capability either.
        positive_remainder = _NO_COMPROMISE.sub(' ', text)
        if _COMPROMISE.search(positive_remainder) or _PRIVATE_ACCESS.search(_PUBLIC_KEY_NOUN.sub(' ', positive_remainder)):
            needs_clarification |= bool(re.search(
                r'\b(?:all|each|every|first|last|only|some|certain|subset)\b.{0,50}\b(?:sessions?|keys?|roles?)\b'
                r'|\b(?:sessions?|keys?|roles?)\b.{0,50}\b(?:all|each|every|first|last|only|some|certain|subset)\b'
                r'|全部会话|所有会话|每次会话|第一次会话|部分(?:密钥|私钥|角色)|仅.{0,20}(?:密钥|私钥)', positive_remainder, re.I))
    if no_compromise and required_keys - covered_keys:
        # Do not promote a protection of one class/one key to all keys in the
        # executable environment.  Multiple explicit class protections may be
        # combined only if, together, they cover every generated private key.
        no_compromise = False
        needs_clarification = True
    return ThreatTextStatus(bool(no_compromise), bool(positive), bool(unsupported), bool(needs_clarification))

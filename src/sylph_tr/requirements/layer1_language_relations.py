"""Source-first English language-relation *proposals* for Layer 1.

Lexical matching is deliberately not a source interpretation verdict. The
immutable record includes every source segment, including those with no match.
Review decisions and candidate mappings belong in separate, versioned records.
"""

from copy import deepcopy
import hashlib
import json
from pathlib import Path
import re

from sylph_tr.hashing import canonical_sha256, text_sha256
from sylph_tr.requirements.layer1_extraction import source_catalog
from sylph_tr.requirements.layer1_source_language import validate_new_english_source
from sylph_tr.requirements.layer1_source_versions import (
    source_version_catalog, validate_source_version,
)


VERSION = 'sylph-tr.layer1-language-relations/1.1'
EXTRACTOR_VERSION = 'sylph-tr.layer1-language-relation-extractor/1.3'
_SCHEMA_PATH = Path(__file__).resolve().parents[3] / 'docs/contracts/layer1-language-relations-1.1.schema.json'
_MODAL = re.compile(r'\b(?:MUST NOT|SHOULD NOT|MUST|SHOULD|MAY|RECOMMEND|RECOMMENDED|REQUIRED|OPTIONAL|'
                    r'must not|should not|must|should|may|recommend|recommended|required|optional)\b')
_VERB = re.compile(r'\b(?:verify|verifying|verified|accept|reject|send|receive|perform|check|store|use|generate|sign|decrypt)\b', re.I)
_LIST_ITEM = re.compile(r'^\s*(?:[-*]|\d+[.)])\s+')
_FOOTNOTE = re.compile(r'^\s*\[(?:\d+|[A-Za-z]+)\]\s+')
_ANAPHORA = r'\b(?:these checks|those checks|such checks|this value|that value|this message|that message|this nonce|that nonce|it|they)\b'
_UNCERTAIN_CUES = (
    ('negation_scope', re.compile(r"\b(?:not|never|no|without)\b|n['\u2019]t\b", re.I),
     'Identify whether negation modifies an action, obligation, condition, or scope.'),
    ('exception_scope', re.compile(r'\b(?:except|unless|other than)\b', re.I),
     'Keep the exception and its operand attached to the affected requirement.'),
    ('condition_grouping', re.compile(r'[()]'),
     'Check the grouping of condition operands; lexical AND/OR splitting may be ambiguous.'),
    ('passive_actor', re.compile(r'\bbe\s+(?:verified|accepted|rejected|generated|signed|stored|performed)\b', re.I),
     'A passive action does not by itself identify its executing role.'),
    ('temporal_or_causal_scope', re.compile(r'\bsince\b', re.I),
     'Since may express a time interval or a reason; resolve its scope against context.'),
    ('as_long_as', re.compile(r'\bas\s+long\s+as\b', re.I),
     'Keep the condition attached to a safety claim; do not assert the guarantee unconditionally.'),
    ('when', re.compile(r'\bwhen\b', re.I), 'When may denote a condition or a time; inspect context.'),
    ('cross_sentence_reference', re.compile(_ANAPHORA + r'|\bthe following checks\b', re.I),
     'Resolve the antecedent using the surrounding source.'),
    ('unordered_checks', re.compile(r'\b(?:in any order|in arbitrary order)\b', re.I),
     'Do not add an execution-order edge from textual order.'),
    ('quantifier_scope', re.compile(r'\b(?:each|every|per|unique|at most|at least|same context)\b', re.I),
     'Bind the quantified entity and scope before asserting uniqueness or coverage.'),
    ('alternative', re.compile(r'\b(?:either|or|otherwise)\b', re.I),
     'Determine the operands and whether a choice is exclusive.'),
    ('state_or_retry', re.compile(r'\b(?:until|retry|cache|store|subsequent)\b', re.I),
     'Distinguish behavior from an unspecified storage implementation.'),
)


def _schema_sha256():
    return canonical_sha256(json.loads(_SCHEMA_PATH.read_text(encoding='utf-8')))


def _source(source, catalog):
    if isinstance(source, str):
        validate_new_english_source(source)
        expected = source_catalog(source, granularity='sentence')
        documents = {'original': {'text': source, 'kind': 'original', 'sha256': text_sha256(source)}}
        source_hash, version_hash = text_sha256(source), None
    else:
        version = validate_source_version(source)
        documents = {}
        for document in version['documents']:
            validate_new_english_source(document['text'])
            documents[document['id']] = {'text': document['text'],
                'kind': document['source_kind'], 'sha256': document['text_sha256']}
        expected = source_version_catalog(version)
        source_hash = version['original_source_sha256']
        version_hash = version['source_version_sha256']
    if catalog is not None and catalog != expected:
        raise ValueError('language_relation.catalog.binding: catalog differs from source')
    return expected, documents, source_hash, version_hash


def _span(statement, start, end):
    text = statement['text']
    while start < end and text[start].isspace():
        start += 1
    while end > start and (text[end - 1].isspace() or text[end - 1] in '.!?'):
        end -= 1
    return {'start': statement['start'] + start, 'end': statement['start'] + end,
            'text': text[start:end]}


def _surface(text):
    """Locate unquoted, top-level characters without assigning Boolean precedence."""
    visible, depth, quote, escaped = [], 0, None, False
    reason = None
    for index, char in enumerate(text):
        visible.append(quote is None and depth == 0)
        if quote is not None:
            if escaped:
                escaped = False
            elif char == '\\':
                escaped = True
            elif char == quote:
                quote = None
            continue
        if char == '"' or (char == "'" and not (
                index and text[index - 1].isalnum())):
            quote = char
            visible[-1] = False
        elif char == '(':
            depth += 1
        elif char == ')':
            depth -= 1
            if depth < 0:
                reason = 'unbalanced_parentheses'
    return visible, reason or ('unclosed_quote' if quote else
                              'unbalanced_parentheses' if depth else None)


def _outside_matches(expression, text):
    visible, _ = _surface(text)
    return [match for match in re.finditer(expression, text, re.I)
            if all(visible[match.start():match.end()])]


def _outside_match(expression, text):
    return next(iter(_outside_matches(expression, text)), None)


def _leading_clause(text, connective):
    marker = re.match(r'\s*' + connective + r'\b', text, re.I)
    if not marker:
        return None
    commas = _outside_matches(',', text)
    # An unmatched delimiter is recorded as an unknown tree; retaining the
    # source clause does not turn the malformed condition into a known one.
    if not commas and _surface(text)[1]:
        commas = list(re.finditer(',', text))
    comma = next((m for m in commas if m.start() > marker.end()), None)
    if comma is None or not text[comma.end():].strip():
        return None
    return marker, (marker.end(), comma.start()), (comma.end(), len(text))


class _UnknownCondition(ValueError):
    pass


def _condition_atom(fragment):
    """A narrow clause test: names joined in a noun phrase are not predicates."""
    fragment = fragment.strip()
    if re.fullmatch(r'(?:not\s+)?[A-Z][A-Za-z0-9_]*', fragment):
        return True
    if fragment.startswith('(') or re.match(r'not\s*\(', fragment, re.I):
        return True
    return bool(re.search(r'\b(?:is|are|was|were|has|have|equals?|matches?|'
                          r'holds?|succeeds?|fails?|contains?|shares?)\b', fragment, re.I)
                or _VERB.search(fragment)
                or re.fullmatch(r'[\w.]+\s*(?:!=|<=|>=|=|<|>)\s*[\w.]+', fragment))


def _proposals(statement, events, relations, requirements):
    text = statement['text']
    sid = statement['statement_id']
    next_event = 0
    event_by_span = {}

    def event(start, end):
        nonlocal next_event
        where = _span(statement, start, end)
        if not where['text']:
            return None
        span_key = (where['start'], where['end'])
        if span_key in event_by_span:
            return event_by_span[span_key]
        next_event += 1
        verb = _VERB.search(where['text'])
        identity = f'{sid}_e{next_event}'
        events.append({'event_id': identity, 'statement_id': sid, 'source_span': where,
            'verb_text': verb.group() if verb else 'unknown', 'actor': 'unknown',
            'object': 'unknown', 'inputs': [], 'outputs': [],
            'polarity': 'negative' if re.search(r'\b(?:not|never|no)\b', where['text'], re.I) else 'positive',
            'outcome': 'success' if re.search(r'\bsuccessfully\b', where['text'], re.I) else 'unknown',
            'review_state': 'pending_review'})
        event_by_span[span_key] = identity
        return identity

    def condition_tree(start, end, whole_event):
        def parse(a, b, depth=0):
            if depth > 16:
                raise _UnknownCondition('condition_depth_limit')
            where = _span(statement, a, b)
            a, b = where['start'] - statement['start'], where['end'] - statement['start']
            fragment = where['text']
            if not fragment:
                raise _UnknownCondition('empty_condition_operand')
            visible, malformed = _surface(fragment)
            if malformed:
                raise _UnknownCondition(malformed)
            if fragment.startswith('(') and fragment.endswith(')') and not any(
                    visible[1:]):
                return parse(a + 1, b - 1, depth + 1)
            parts = _outside_matches(r'\b(?:and|or)\b', fragment)
            operators = {part.group().lower() for part in parts}
            if len(operators) > 1:
                raise _UnknownCondition('mixed_boolean_scope_without_grouping')
            if parts:
                spans, cursor = [], a
                for part in parts:
                    spans.append((cursor, a + part.start()))
                    cursor = a + part.end()
                spans.append((cursor, b))
                if len(spans) > 32:
                    raise _UnknownCondition('condition_operand_limit')
                if any(not text[x:y].strip() for x, y in spans):
                    raise _UnknownCondition('empty_condition_operand')
                if all(_condition_atom(text[x:y]) for x, y in spans):
                    return {'operator': parts[0].group().upper(), 'source_span': where,
                            'arguments': [parse(x, y, depth + 1) for x, y in spans]}
                # Preserve a coordinated noun phrase as one source event.
                # A cue still requires the reviewer to resolve its grammar.
            negative = re.match(r'not\s+', fragment, re.I)
            if negative:
                return {'operator': 'NOT', 'source_span': where,
                        'argument': parse(a + negative.end(), b, depth + 1)}
            compare = re.fullmatch(r'(?P<left>[\w.]+)\s*(?P<op>!=|<=|>=|=|<|>)\s*(?P<right>[\w.]+)', fragment)
            if compare:
                return {'operator': 'COMPARE', 'source_span': where,
                    'comparator': compare.group('op'),
                    'left_span': _span(statement, a + compare.start('left'), a + compare.end('left')),
                    'right_span': _span(statement, a + compare.start('right'), a + compare.end('right'))}
            return {'operator': 'EVENT', 'event_id': event(a, b),
                    'text': fragment, 'source_span': where}

        try:
            return parse(start, end)
        except _UnknownCondition as exc:
            return {'operator': 'unknown', 'source_span': _span(statement, start, end),
                    'reason': str(exc)}

    def relation(kind, direction, left_range, right_range, connective, condition=None):
        left = event(*left_range)
        right = event(*right_range)
        if not left or not right:
            return
        marker = {'start': statement['start'] + connective.start(),
            'end': statement['start'] + connective.end(), 'text': connective.group()}
        relations.append({'relation_id': f'{sid}_r{len([r for r in relations if r["statement_id"] == sid]) + 1}',
            'statement_id': sid, 'type': kind, 'left_event_id': left,
            'right_event_id': right, 'direction': direction, 'connective_span': marker,
            'condition': condition(left, right) if callable(condition) else condition,
            'scope': 'unknown', 'review_state': 'pending_review',
            'review_reason': 'Lexical source proposal; confirm direction, scope and entailment against the original.'})
        for requirement in requirements:
            if requirement['statement_id'] != sid:
                continue
            marker_start = requirement['marker']['start'] - statement['start']
            action_range = left_range if kind == 'necessary_condition' else right_range
            if action_range[0] <= marker_start < action_range[1]:
                requirement['event_id'] = left if kind == 'necessary_condition' else right
                requirement['scope'] = 'conditional' if kind in {
                    'conditional_trigger', 'necessary_condition', 'exception', 'requires_success'
                } else 'unknown'

    for marker in _MODAL.finditer(text):
        word = marker.group()
        kind = {'MUST': 'obligation', 'MUST NOT': 'prohibition',
                'SHOULD': 'recommendation', 'SHOULD NOT': 'recommendation',
                'MAY': 'permission', 'RECOMMEND': 'recommendation',
                'RECOMMENDED': 'recommendation', 'REQUIRED': 'obligation',
                'OPTIONAL': 'permission'}[word.upper()]
        constrained = event(marker.end(), len(text)) or event(0, len(text))
        requirements.append({'requirement_id': f'{sid}_q{len([r for r in requirements if r["statement_id"] == sid]) + 1}',
            'statement_id': sid, 'requirement_kind': kind,
            'marker': {'start': statement['start'] + marker.start(),
                'end': statement['start'] + marker.end(), 'text': word},
            'keyword_case': 'uppercase' if word == word.upper() else 'lowercase',
            'normative_keyword': word == word.upper(),
            'event_id': constrained, 'scope': 'unknown', 'review_state': 'pending_review',
            'review_reason': 'Uppercase RFC keyword' if word == word.upper()
                             else 'Ordinary lowercase wording; normative force requires context.'})

    # A success prerequisite is stronger than mere temporal order. Both are
    # retained as proposals, never promoted to verified protocol behavior.
    only_after = re.search(r'\bonly\s+after\s+(?P<prior>.+?)\s+(?:MAY|may|MUST|must|can)\s+(?P<later>.+)', text, re.I)
    if only_after:
        connective = re.search(r'\bonly\s+after\b', text, re.I)
        prior = only_after.span('prior'); later = only_after.span('later')
        relation('before', 'left_before_right', prior, later, connective)
        if re.search(r'\b(?:successfully|successful|succeeds|succeeded)\b', only_after.group('prior'), re.I):
            relation('requires_success', 'left_success_required_for_right', prior, later,
                     connective, lambda left, right: {'operator': 'EVENT', 'event_id': left})
            later_event_id = relations[-1]['right_event_id']
            for requirement in requirements:
                marker_start = requirement['marker']['start'] - statement['start']
                if (requirement['statement_id'] == sid
                        and prior[1] <= marker_start < later[0]):
                    requirement['event_id'] = later_event_id
                    requirement['scope'] = 'conditional'
        return

    medial_only_after = re.search(r'\bonly\s+after\b', text, re.I)
    if medial_only_after and text[:medial_only_after.start()].strip():
        later = (0, medial_only_after.start())
        prior = (medial_only_after.end(), len(text))
        relation('before', 'left_before_right', prior, later, medial_only_after)
        if re.search(r'\b(?:successfully|successful|succeeds|succeeded)\b',
                     text[prior[0]:prior[1]], re.I):
            relation('requires_success', 'left_success_required_for_right',
                     prior, later, medial_only_after,
                     lambda left, right: {'operator': 'EVENT', 'event_id': left})
        return

    iff = _outside_match(r'\bif\s+and\s+only\s+if\b', text)
    if iff and iff.start() > 0:
        action = (0, iff.start())
        condition = (iff.end(), len(text))
        relation('necessary_condition', 'right_required_for_left',
                 action, condition, iff,
                 lambda left, right: condition_tree(*condition, right))
        relation('conditional_trigger', 'left_triggers_right',
                 condition, action, iff,
                 lambda left, right: condition_tree(*condition, left))
        return

    only_if = _outside_match(r'\bonly\s+(?:if|when)\b', text)
    if only_if and only_if.start() > 0:
        relation('necessary_condition', 'right_required_for_left',
                 (0, only_if.start()), (only_if.end(), len(text)), only_if,
                 lambda left, right: condition_tree(only_if.end(), len(text), right))
        return

    leading_if = _leading_clause(text, 'if')
    if leading_if:
        connective, condition_range, action_range = leading_if
        relation('conditional_trigger', 'left_triggers_right',
                 condition_range, action_range, connective,
                 lambda left, right: condition_tree(*condition_range, left))
        return

    leading_after = re.match(r'\s*after\s+(?P<prior>.+?),\s*(?P<later>.+)', text, re.I)
    if leading_after:
        connective = re.search(r'\bafter\b', text, re.I)
        prior, later = leading_after.span('prior'), leading_after.span('later')
        relation('after', 'left_after_right', later, prior, connective)
        if re.search(r'\b(?:successfully|successful|succeeds|succeeded)\b',
                     leading_after.group('prior'), re.I):
            relation('requires_success', 'left_success_required_for_right',
                     prior, later, connective,
                     lambda left, right: {'operator': 'EVENT', 'event_id': left})
        return

    unless = _outside_match(r'\bunless\b', text)
    if unless:
        if not text[:unless.start()].strip():
            tail = _leading_clause(text, 'unless')
            if tail:
                _, condition_range, action_range = tail
            else:
                return
        else:
            condition_range = (unless.end(), len(text))
            action_range = (0, unless.start())
        def exception_condition(left, right):
            operand = condition_tree(*condition_range, left)
            if operand['operator'] == 'unknown':
                return operand
            return {'operator': 'NOT', 'argument': operand,
                    'source_span': _span(statement, *condition_range)}

        relation('exception', 'left_exception_to_right', condition_range, action_range,
                 unless, exception_condition)
        return

    marker = re.search(r'\b(before|after)\b', text, re.I)
    if marker and marker.start() > 0:
        kind = marker.group().lower()
        relation(kind, 'left_before_right' if kind == 'before' else 'left_after_right',
                 (0, marker.start()), (marker.end(), len(text)), marker)
        return

    purpose = re.search(r'\bto\s+prevent\b', text, re.I)
    if purpose and purpose.start() > 0:
        relation('purpose', 'left_aims_at_right',
                 (0, purpose.start()), (purpose.end(), len(text)), purpose)


def _unresolved_cues(statement):
    rows = []
    for cue_type, expression, reason in _UNCERTAIN_CUES:
        for match in expression.finditer(statement['text']):
            rows.append({'cue_id': f"{statement['statement_id']}_u{len(rows) + 1}",
                'statement_id': statement['statement_id'], 'cue_type': cue_type,
                'start': statement['start'] + match.start(),
                'end': statement['start'] + match.end(), 'text': match.group(),
                'review_state': 'pending_review', 'review_reason': reason})
    return rows


def _context_bindings(statements, events, relations, requirements):
    """Bind source surfaces only; identity, inheritance and entailment need review."""
    rows, previous = [], {}
    by_statement = {s['statement_id']: s for s in statements}
    event_by_id = {e['event_id']: e for e in events}

    def add(statement, kind, marker, scope, fields, antecedents=(), reason='Source scope proposal requires review.'):
        sid = statement['statement_id']
        targets = [e for e in events if e['statement_id'] == sid
                   and e['source_span']['start'] <= scope['start'] < scope['end'] <= e['source_span']['end']]
        targets.sort(key=lambda e: e['source_span']['end'] - e['source_span']['start'])
        rows.append({'binding_id': f'{sid}_b{sum(r["statement_id"] == sid for r in rows) + 1}',
            'statement_id': sid, 'kind': kind, 'marker_span': marker, 'scope_span': scope,
            'target_event_ids': [targets[0]['event_id']] if targets else [],
            'antecedent_statement_ids': list(antecedents), 'fields': fields,
            'review_state': 'pending_review', 'review_reason': reason})

    def negations(statement, relation, tree):
        if not isinstance(tree, dict):
            return
        if tree.get('operator') == 'NOT':
            operand = tree['argument']
            scope = operand.get('source_span')
            if scope is None and operand.get('operator') == 'EVENT':
                scope = event_by_id[operand['event_id']]['source_span']
            if scope is not None:
                where = tree.get('source_span', scope)
                literal = _outside_match(r'\bnot\b', where['text'])
                marker = (relation['connective_span'] if relation['type'] == 'exception'
                          and tree is relation.get('condition') else
                          {'start': where['start'] + literal.start(),
                           'end': where['start'] + literal.end(), 'text': literal.group()}
                          if literal else relation['connective_span'])
                add(statement, 'negation', marker, scope,
                    {'target_kind': 'condition', 'relation_ids': [relation['relation_id']]})
            negations(statement, relation, operand)
        else:
            for child in tree.get('arguments', []):
                negations(statement, relation, child)

    for statement in statements:
        sid, text = statement['statement_id'], statement['text']
        for quantifier in _outside_matches(r'\b(?:each|every)\b', text):
            tail = text[quantifier.end():]
            predicate = _outside_match(r'\b(?:MUST NOT|SHOULD NOT|MUST|SHOULD|MAY|'
                                      r'is|are|has|have|must|should|may)\b', tail)
            domain = (tail[:predicate.start()].strip() if predicate else '')
            fields = {'domain_span': None, 'predicate_span': None,
                      'resolution': 'unknown', 'object_id': 'unknown'}
            scope = _span(statement, quantifier.start(), len(text))
            if predicate and re.fullmatch(r'[A-Za-z][\w-]*', domain):
                predicate_start = quantifier.end() + predicate.start()
                if _MODAL.fullmatch(predicate.group()):
                    predicate_start = quantifier.end() + predicate.end()
                predicate_end = len(text)
                # A necessary condition or exception belongs outside the
                # quantified action predicate, while remaining in its relation.
                enclosing = [e['source_span'] for e in events if e['statement_id'] == sid
                    and e['source_span']['start'] <= statement['start'] + quantifier.start()
                    and e['source_span']['end'] > statement['start'] + predicate_start]
                if enclosing:
                    predicate_end = min(s['end'] for s in enclosing) - statement['start']
                domain_span = _span(statement, quantifier.end(), quantifier.end() + predicate.start())
                predicate_span = _span(statement, predicate_start, predicate_end)
                if predicate_span['text']:
                    fields.update(domain_span=domain_span, predicate_span=predicate_span, resolution='proposed')
                    scope = _span(statement, quantifier.start(), predicate_end)
            add(statement, 'quantifier', _span(statement, quantifier.start(), quantifier.end()), scope, fields,
                reason='Bind the written subject and predicate; do not infer a session or merge object identities.')

        parent_id = statement['parent_statement_id']
        if parent_id is not None:
            parent = by_statement[parent_id]
            add(statement, 'parent_scope', _span(parent, 0, len(parent['text'])),
                _span(statement, 0, len(text)),
                {'parent_requirement_ids': [q['requirement_id'] for q in requirements if q['statement_id'] == parent_id],
                 'parent_relation_ids': [r['relation_id'] for r in relations if r['statement_id'] == parent_id],
                 'inheritance': 'unknown', 'actor': 'unknown'}, [parent_id],
                reason='Review parent modality and condition together with this child; keep child exceptions separate.')

        prior = previous.setdefault(statement['source_document_id'], [])
        for reference in _outside_matches(_ANAPHORA, text):
            # Candidates are a bounded source context, not a resolved alias.
            context = prior[-16:]
            if 'checks' in reference.group().lower():
                candidates = [s['statement_id'] for s in context if
                    s['layout_kind'] == 'list_item' or re.search(r'\bchecks\b', s['text'], re.I)]
            else:
                candidates = [s['statement_id'] for s in context]
            add(statement, 'anaphora', _span(statement, reference.start(), reference.end()),
                _span(statement, 0, len(text)),
                {'resolution': 'unknown', 'context_truncated': len(prior) > 16}, candidates,
                reason='Antecedents are same-document candidates only; resolve against the original context.')
        prior.append(statement)

        for requirement in requirements:
            if requirement['statement_id'] != sid:
                continue
            marker = requirement['marker']
            start, end = marker['start'] - statement['start'], marker['end'] - statement['start']
            negative = re.search(r'\bNOT\b', marker['text'], re.I)
            prefix = re.search(r'\bnot\s*$', text[:start], re.I)
            target_kind = 'event' if negative else 'obligation' if prefix else None
            if target_kind is None:
                continue
            constrained = event_by_id[requirement['event_id']]['source_span']
            scope = _span(statement, end, constrained['end'] - statement['start'])
            if not scope['text']:
                continue
            not_span = (_span(statement, start + negative.start(), start + negative.end()) if negative
                        else _span(statement, prefix.start(), prefix.start() + 3))
            add(statement, 'negation', not_span, scope,
                {'target_kind': target_kind, 'requirement_ids': [requirement['requirement_id']]})
            if target_kind == 'obligation':
                requirement['requirement_kind'] = 'unknown'
                requirement['review_reason'] = 'Negated requirement is not an action prohibition; review its scope.'
        for relation in relations:
            if relation['statement_id'] == sid:
                negations(statement, relation, relation.get('condition'))
    return rows


def _layout_segments(catalog):
    """Subdivide visible list lines while retaining their existing citation ID."""
    for segment in catalog['segments']:
        text = segment['text']
        boundaries = sorted({0, len(text), *(m.start() for m in re.finditer(
            r'(?m)^[ \t]*(?:[-*]|\d+[.)])\s+', text))})
        for start, end in zip(boundaries, boundaries[1:]):
            if text[start:end].strip():
                yield {**segment, 'start': segment['start'] + start,
                       'end': segment['start'] + end, 'text': text[start:end]}


def build_language_relation_record(source, *, catalog=None):
    """Build a bounded, source-only ledger; no model or candidate is consulted."""
    catalog, documents, source_hash, version_hash = _source(source, catalog)
    statements, events, relations, requirements, unresolved_cues = [], [], [], [], []
    list_parent = {}
    for segment in _layout_segments(catalog):
        document_id = segment.get('document_id', 'original')
        document = documents[document_id]
        text = document['text']
        if (text[segment['start']:segment['end']] != segment['text']
                or not segment['text'].strip()):
            raise ValueError('language_relation.catalog.binding: invalid source segment')
        identity = 'ls_' + canonical_sha256({'document_id': document_id, 'segment': segment})[:20]
        is_list = bool(_LIST_ITEM.match(segment['text']))
        is_footnote = bool(_FOOTNOTE.match(segment['text']))
        parents = list_parent.setdefault(document_id, [])
        first_line = next(line for line in segment['text'].splitlines() if line.strip())
        indent = len(first_line.expandtabs(8)) - len(first_line.expandtabs(8).lstrip())
        if is_list:
            while parents and parents[-1]['indent'] >= indent:
                parents.pop()
        else:
            parents.clear()
        row = {'statement_id': identity, 'source_document_id': document_id,
            'source_kind': document['kind'], 'source_sha256': document['sha256'],
            'source_segment_id': segment['id'], 'start': segment['start'], 'end': segment['end'],
            'text': segment['text'],
            'parent_statement_id': parents[-1]['id'] if is_list and parents else None,
            'layout_kind': 'list_item' if is_list else 'footnote' if is_footnote else 'prose',
            'review_state': 'unassessed'}
        statements.append(row)
        if segment['text'].rstrip().endswith(':'):
            parents.append({'id': identity, 'indent': indent if is_list else -1})
        _proposals(row, events, relations, requirements)
        cues = _unresolved_cues(row)
        for relation in relations:
            tree = relation.get('condition') or {}
            if relation['statement_id'] == identity and tree.get('operator') == 'unknown':
                where = tree['source_span']
                cues.append({'cue_id': f'{identity}_u{len(cues) + 1}',
                    'statement_id': identity, 'cue_type': 'condition_parse_unknown',
                    **where, 'review_state': 'pending_review',
                    'review_reason': tree['reason']})
        if is_list and row['parent_statement_id'] is not None:
            cues.append({'cue_id': f'{identity}_u{len(cues) + 1}',
                'statement_id': identity, 'cue_type': 'parent_scope',
                'start': row['start'], 'end': row['end'], 'text': row['text'],
                'review_state': 'pending_review',
                'review_reason': 'Check whether actor, modality, condition, and order '
                    f'are inherited from parent {row["parent_statement_id"]}.'})
        unresolved_cues.extend(cues)
    body = {'schema_version': VERSION, 'extractor_version': EXTRACTOR_VERSION,
        'extractor_code_sha256': hashlib.sha256(Path(__file__).read_bytes()).hexdigest(),
        'schema_sha256': _schema_sha256(), 'source_sha256': source_hash,
        'source_version_sha256': version_hash, 'catalog_sha256': catalog['catalog_sha256'],
        'statements': statements, 'events': events, 'relations': relations,
        'requirements': requirements, 'unresolved_cues': unresolved_cues,
        'context_bindings': _context_bindings(statements, events, relations, requirements),
        'model_calls': 0,
        'semantic_fidelity_passed': False, 'handoff_authorized': False,
        'authority': 'source_anchored_lexical_proposals_not_semantic_approval'}
    return {**body, 'record_sha256': canonical_sha256(body)}


def validate_language_relation_record(record, source, *, catalog=None):
    """Recompute from the bound source, rejecting altered proposals and schema."""
    expected = build_language_relation_record(source, catalog=catalog)
    if record != expected:
        raise ValueError('language_relation.record.binding: source, catalog, schema or record changed')
    return deepcopy(record)

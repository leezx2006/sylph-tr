"""Located recovery projections, with no authority to elaborate or accept.

Physical positions identify retained fragments, never protocol identities.
Only unique existing semantic addresses are editable. The original plan and
all unresolved fragments continue through the ordinary complete review.
"""
from collections import Counter
from copy import deepcopy
import json
import re

from sylph_tr.hashing import canonical_sha256, text_sha256
from sylph_tr.requirements.review_dependencies import IDS

RECOVERY_POLICY_VERSION = 'sylph-tr.review-recovery/1.0'


def recovery_index(plan):
    """Return an addressing projection; do not use its filtered rows as input."""
    indexed, locations, blocked, display = {}, {}, [], {}
    for group, value in plan.items():
        indexed[group] = value
        display[group] = deepcopy(value)
        if group not in IDS:
            continue
        if not isinstance(value, list):
            blocked.append(dict(path=f'/semantic_plan/{group}', reason='collection_type',
                                value_sha256=canonical_sha256(value), group=group))
            display[group] = []
            continue
        identity_field = IDS[group]
        counts = Counter(row.get(identity_field) for row in value
                         if isinstance(row, dict) and isinstance(row.get(identity_field), str))
        display[group] = []
        for position, row in enumerate(value):
            identity = row.get(identity_field) if isinstance(row, dict) else None
            reason = ('invalid_identity' if not isinstance(identity, str)
                      or not re.fullmatch(r'[A-Za-z][A-Za-z0-9_]*', identity)
                      else 'ambiguous_identity' if counts[identity] != 1 else None)
            path = f'/semantic_plan/{group}/{position}'
            if reason:
                blocked.append(dict(path=path, reason=reason, group=group,
                                    value_sha256=canonical_sha256(row)))
                continue
            address = f'{group}/{identity}'
            indexed[address] = row
            locations[address] = path
            indexed.update({f'{address}/{f}': v for f, v in row.items()})
            display[group].append(deepcopy(row))
    projection = dict(policy_version=RECOVERY_POLICY_VERSION,
        status='partial_addressability' if blocked else 'fully_addressable',
        plan_sha256=canonical_sha256(plan), locations=locations, blocked_fragments=blocked,
        authority='addressing_only_not_semantic_validation',
        recovery_action='repair_unique_fields_or_reextract_ambiguous_fragments' if blocked else None,
        grants_confirmation=False)
    return indexed, display, projection


def preserve_unaddressable_fragments(before, after):
    """A local repair must not erase, guess or relocate ambiguous raw fragments."""
    old = recovery_index(before)[2]['blocked_fragments']
    new = recovery_index(after)[2]['blocked_fragments']
    if old != new:
        raise ValueError('review.recovery.fragment_changed: ambiguous fragments require explicit recovery, not a local patch')


def response_fragments(raw):
    """Locate complete JSON fragments in a failed response without completing it.

    Bounded inspection leaves the full raw response intact. It neither closes
    truncated containers nor converts parsed fragments into a requirement plan.
    """
    limit, max_records, max_depth = 2 * 1024 * 1024, 2048, 32
    text = raw[:limit]
    decoder = json.JSONDecoder()
    fragments = []
    try:
        decoder.decode(text)
        status, error = 'complete_json', None
    except json.JSONDecodeError as exc:
        status = 'incomplete' if exc.pos >= len(text.rstrip()) else 'invalid_json'
        error = dict(position=exc.pos, line=exc.lineno, column=exc.colno, message=exc.msg)
    except (RecursionError, ValueError):
        status = 'invalid_json'
        error = dict(position=0, line=1, column=1, message='JSON exceeds the bounded decoder capacity')
    inspected = 0

    def ws(i):
        while i < len(text) and text[i].isspace():
            i += 1
        return i

    def visit(i, path, depth):
        nonlocal inspected
        i = ws(i)
        inspected = max(inspected, i)
        if i >= len(text) or depth > max_depth or len(fragments) >= max_records:
            return None
        try:
            value, end = decoder.raw_decode(text, i)
        except (ValueError, RecursionError):
            value = end = None
        if end is not None:
            fragments.append(dict(path=path, start=i, end=end,
                value_sha256=canonical_sha256(value), address_kind='physical_json_pointer',
                authority='untrusted_fragment_not_semantic_identity'))
            inspected = max(inspected, end)
            return end
        if text[i] == '{':
            cursor, keys = ws(i + 1), set()
            while cursor < len(text):
                try:
                    key, key_end = decoder.raw_decode(text, cursor)
                except (ValueError, RecursionError):
                    return None
                if not isinstance(key, str) or key in keys:
                    return None  # Duplicate physical members cannot select a winner.
                keys.add(key)
                colon = ws(key_end)
                if colon >= len(text) or text[colon] != ':':
                    return None
                end = visit(colon + 1, path + '/' + key.replace('~', '~0').replace('/', '~1'), depth + 1)
                if end is None:
                    return None
                cursor = ws(end)
                if cursor >= len(text) or text[cursor] != ',':
                    return None
                cursor = ws(cursor + 1)
        elif text[i] == '[':
            cursor, number = ws(i + 1), 0
            while cursor < len(text):
                end = visit(cursor, path + '/' + str(number), depth + 1)
                if end is None:
                    return None
                cursor = ws(end)
                if cursor >= len(text) or text[cursor] != ',':
                    return None
                cursor, number = ws(cursor + 1), number + 1
        return None

    visit(0, '', 0)
    return dict(policy_version=RECOVERY_POLICY_VERSION, raw_sha256=text_sha256(raw),
        status=status, parse_error=error, fragments=fragments,
        unparsed_range={'start': min(inspected, len(raw)), 'end': len(raw)},
        inspection_limited=len(raw) > limit or len(fragments) >= max_records,
        authority='isolated_untrusted_response', grants_confirmation=False,
        recovery_action='recover_complete_envelope_before_semantic_review')

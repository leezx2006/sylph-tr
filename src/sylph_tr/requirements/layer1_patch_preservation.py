"""Finite anti-erasure guards, not a proof that an edit preserves meaning."""
from collections import Counter
import re

_MARKERS = re.compile(r'\b(?:MUST\s+NOT|SHOULD\s+NOT|MUST|SHOULD|MAY|only\s+if|'
                      r'only\s+after|if|unless|except|not|never|and|or|successfully)\b', re.I)


def require_cell_preservation(old, new):
    if not isinstance(old, dict) or old.get('status') != 'specified':
        return
    if not isinstance(new, dict) or new.get('status') != 'specified':
        raise ValueError('layer1.patch.preservation: cannot erase a specified cell to pass checks')
    before, after = old.get('value'), new.get('value')
    if before not in (None, '', []) and after in (None, '', []):
        raise ValueError('layer1.patch.preservation: cannot empty a specified value')
    if isinstance(before, str) and isinstance(after, str):
        left = Counter(' '.join(m.group().upper().split()) for m in _MARKERS.finditer(before))
        right = Counter(' '.join(m.group().upper().split()) for m in _MARKERS.finditer(after))
        if left - right:
            raise ValueError('layer1.patch.preservation: removed or changed modality, condition or negation marker')
        # A permission/recommendation cannot silently become an obligation,
        # including by adding MUST while retaining the old word elsewhere.
        modalities = {'MUST', 'MUST NOT', 'SHOULD', 'SHOULD NOT', 'MAY'}
        if any(left[m] for m in modalities) and any(left[m] != right[m] for m in modalities):
            raise ValueError('layer1.patch.preservation: existing modality requires separate reviewed revision')

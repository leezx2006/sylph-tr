"""Admission policy for new English Layer 1 source documents.

This is a deterministic script guard, not a claim to detect the language or
semantic meaning of Latin-script prose. Historical source records are exempt.
"""

import unicodedata
import re


_UNSUPPORTED_SCRIPTS = (
    'CJK', 'HIRAGANA', 'KATAKANA', 'HANGUL', 'BOPOMOFO',
    'CYRILLIC', 'ARABIC', 'HEBREW', 'DEVANAGARI', 'THAI',
    'BENGALI', 'TAMIL', 'TELUGU', 'GEORGIAN', 'ARMENIAN',
)


def validate_new_english_source(text):
    """Reject obvious non-English scripts without rewriting the exact source."""
    if not isinstance(text, str):
        raise ValueError('layer1.source.language: English source text required')
    if (not re.search(r'[A-Za-z]', text)
            or any(any(script in unicodedata.name(char, '') for script in _UNSUPPORTED_SCRIPTS)
                   for char in text)):
        raise ValueError('layer1.source.language: English source text required')
    return text

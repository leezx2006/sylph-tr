"""Position-preserving views of verifier text; comments have no authority."""
import re

_TOKENS = re.compile(r"'(?:\\.|[^'\\])*'|\"(?:\\.|[^\"\\])*\"|/\*.*?(?:\*/|\Z)|//[^\r\n]*", re.DOTALL)


def verifier_views(text):
    """Return uncommented text and a structural view also masking literals.

    Keep character offsets/newlines so a structural declaration selects the
    same block in the first view. Apply separately to stdout and stderr.
    """
    def blank(value):
        return ''.join(c if c in '\r\n' else ' ' for c in value)
    clean = _TOKENS.sub(lambda m: blank(m[0]) if m[0].startswith(('/*', '//')) else m[0], text)
    structure = _TOKENS.sub(lambda m: blank(m[0]), text)
    return clean, structure

"""Bounded lexical trivia handling; offsets and quoted bytes are preserved.

This is part of the finite parser TCB, not an implementation of the official
Tamarin lexer. Nested comments and escapes in formula strings stay unsupported.
"""


def mask_comments(model: str) -> str:
    if not isinstance(model, str) or len(model) > 2_000_000:
        raise ValueError('surface.size: bounded model text required')
    output = list(model)
    index, quote = 0, None
    while index < len(model):
        c = model[index]
        if quote:
            if c == '\\':
                index += 2
                continue
            if c == quote:
                quote = None
            index += 1
            continue
        if c in "'\"":
            quote = c
            index += 1
            continue
        if model.startswith('//', index):
            end = model.find('\n', index)
            end = len(model) if end < 0 else end
        elif model.startswith('/*', index):
            closing = model.find('*/', index + 2)
            if closing < 0 or '/*' in model[index + 2:closing]:
                raise ValueError('surface.comment: unterminated or nested comment')
            end = closing + 2
        else:
            index += 1
            continue
        for offset in range(index, end):
            if model[offset] not in '\r\n':
                output[offset] = ' '
        index = end
    if quote:
        raise ValueError('surface.quote: unterminated quoted text')
    return ''.join(output)

"""Injective target variable allocation; public atoms remain quoted atoms."""
RESERVED = frozenset({'true','false','let','in','rule','restriction','lemma','end','theory','begin',
    'functions','builtins','All','Ex','h','sign','verify','pk','mac','senc','sdec','aenc','adec','fst','snd','pair'})


def source_variable_symbols(names):
    used, result = set(names), {}
    for source in sorted(used & RESERVED):
        stem = 'sylph_value_' + source.encode('utf-8').hex()
        candidate, index = stem, 1
        while candidate in used:
            candidate = stem + '_' + str(index)
            index += 1
        used.add(candidate)
        result[source] = candidate
    return result

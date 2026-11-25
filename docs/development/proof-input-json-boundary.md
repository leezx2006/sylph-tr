# Raw JSON boundary for offline proof exports

The atomic and stateful V6 exporters read one bounded UTF-8 byte snapshot through
`verification/proof_input_json.py`. The same decoder is usable by HTTP adapters;
only the offline exporter reader requires the closed `environment`, `plan`, and
`projection` envelope.

The previous default Python decoder silently kept the final occurrence of a
duplicate member. Both top-level and nested duplicates could therefore produce
an uncompiled Lean request after discarding an earlier declaration. The old CLI
also ignored unknown envelope members. These are input-boundary defects; the
requests already carried `proof_authority: none`, so this finding is not evidence
that a candidate obtained final acceptance.

The strict decoder rejects duplicate decoded member names, including names made
equal by JSON escapes, before a mapping is returned. It also rejects non-finite
constants and exponent overflow, invalid UTF-8 and unpaired Unicode surrogates,
excessive bytes, nesting or nodes. Nesting is bounded before recursive JSON
decoding. Booleans retain their type and remain distinct from integer `0` and `1`.
Numbers do not acquire protocol meaning from this decoder: field-specific domain
validators still apply. An initial UTF-8 BOM is supported for existing Windows
artifacts; whitespace and Unicode string values are not normalized.

Default limits are 4,000,000 raw bytes, 48 container nesting levels and 100,000
nodes including object member names. The HTTP adapter may supply its established
request byte limit. An error carries a category and a field path when available.
Duplicate detection is bottom-up and reports the root rather than inventing a
source path. It does not echo discarded values.

The offline envelope distinguishes missing, unknown and wrongly typed fields.
It passes each complete nested object unchanged to the existing environment,
plan and independent source/target checks. It does not delete unknown protocol
fields or convert malformed input into an executable environment. Existing
domain checks still reject unknown environment/operation fields and an integer
in a Boolean field.

Each successful CLI export adds two immutable files:

- `proof-input-original.json`: the exact snapshot bytes, including BOM and line
  endings, captured before export; the source path is never reread after export.
- `proof-input-read-receipt.json`: raw SHA-256 and byte count, canonical decoded
  document and per-field digests, decoder source digest and explicit lack of
  proof authority. Existing output files are never overwritten.

The established CLI result fields remain unchanged; `input_receipt_path` is
additional. The existing exporter input copy, actual model, witness, request and
Lean source remain available. A receipt identifies inputs only. It is not a
proof of JSON parser correctness, named-declaration translation, natural-language
fidelity, official Tamarin semantics or protocol safety. A common parsing or
normalization error remains in the Python trusted computing base. The
`source_JSON_parser_schema_and_named_declaration_translation_soundness` obligation
and other refinement blockers are not discharged by these checks.

Regression coverage is in `tests/unit/test_proof_input_json.py`; it exercises
both actual exporter CLIs using actual canonical compiler projections, and
verifies that rejected input produces no proof output directory. The HTTP
integration tests independently verify that malformed JSON never reaches the
workflow route. Neither test execution nor an uncompiled export is real Lean or
Tamarin evidence.

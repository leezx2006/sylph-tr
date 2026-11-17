# Adequacy package routing

Use these import boundaries:

- `sylph_tr.adequacy.public`: stable production NativeFragment certification;
- `sylph_tr.adequacy.core`: canonical IR, uniform verdicts, and the only production pipeline;
- `sylph_tr.adequacy.api`: compatibility forwarding module;
- `sylph_tr.adequacy.legacy`: DSL and pre-NativeFragment compatibility;
- `sylph_tr.adequacy.research`: mutations, factorial runners, and analyses;
- `sylph_tr.adequacy`: historical compatibility aggregator only.

The production dependency direction is:

```text
contracts/annotation -> native structural frontend + Tamarin attestation
                     -> core canonical IR -> native obligations
                     -> core pipeline -> public API
```

Production callers must not import parser internals, research runners, or the
compatibility aggregator.  See `docs/architecture/system-boundaries.md` for
the complete system and trust-boundary map.

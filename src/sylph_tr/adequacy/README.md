# Adequacy package routing

Use these import boundaries:

- `sylph_tr.adequacy.api`: production NativeFragment-v1 certification;
- `sylph_tr.adequacy.legacy`: DSL and pre-NativeFragment compatibility;
- `sylph_tr.adequacy.research`: mutations, factorial runners, and analyses;
- `sylph_tr.adequacy`: historical compatibility aggregator only.

The production dependency direction is:

```text
contracts/annotation -> native frontend + Tamarin attestation
                     -> native obligations -> gate -> api
```

Production callers must not import parser internals, research runners, or the
compatibility aggregator.  See `docs/architecture/system-boundaries.md` for
the complete system and trust-boundary map.

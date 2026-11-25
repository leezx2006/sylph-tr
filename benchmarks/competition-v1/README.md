# Current public competition development cases

The manifest binds `examples/lora-v7/request.json`, a hand-authored current v3
draft. Six variants are one protocol family, not six independent protocols.
They are public development material and cannot become unseen holdouts.

`prepare_competition.py prepare` uses the actual compiler and independent source/
target lowering. It writes full public inputs/models, correction-control artifacts,
prospective matched prompts, blank observations and a display-only replay envelope.
`--lean` additionally checks installed Lean; there is no model/Tamarin execute mode.

The unsigned-challenge source is a separate explicitly flawed protocol hypothesis,
with unchanged attacker and security goal. Passing finite checks does not prove it
secure. The target-state mutation instead keeps the original source fixed and
must be rejected before proof dispatch. Do not conflate these failure layers.

See `docs/competition/` for denominators, baselines, provenance, limitations and
authorization requirements. No historical experiment inputs are rewritten.

`source-registry.json` additionally freezes two externally sourced public input descriptions (the official Tamarin introductory example and RFC 8446). They are unencoded support-review inputs, not executed samples, hidden holdouts or supported full-standard models.

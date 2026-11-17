# Paper A current development status

Status date: 2026-08-23. This file describes the extracted Paper A core, not
the original `D:\sylph-tr` working tree.

## Extraction

`extraction-baseline-manifest.json` records 270 imported files. At extraction,
every imported SHA-256 matched the corresponding source file at commit
`ee995ffc586b4285ce21f389110e5274317d7ff2`. The original repository was not
modified.

## First hardening milestone

- annotation packets now use exact top-level and nested policy allowlists;
- malformed semantic-slot cardinality is rejected during contract validation;
- evaluator exceptions become structured fail-closed obligation results;
- failed obligation diagnostics expose `code`, `path`, `actual`, `expected`,
  and `semantic_impact`;
- confirmatory gates can require `publication_eligible` provenance without
  changing the explicitly development-only gate policy.

## Theorem E1 witness

The declared endogenous observation abstraction is implemented in
`src/sylph_tr/adequacy/observations.py`. The W1 same-type payload/decoy
substitution family is implemented in `witnesses.py` and
`joint_substitute_action_binding`.

Real Tamarin 1.12.0 replay records under
`artifacts/research/e-equivalence-witness-v1/` establish for this development
witness:

- both artifacts: `executable` and `delivery_authentication` verified;
- identical `sylph-tr.paper-a.endogenous-observation/1.0` projections;
- different contract-relative adequacy labels.

The result is existential and relative to the declared `E`; it is not a claim
about all internal gates or natural prevalence.

## Tests

Run:

```powershell
$env:PYTHONPATH='src'
python -m unittest -v tests.test_semantic_adequacy tests.test_natural_drift_audit
```

The next milestone is an explicit `C_R=(T+,T-,B,X)` schema, evaluator-predicate
registry, full four-cell mutation runner, and requirement-level exact inference.

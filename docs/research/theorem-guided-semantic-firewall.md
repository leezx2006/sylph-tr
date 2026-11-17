# Theorem-guided Semantic Adequacy Firewall

## 1. Engineering claim

The firewall is a candidate-independent certification layer above native
Tamarin.  It is not a protocol DSL and it is not an LLM judge.  Given an
external requirement, an adjudicated contract, exact `.spthy` bytes, typed
translation evidence, and source-bound Tamarin transcripts, it returns one of:

```text
PASS | FAIL | UNKNOWN | PROVENANCE_ERROR
```

Only `PASS` is accepted.  Every certificate records exact input hashes,
component evidence, theorem guidance, diagnostics, limitations, and its own
integrity hash.

## 2. T1--T9 engineering map

| Lean obligation | Engineering invariant | Implementation |
|---|---|---|
| T1 | Contract construction cannot inspect candidate artifacts | replayed candidate-free packet, two hash-bound submissions, distinct annotators/adjudicator, and bound rationale |
| T2 | Acceptance is exact conjunction of pass verdicts | nine closed firewall components; non-pass never coerced to true |
| T3 | Contract predicates are validated before evaluation | contract schema plus candidate-independent typed formula patterns |
| T4 | Decisions use semantic term paths rather than names | structural slot bridges and alpha-insensitive `$bind`/`$ref` pattern variables |
| T5 | Compromise exceptions cannot be silently widened | explicit exception component; formula pattern or declared trivial `X=True` policy |
| T6 | Universal results require a positive execution basis | verified exists-trace record plus action-producer/vacuity component |
| T7 | Four semantic fields and Fr origin are preserved | identity/session/payload/freshness paths and cross-rule `Fr -> FreshOrigin` bridge |
| T8 | Candidate, contract, theorem manifest, prover and verdict are bound | aggregate input binding, proof-record hashes, certificate replay verification |
| T9 | Covered drift and failed cells remain visible | fixed four-cell raw Tamarin factorial runner with no filtering |

The mapping is available programmatically through `load_theorem_registry()` and
is included in each firewall certificate.  `T9` is reported as a design
invariant rather than a per-candidate proof.

## 3. Acceptance components

Every certificate contains exactly these components:

1. `contract_anchor` -- requirement bytes match the bound contract;
2. `candidate_independence` -- dual candidate-blind provenance is verified;
3. `artifact_binding` -- candidate, contract, Lean manifest and proof evidence
   refer to the same run;
4. `required_traces` -- an executable positive trace obligation passes;
5. `forbidden_traces` -- an independently specified universal formula passes;
6. `bindings` -- identity/session/payload/freshness and fresh origin pass;
7. `exceptions` -- compromise boundary is explicitly covered;
8. `vacuity` -- required/property guard actions have producers;
9. `declared_obligations` -- every contract obligation passes.

An absent component receives `missing`; unsupported or insufficient evidence
receives `unknown`; hash/source mismatch receives `provenance_error`; a
definite semantic mismatch receives `fail`.

## 4. Candidate-independent formula patterns

`tamarin_formula_pattern` describes only the required shape of a typed lemma,
not protocol execution rules.  Patterns support:

- partial object matching;
- exact-length list matching;
- exact literals;
- `{"$any": true}`;
- `{"$bind": "name"}` to bind an observed subterm; and
- `{"$ref": "name"}` to require the same subterm elsewhere.

This allows a contract to require, for example, that the freshness value in
`Commit(..., n)@i` is the same value in `FreshOrigin(n)@j` and that `j<i`, while
remaining insensitive to the candidate's variable spelling.

Formula patterns are an engineering refinement checked by tests.  The Lean
development proves the underlying finite-contract compiler and the specialized
freshness bridge; it does not yet prove the Python pattern matcher correct.

## 5. Interfaces

### Python

```python
from sylph_tr.adequacy import certify_tamarin_specification

certificate = certify_tamarin_specification(
    requirement_text=requirement,
    contract=contract,
    source=spthy,
    formal_evidence=evidence,
    oracle_evidence=adjudicated_bundle,
)
```

Use `verify_firewall_certificate(certificate)` before replaying or importing a
stored certificate.  Use `render_firewall_audit_markdown(certificate)` for a
read-only reviewer report.

### CLI and CI

```text
python -m sylph_tr.adequacy.firewall_cli \
  --request request.json \
  --certificate certificate.json \
  --audit-report audit.md
```

The CLI returns zero only for accepted candidates.  Input/configuration errors
return 2 and semantic non-pass returns 3.  `--allow-nonpass` is available only
for batch measurement that must retain rejected cells.

### Factorial runner

`run_tamarin_drift_factorial` requires exactly `none`, `model_only`,
`property_only`, and `joint`.  Every row records generation status, candidate
hash, upstream verifier result, firewall decision, strict success, and whether
the case was a prover-pass-but-inadequate or prover-pass-but-unknown result.

## 6. Verified behavior

Deterministic tests cover:

- adjudicated candidate blindness and forged provenance;
- a passing native Tamarin candidate;
- payload-binding drift;
- temporal property drift;
- unsupported equations returning unknown;
- requirement and certificate tampering;
- CLI certificate/report generation;
- fixed 2x2 retention including a failed-generation cell;
- commented-source masking and proof-transcript forgery; and
- existing DSL mutation, feedback, statistics, and natural-drift regressions.

The opt-in real integration test runs Tamarin, binds the actual untruncated
transcripts, and feeds them through the final firewall certificate rather than
stopping at the bridge layer.

Candidate independence is not inferred from an editable contract label.  The
firewall replays the candidate-free packet, both independently hashed
submissions, agreement result, resolved obligations, adjudicator identity and
rationale.  Missing or inconsistent oracle evidence produces `unknown` or
`provenance_error`, never acceptance.

## 7. Honest boundary

The strongest supported claim is contract-relative assurance for the declared
obligations and supported Tamarin surface.  Unrestricted Tamarin soundness,
complete natural-language-to-contract fidelity, unsupported syntax, symbolic
model-to-implementation refinement, and natural-error completeness remain
explicit boundaries.  A trivial component policy such as `X=True` is visible
in the contract and certificate; it does not disappear behind a default.

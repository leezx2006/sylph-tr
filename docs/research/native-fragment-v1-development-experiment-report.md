# Paper A NativeFragment-v1 development experiment

## Status

This report records development evidence, not confirmatory or OOD results.
The frozen run retains every discovered `.spthy`, every Tamarin failure and
timeout, all controlled factorial cells, and complete proof transcripts.

## Architecture decision established by the differential experiment

The Python observer is an over-approximate structural extractor. It is not an
independent replacement for the Tamarin parser or wellformedness checker.
Certification support therefore requires both:

1. a complete `NativeFragment-v1` structural observation; and
2. a source-bound, executable-bound Tamarin `--parse-only` and
   `--quit-on-warning --precompute-only` attestation.

This places the Tamarin parser, wellformedness checker, selected built-in
equational profiles, and prover in the transparent TCB. Missing, failed,
timed-out, modified, or source-mismatched attestations return `UNKNOWN`,
`FAIL`, or `PROVENANCE_ERROR`; none can produce acceptance.

## Differential validation

The repository corpus contains 297 retained theories:

| Result | Count |
|---|---:|
| Structurally observed | 185 |
| Structural `UNKNOWN` | 112 |
| Tamarin parse accepted | 148 |
| Tamarin wellformed/precompute accepted | 92 |
| Certification-supported by both layers | 82 |
| Structural over-approximations rejected by Tamarin | 103 |
| Tamarin-accepted conservative coverage losses | 10 |
| Post-attestation false-supported | 0 |

The ten remaining coverage losses are intentional TCB boundaries: nine use
unregistered custom equations and one uses unsupported predicate/top-level
semantics. The other 102 observer-unknown theories are rejected, time out, or
depend on an incomplete environment in the pinned strict Tamarin run.

The zero post-attestation result is partly architectural: a structural
observation is never promoted to certification support without the Tamarin
attestation. It must not be described as a proof that the Python parser has the
same semantics as unrestricted Tamarin.

## Controlled 2x2 experiment

Eight semantic targets were instantiated across four cells each:

- payload binding;
- identity binding;
- session binding;
- freshness binding;
- DH-share binding;
- state-counter binding;
- group-member binding;
- compromise-subject binding.

Each family contains control, model-only, property-only, and joint cells. All
32 sources were passed to real Tamarin without filtering. All 32 observed
lemma outcomes matched the preregistered development expectation. In every
family, control and joint have the same declared action interface and Boolean
verifier outcome; control is contract-adequate, while joint remains verified
and is rejected by the independent contract.

Development measurements are:

| Metric | Result |
|---|---:|
| Tamarin calls | 96 |
| Controlled drift recall | 24/24 |
| Control false rejection | 0/8 |
| Prover-pass-but-inadequate cells | 8/16 prover-pass cells |
| Strict semantic success | 8/32 |
| Joint vs model-only paired exact test | 0.0078125 |
| Joint vs property-only paired exact test | 0.0078125 |

The eight targets share one controlled slot-redirection schema. They establish
mechanism coverage and limited counterexample families, not eight independent
natural mutation distributions. The family-clustered bootstrap equals 1.0 on
this perfect synthetic result and should not be used to imply natural-error
completeness.

## Natural development pilot

Six frozen model-generated native candidates have source-bound Tamarin proof
records. All six pass their recorded Tamarin pipeline; the development
contracts classify two as adequate and four as inadequate. These cases were
inspected during system construction and are therefore retrospective examples,
not a prevalence estimate and not publication-grade dual-annotator gold.

## Lean connection

The engineering acceptance rule instantiates the proved architecture:

- required `UNKNOWN` is rejected;
- all acceptance producers are enumerated;
- compromise exceptions are checked by containment;
- custom-equation normalization is unavailable without a declared
  `NormalizerSound` profile;
- source-closure equality binds the already computed closure digest;
- positive trace lifting and universal-obligation lifting retain their stated,
  opposite refinement hypotheses.

The final Lean audit reports 87/87 results. This proves the abstract
certificate composition theorems, not the correctness of unrestricted Python
parsing, SHA-256 collision resistance, Tamarin itself, or natural-language
contract interpretation.

## Paper B and Sylph-TR connection

Sylph-TR remains responsible for generation/search orchestration, Tamarin
execution, retry accounting, raw outputs, and immutable workflow artifacts.
Paper A consumes the resulting source and proof evidence through the post-hoc
firewall. Paper B may receive only the public diagnostic projection in its
adequacy-feedback condition; it does not receive private contract/oracle text.

The shared success definition remains:

```text
strict_success = prover_passed and independent_adequacy_passed
```

The workflow bridge recomputes this result instead of trusting Paper B's
acceptance flag. The current core regression includes the Paper-B-to-Paper-A
recertification test. This integration proves that the path is executable and
hash-bound; it does not establish that adequacy feedback improves generation.

## Final verification

- Core tests: 286 run, 0 failed, 0 skipped.
- Real Tamarin tests: 2 run, 0 failed, 0 skipped.
- Lean full artifact: PASS, 87/87 results.
- Tamarin: 1.12.0, executable SHA-256
  `9d3fcbaa65aeea244cff5b8074338d129427161cc8b02e5aee72d30ee072acc9`.
- Maude: 3.2, operational but reported unsupported by this Tamarin binary.

## Confirmatory boundary

The confirmatory experiment is `BLOCKED_NOT_RUN`. It still requires 128
complete dual-annotator adjudicated test/OOD oracle chains, four immutable
model/version endpoints with budgets, and a one-shot run after both oracle and
model freeze. Development numbers in this report must not be substituted for
natural prevalence, OOD generalization, or intervention effectiveness.

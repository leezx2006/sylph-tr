# Artifact evaluation protocol

This protocol is designed around the Functional and Reusable expectations used
by current ICSE and TACAS artifact evaluation: documented inventory,
consistency with paper claims, completeness for the declared claims,
executability, reproducible key results, and support for reuse.  Permanent
availability and badges are decisions of an external committee, not claims of
this package.

## Inventory

| Component | Purpose |
|---|---|
| `../*.lean` | definitions, checkers, proofs, and executable counterexamples |
| `../SemanticAdequacyAudit.lean` | exact `#print axioms` audit over 90 results |
| `../proof-manifest.json` | T1--T11 theorem mapping and boundaries |
| `MATHEMATICAL_APPENDIX.md` | paper-level statements and proof arguments |
| `CLAIM_EVIDENCE_MATRIX.csv` | claim/assumption/evidence/status ledger |
| `results/full-verification.json` | frozen full-run record from the development environment |
| `scripts/verify_artifact.py` | platform-independent smoke/full evaluator |
| `scripts/build_release.py` | deterministic proof-package builder |
| `SOURCE_SHA256SUMS` | integrity of theorem sources and toolchain inputs |

## Supported platform

The development run was performed on Windows amd64 with Lean installed under
`D:\Lean4\lean\bin`.  The verifier first searches `PATH`, then the optional
`LEAN4_BIN` environment variable, and finally that development fallback.  The
proof core uses only Lean's bundled libraries and is intended to build on any
amd64 or arm64 platform supported by Lean 4.33.0.

## Phase 1: smoke test

Command:

```text
python formal/semantic_adequacy/artifact/scripts/verify_artifact.py --mode smoke
```

Expected result:

- exit code 0;
- Lean version matches 4.33.0;
- the proof library builds from an archive with no pre-existing `_build` cache;
- all source hashes match;
- placeholder/custom-axiom scan is empty;
- 90 of 90 audit entries are observed;
- dependency classes are 54/31/4/1;
- all T1--T11 manifest theorem names occur in the audit;
- JSON report states `overall_status: pass`.

Expected runtime: under 30 seconds on a modern notebook; allow two minutes in a
fresh VM.

## Phase 2: clean full proof rebuild

Command:

```text
python formal/semantic_adequacy/artifact/scripts/verify_artifact.py --mode full
```

In addition to the smoke checks, this runs `lake clean` and `lake build` for all
18 configured targets.  It does not delete sources or any directory outside
`formal/semantic_adequacy/_build`.

Expected runtime: under one minute on the development machine; allow five
minutes in a fresh VM.

## Phase 3: repository refinement tests

When the evaluator has the full Sylph-TR repository:

```text
python formal/semantic_adequacy/artifact/scripts/verify_artifact.py --mode full --repository-tests
```

This additionally executes deterministic semantic-adequacy, natural-drift, and
verified-bridge tests.  These tests substantiate correspondence with the Python
gate; they are reported separately from Lean proofs.

The real Tamarin bridge test requires a configured VM and is enabled only with
`--real-tamarin`.  Skipping it does not change the Lean proof status.

## Phase 4: reuse exercise

To add a new bounded protocol example:

1. express supported rules with `Term`, `Fact`, `Event`, `Rule`, and `Model`;
2. provide positive `WitnessStep` values and a Boolean trace predicate;
3. declare four `SlotBridge` values and a fresh-origin bridge;
4. instantiate `completeBoundedCertificateCheck` with a finite witness alphabet
   and step bound;
5. add an executable theorem using `by decide` only after the generic soundness
   theorem applies;
6. add the result to `SemanticAdequacyAudit.lean` and rerun the verifier.

Reviewers can instead define a new observation `E`, adequacy predicate, and
`E`-equivalent adequacy-different pair to reuse T1 without using the protocol
fragment.

## Interpreting failures

- Version failure: install the pinned `lean-toolchain` release or point
  `LEAN4_BIN` to it.
- Hash failure: the evaluated input differs from the recorded source package;
  rebuild the package only after reviewing the diff.
- Audit-count/name failure: a theorem was added, removed, renamed, or did not
  typecheck; update the manifest only after claim review.
- Placeholder/custom-axiom failure: publication packaging must stop.
- Repository-test failure: Lean claims may remain valid, but the engineering
  refinement is not ready to report as passing.

## External submission items

Before submission, the repository owner must provide a license and archive the
exact ZIP in a permanent DOI-bearing repository.  Author names, paper DOI, and
submission number must also be added to final citation metadata.  These cannot
be inferred safely by the build script.

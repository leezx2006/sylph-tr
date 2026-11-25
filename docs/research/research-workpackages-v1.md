# Requirement checking and bounded correction: executable research scope

This study concerns modeling deviations relative to a frozen structured contract.
Public fixtures are unconfirmed development inputs. Confirmation, independent
fidelity and all production refinement gates remain unchanged.

| Obligation | Required correspondence | Boundary |
| --- | --- | --- |
| Keys | Registration, owner, pairing, actual use-site binding | No new compromise assumption |
| State | Owner, ordered payload, persistence and consumption multiplicity | Unsupported combinations block |
| Transcript | Source-declared ordered references and current local values | Names are not session identities |
| Acceptance | Input occurrence, comparison, verification and event parameters | No invented authentication mechanism |
| Threat/goals | Complete admitted rules, restrictions, assumptions and goals | Target safety is separately verified |

Research decisions distinguish scoped obligations satisfied, modeling deviation,
unsupported syntax/semantics and inconclusive execution. None grants strict
acceptance. Independent target checking consumes actual bytes; it cannot obtain
an expected answer by calling the generator. Shared parsing, types and name
allocation remain trusted/common-mode dependencies.

## Legitimate representations and actual corrections

Whitespace, premise permutation and rule-local private-variable renaming are
paired with minimal deviations. The alpha-control generator now selects the
actual Ltk-consuming rule instead of the old Step_AliceResponse display name.
Ambiguous multiple signing rules are explicitly outside this single-rule
intervention. Arbitrary formula renaming, state splitting and general semantic
equivalence are not newly admitted.

The combined correction fixture first restores a transcript, leaving the
comparison obligation unresolved. Only its freshly reconstructed diagnostic can
authorize the next edit. Both edits bind their own parents, deltas and invalidated
evidence. An intermediate footprint check does not imply successful elaboration.
Without Lean requested, the study stops before the comparison kernel and records
a partial correction, never a success.

Workflow regressions use budgets of one and two edits, stale proposals and attempts
to undo the first correction. Final compiler, independent target checking and
lowering are rerun. The comparison-free structured-source counterfactual remains
unchanged; no protocol redesign is authorized by a repair template.

## Formal result

SourceRepairV13 reuses the existing V5/V6 operation interpreter. For all states
satisfying explicit binding/read/pack premises, its build-operation checker
implies evaluation to the required ordered transcript. The output binding is
replaced, other bindings/resources/observations remain, and verification evidence
for the overwritten output is invalidated.

A build followed immediately by a comparison evaluates compositionally when the
other compared reference is not overwritten. Its guards hold exactly when the
previous guards and the new equality hold; a mismatch blocks that local execution.

These are actual operation semantics, not a definition of correctness as Boolean
success. They do not prove arbitrary intervening operations, cross-session evidence
reuse, whole-protocol repair composition, or trace equivalence to an erroneous
parent. Whole-contract checker soundness remains a separate research obligation.

The actual V6 exporter emits prefix-success, operation, evaluation, binding and
invalidation theorems for every actual build. Read/pack premises must compile;
getD defaults do not establish them. The bundle checker requires all corresponding
audit declarations. Request version 1.9 and recheck version 1.8 invalidate old
source-bound exports; historical artifacts are preserved.

JSON parsing, static contract extraction, name encoding and Lean literal generation
remain trusted. Official Tamarin adequacy, raw natural-language fidelity and
production acceptance are not newly established. No refinement blocker is removed.

## Experiments

Study 1.1 registers 11 target variants: 4 preserving and 7 erroneous, plus 5 repair
cases including the two-error case. They share one exposed SignedChallenge ancestor.
Unsupported and unexecuted outcomes are separately reported and remain in the
registered denominator. The checker is not the sole ground-truth oracle.

The current-v3 study uses the deterministic atomic planner. Its authentication
profile may be unsupported even though the request's explicit action plan has an
existing closed authentication instance. Each proof must use its own actual plan;
one cannot inherit the other's conclusion.

Historical real errors remain a separate stratum with original identities.
Independent public families and independent user observations are still pending.
Preparation emits a counterbalanced user-study plan with empty participants and
unmeasured times, not simulated human results.

Prospective external calls remain unexecuted: 4 generation and 5 generic-repair
calls, each at most 6000 output tokens and 240 seconds, require a fixed model and
new authorization. This runner has no model or Tamarin dispatch. Local Lean uses
the existing bounded adapter; unexpected tool/proof failures remain failures.

## Reproduction

Use fresh output directories from the repository root:

```powershell
.venv/Scripts/python.exe tools/evaluation/run_semantic_repair_study.py prepare --output artifacts/research-prepared-NEW
.venv/Scripts/python.exe tools/evaluation/run_semantic_repair_study.py offline --prepared artifacts/research-prepared-NEW --output artifacts/research-offline-NEW
# Existing local Lean only; no model/Tamarin/download:
.venv/Scripts/python.exe tools/evaluation/run_semantic_repair_study.py offline --prepared artifacts/research-prepared-NEW --output artifacts/research-lean-NEW --lean
.venv/Scripts/python.exe tools/testing/run_test_group.py core
.venv/Scripts/python.exe tools/testing/run_test_group.py api
.venv/Scripts/python.exe tools/testing/run_test_group.py search
.venv/Scripts/python.exe tools/reproducibility/reproduce.py formal --lake D:/sylph-tr/tools/environment/lake-wsl.cmd --output artifacts/research-formal-NEW
```

The last command uses this machine's existing reviewed adapter. Use a qualified
native installation on other machines. No frontend changes are part of this work.
Raw logs and identities determine what ran; this document is not a result ledger.


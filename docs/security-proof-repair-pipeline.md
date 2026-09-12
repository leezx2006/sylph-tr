# Security proof and online repair pipeline

## Claim boundary

This pipeline establishes a fail-closed path from a typed protocol semantics
AST to backend-owned Tamarin lemmas, per-lemma proof verdicts, structured
counterexample evidence, and bounded rule-level repair. A successful result
means that every compiled lemma was reported `verified` by Tamarin and that at
least one verified reachability lemma prevents vacuous universal proofs.

It does not claim that an LLM's natural-language interpretation is correct.
The exact goals, action signatures, threat model, and PropertyAST remain
auditable inputs. The extracted attack evidence is not presented as a fully
reconstructed timestamped execution graph; it records Tamarin's guarded
counterexample formula, rule cases, solved markers, and proof-step count.

## Closed chain

```text
SecurityProtocolAST
  -> deterministic semantic validation and hash
  -> frozen PropertyAST validation
  -> backend FormulaAST/lemma compilation
  -> canonical Tamarin theory rendering
  -> syntax and wellformedness check
  -> one Tamarin invocation per lemma
  -> verified | falsified | timeout | tool_error | unknown
  -> structured counterexample evidence
  -> hash-bound rule-only repair proposal
  -> full revalidation and reproving of every lemma
```

### Protocol semantics AST

`SecurityProtocolAST` owns the executable protocol rules and declares:

- theory name, builtins, and functions;
- action-fact signatures and semantic parameter order;
- state-fact signatures and persistence;
- typed Tamarin rule AST;
- required lemma names and exact goal-to-lemma bindings;
- an explicit Dolev-Yao threat model and compromise actions.

The validator rejects model-written lemmas, undeclared facts, wrong arities,
unemitted actions, duplicate symbols, unsupported builtins, and malformed rule
AST. Tamarin remains authoritative for derivability and wellformedness.

### Security property AST

The existing backend-owned PropertyAST compiler supports:

- reachability/executability;
- event-based secrecy with explicit compromise exceptions;
- correspondence authentication;
- non-injective and injective agreement.

The compiler owns quantifiers, timepoints, attacker knowledge `K`, logical
operators, trace quantifiers, punctuation, and rendering. During online repair
the PropertyAST hash is frozen and never enters patch application.

### Proof and attack evidence

The pipeline first invokes the normal Tamarin static checker. If it passes,
each lemma is proved separately with its declared `exists-trace` or
`all-traces` quantifier. Falsified output is normalized to
`sylph-tr.tamarin-attack-evidence/1.0` with:

- lemma and verdict;
- proof-step count;
- guarded counterexample formula;
- Tamarin rule-case sequence;
- solved/trace-found markers;
- a bounded proof excerpt.

### Attack dependency graph and rollback evidence

`attack_causality.py` projects the typed protocol rules into a directed
may-dependency graph. Premises enable rule execution, rules emit actions and
conclusions, matching state facts connect producers to consumers, and `Out` to
`In` records the Dolev-Yao network boundary. The falsified lemma is a dedicated
sink. A deterministic reverse traversal computes the conservative backwards
slice.

For Direct-Tamarin generation, the slice is mapped back to accepted
`OpenRule`, `AddPremise`, `AddAction`, `AddConclusion`, and `SealRule` entries.
The rollback policy chooses the earliest implicated `OpenRule` pre-state, or
the earliest editable mapped action when no rule-opening entry exists. The
report binds the attack, graph, slice, ledger, selected action, and target state
with canonical SHA-256 values. Missing state hashes, a discontinuous ledger, or
an unmapped slice returns `rollback.status=unavailable`.

This is deliberately not described as a unique root-cause proof. Tamarin's
text output exposes guarded formulas and rule cases rather than a versioned,
timestamped execution graph, so the result is a conservative static
over-approximation suitable for safe suffix regeneration. Reproducible analysis
of one Paper-B record is available through:

A repair upgrades this range to mutation-relative sufficient causal evidence
only when the exact pre-repair falsified lemmas become verified, every
previously verified lemma is still present and verified, the edit lies inside
the conservative range, and the frozen bounded semantic-preservation
certificate passes. This establishes sufficiency for the observed injected
mutation, not necessity, uniqueness, or a minimal natural root cause.

```powershell
python tools/generation/analyze_attack_causality.py `
  path/to/record.json `
  --output path/to/causal-report.json
```

### Online repair

Repairs are limited to `replace_rule`, `insert_rule`, or `delete_rule` and are
bound to the exact current protocol AST SHA-256. A patch cannot change the
PropertyAST, required lemmas, action signatures, goal mapping, or threat model.
After every accepted patch, the complete semantic validator, static checker,
reachability proof, and all security proofs run again to detect regressions and
vacuity.

The repair callback is provider-neutral. The included demonstration has both a
deterministic scripted provider and a ChatGPT-authenticated, no-API Codex CLI
provider using `gpt-5.6-sol`.

## Reproduction

Scripted deterministic repair plus real Tamarin:

```powershell
python tools/generation/run_security_pipeline_demo.py `
  --repair-provider scripted `
  --output-dir artifacts/security-pipeline-demo-v2
```

Real `gpt-5.6-sol` repair through the local Codex app login:

```powershell
python tools/generation/run_security_pipeline_demo.py `
  --repair-provider codex_app_cli `
  --output-dir artifacts/security-pipeline-codex-sol-demo
```

Targeted regression tests:

```powershell
$env:PYTHONPATH = (Resolve-Path src)
python -m pytest -q `
  tests/test_security_pipeline.py `
  tests/test_property_ast.py `
  tests/test_benchmark_pipeline.py `
  tests/test_repair_decision.py `
  tests/test_protocol_ir.py `
  tests/test_deterministic_codegen.py
```

## Verified demonstrations

The real-Tamarin secrecy demonstration begins with an executable protocol that
publishes a fresh value. `message_secrecy` is falsified in three proof steps;
the extracted evidence identifies `GenerateAndLeak` and attacker knowledge
`K(value)`. A single rule replacement removes `Out(value)` without changing
the honest event or property. Rechecking then verifies both `executable` and
`message_secrecy` in two steps each.

The authentication demonstration uses a linear `Pending` state between
`Running(peer, actor, session)` and `Commit(actor, peer, session)`. Real Tamarin
verifies both the ordered honest trace and non-injective agreement in three
steps each.

The `gpt-5.6-sol` repair demonstration used one model call, made no tool calls,
and produced the same minimal rule-level repair. Its answer was not trusted:
the host validated the patch and reran the complete real-Tamarin proof chain.

## Remaining research boundary

The implementation closes the requested AST-to-proof-to-repair engineering
chain. General natural-language protocol interpretation, large real-world
protocol coverage, richer equational theories, liveness beyond reachability,
observational equivalence, and proof-search performance remain separate
research problems. Repair success on the included small examples must not be
reported as evidence that arbitrary protocol vulnerabilities can be repaired
automatically.

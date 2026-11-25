# Complete restricted target text and custom-core executions (V10)

V10 extends V8/V9; it does not identify this semantics with official Tamarin.
The public SignedChallenge input remains an unconfirmed draft. Production
acceptance, fidelity review, user confirmation and refinement blockers are unchanged.
Current run evidence is in `artifacts/full-surface-semantics-20261029-164706/`;
development failures and final validation must be distinguished using its receipts.

## Independent whole-text connection

`full_theory_certificate.py` reads the complete decoded model without calling the
generator, lowering or existing formula parser for expected syntax. It proposes
tokens with trivia, a theory and scoped formula references. `FullTheoryV10`
checks these against an independently defined inductive grammar. Accepting the
certificate establishes `RawTheoryParses raw theory`, including the entire
character sequence, and `TheoryParses` for every declaration in order. It does
not just prove a serializer round trip. The predicate does not accept a desired
parsing conclusion as a premise.

Lexical chunks preserve the previous-token boundary across chunks. A checked
literal-character representation avoids repeated full UTF-8 decoding during
kernel reduction; `String.toList_ofList` proves the connection. Chunk order,
all whitespace and the final suffix are checked, so untrusted Python spans
cannot omit or reorder semantic content. All four theory rules are the existing
`actualSurfaceTree` objects. Each named formula resolves, under checked scoped
and injective references, to the exact existing `actualFormula` object.

| Complete text content | Representation and check |
|---|---|
| theory name, begin/end, signing builtin | `TheoryParses.signing`; exact header and EOF |
| all rule declarations, ordered lets, variable sorts | V8 `RuleParses`, V9 local environments and `RuleMeaning` |
| ordered terms, facts and multiplicities | complete rule trees; V9 fact interpretation and classification |
| restriction and lemma names/modes | ordered `DeclarationParses`; unique names |
| parentheses, not, &, \|, ==>, <=>, quantifiers | explicit precedence-level productions in `FormulaSyntaxV10` |
| role/challenge/message/time parameters | scoped `Resolves` to the actual formula AST |
| complete raw text and trailing whitespace | checked literal, chunks, boundaries and full token equality |

The exact subset is signing; theory/ordinary rules/restrictions/lemmas; V8 terms
and facts; simple named/public/truth formula arguments; message/time equality,
time order and action occurrences. Conjunction/disjunction associate left,
implication right, equivalence does not chain without parentheses. Quantifiers
are admitted at full formula level or inside parentheses. Comments, escapes,
macros/preprocessing, attributes, other declarations/builtins, unsupported
operators and trailing code are explicitly rejected by this **proof subset**.
That rejection is not a claim that these constructs are invalid in Tamarin.

## From interpreted rules to runs

`RuleExecutionV10.step_simulates` lifts `CoreEquivalent` to steps of the existing
custom `CanonicalTraceV4` algebra. It preserves linear multiplicity, persistent
membership, guards, DY input derivability, ground assignments, fresh allocation
and used-name ledger. `run_simulates` covers arbitrary finite interleavings,
including attacker fresh steps. It introduces no session bound or unique-key
registration restriction. Coverage must include every rule; both directions
are independently checked for the actual candidate.

The image of each parsed rule is projected into a core rule, with a mandatory
`actualProjectedCheck` proving success (an Option fallback cannot conceal
failure). Encoded projected rules are checked against actual `probeV4Target`.
Actual run coverage then transfers the existing universal InjectiveAgreement
theorem and independent existential executability witness to this projection.
This is a run connection between **projected custom cores**, not a new proof
that official Tamarin operational rules execute identically.

Batch permutations preserve the existing `FormulaSemanticsV6.Interpret`, whose
events are observed by membership at a time index. `formula_batch_invariant`
proves this for its entire formula language, preserving indices and batch order.
No claim is made for arbitrary properties observing order inside a batch.

The existing V8 `ruleCertificateB` and `termCertificateB` predicates are unchanged.
Their emitters use `rule_certificate_of_parts` and `term_certificate_of_parts`,
equivalent proof routes using checked literal
characters, token identity and the same lexical/boundary checks. Profiling
identified repeated UTF-8 concatenation as a hotspot. This changes proof
construction cost, not the grammar, accepted candidates or timeout policy.
The first full regression exposed a two-key compatibility instance exceeding
that cap; an immutable same-input profile checks the term-proof optimization.
Its raw logs are retained separately from final frozen validation results.

## Qualification and remaining trust

The proposer and renderer issue no proof authority. Bundle reconstruction binds
actual input/model, all checker/formal sources, complete witness, emitted proof
and tool identity before/after execution. Required declarations must be present
in the kernel axiom audit. Only a normal owned real compilation can set
`complete_restricted_theory_proved` and `projected_rule_runs_proved`.
These flags do not change `accepted`, `protocol_security_proved` or blockers.
Unknown, timeout, cancellation, abnormal exit and doubles never qualify.

Still trusted: filesystem and UTF-8 input decoding, raw JSON/schema/static
requirement interpretation, Python name/number extraction and literal emission,
candidate/source reconstruction, Lean runtime/kernel and OS execution ownership.
The kernel checks represented literals, grammar derivations, scoped resolution,
local meanings, projected-core coverage and transferred formulas. It does not
prove that every Python-extracted identifier has the intended source meaning.

Still open: inclusion of the restricted grammar in the fixed official grammar
(`actual_surface_decode_sound.official`), official equational/DY adequacy,
official run coverage, restriction interpretation and formula satisfaction.
Existing local Eq-guard equivalence is not official restriction equivalence.
Real target Tamarin validation was not authorized or executed in this round.
Independent natural-language fidelity and user confirmation are absent.
`typed_signature_key_identity.concrete_refinement_unproved` remains blocking.

V11 subsequently proves an embedding into a manually transcribed fixed
reference grammar and signing/pairing algebra correspondence; see
[reference syntax and equations](reference-syntax-equations.md). This refines
the grammar obligation above without proving the official implementation or
closing operational/attacker/production obligations.

## Reproduction

Use the existing repository environment and local pinned Lean, with no model or
protocol prover call:

```powershell
.venv/Scripts/python.exe tools/testing/run_test_group.py core
.venv/Scripts/python.exe tools/testing/run_test_group.py api
.venv/Scripts/python.exe tools/testing/run_test_group.py search
```

The existing `tools/evaluation/check_source_proof_bundle.py` entry supports
`--require-full-theory` alongside authentication, input, surface and rule-core
requirements. Use the task's exact recorded `prepare_actual.py` command for
candidate reconstruction and all those requirements together. Tests of faulty
proposers require an actual Lean predicate error, not merely a failing process.
The task report contains exact paths, timings, tool identity and final status.

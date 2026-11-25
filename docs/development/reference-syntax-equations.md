# Fixed reference syntax and signing equations (V11)

V11 connects the **same represented complete text** certified by V10 to an
independently defined reference AST and grammar in `ReferenceSyntaxV11`.
`SigningReferenceV11` interprets its terms and relates the signing/pairing
equational presentation to the existing normalization. This is a scoped
mathematical result about a manually transcribed reference; it is not a proof
of the official Haskell parser, Maude, official runs, or full protocol safety.
Existing V10 run coverage, authentication and nonempty execution are reused.

## Fixed sources and grammar differences

The reference is Tamarin 1.12.0, commit
`82780bbaf3328a45f624ddb41e51bf75425f851c`. The files and provenance manifest
are retained under `formal/references/tamarin-1.12.0/`, with upstream GPLv3
LICENSE and copyright notices. This does not license the project's original
code. The previous fixed `Formula.hs` is byte-identical to this copy.
Every source file, the manifest and both new Lean modules enter checker identity.

| Reference production | Pinned source (lines) | Project relation and explicit boundary |
|---|---|---|
| Names and tokens | Parser/Token.hs 208–223, 385–397 | ASCII subset; `in`, `let`, `rule`, `diff` reserved. No comments, escapes, Unicode, indexed names or preprocessing in this certificate. |
| Terms and tuple nesting | Parser/Term.hs 72–145 | Correct arities; triples embed as right-nested pairs. No unregistered functions. |
| Facts and persistence | Parser/Fact.hs 39–69 | Ordinary names uppercase. Fr/In/Out canonical spelling, linear and arity one. Reject KU/KD/DED and normalized aliases; the official parser special-cases tags and can discard persistence flags. |
| Rule boundaries and lets | Parser/Rule.hs 110–156; grammar.ebnf 85–103 | Ordered binding list and complete premise/action/conclusion occurrences retained. Official substitution application and sort checking are not proved here. |
| Atomic formulas and binders | Parser/Formula.hs 43–77 | Parameters, time markers, binder order retained; quantification is an atomic production with full body. |
| Formula precedence | Parser/Formula.hs 79–106 | `not` consumes an atom; conjunction/disjunction associate left; implication right; iff has one optional right operand. The Haskell source resolves manual EBNF ambiguity. |
| Whole theory, restriction, lemma modes | grammar.ebnf 12–27, 105–133 | Same signing-only text, every declaration, explicit/default trace mode, quotes and end boundary. Reject all trailing content even where manual grammar permits arbitrary suffix text. |
| Signing and pairing functions/equations | Term/Builtin/Signature.hs; manual/src/004_cryptographic-messages.md 40–48, 134–151 | Public sign/2, verify/3, pk/1, true/0, pair/2, fst/1, snd/1; ordinary signing does not supply `getMessage`. |

For example V10 admits `not not T`; the pinned parser's `negation` production
consumes `fatom`, so this needs `not (not T)` in the reference fragment. V11
adds recursive side conditions rather than replacing protocol semantics or
silently rewriting text. Likewise `diff`, `!Fr(x)`, `!Out(x)`, `IN(x)` and
wrong-arity In/Out cannot receive this embedding certificate. Some are official
syntax errors; others are rejected because normalization would change the
project AST. Source inspection is not an executed parser differential.

The reference also checks **formula heads in context**: Token.hs 265–270,
585–594 spells `not` using `symbol_` without a name boundary, while T/F use
reserved-word boundaries. A leading `notable = x` can therefore be consumed
as negation followed by `able = x`; a T/F-named action can collide with Boolean
syntax. `atomHeadB` rejects these heads without banning `notable` on the right
of equality, in a fact argument or in a rule term. All/Ex were reviewed too;
they are not globally banned. The original public candidate satisfies the
new guard. This refines grammar admissibility, not the attacker or security goal.

## Exact new results

`ReferenceSyntaxV11.checked_reference` takes the existing V10 full-text chunk
certificate and executable `bridgeB = true`. It derives a parse of that exact
character stream into the independently defined reference theory. The proof
recurses over terms, facts, ordered bindings, rules, precedence-indexed formulas
and all declarations. Triples become nested binary reference terms; quantifier
lists become ordered nested binders. It does not assume the final parse as a
premise. Its character-token relation reuses the existing explicit V8 lexer;
correspondence of that lexer and the handwritten productions to upstream code
remains a reviewed transcription boundary, not an implementation theorem.

`SigningReferenceV11.interpretation_commutes` connects mapped reference terms
to encoded project terms, preserving variable sorts, public/fresh identity,
tuple nesting and constructor arguments. `Equation` is the congruence generated
by signature verification and the two pair projections, with no MAC congruence.
The shared ambient datatype retains MAC for compatibility; all claims about
the admitted algebra require **SigningOnly at both endpoints**. No claim is
made that every term of that ambient datatype is in the signing signature.

`normalization_derivable` proves reduction reliability for admitted terms;
`equality_iff` proves soundness and completeness of normal-form equality for
this reference presentation. `source_equality_iff` relates it to project
`EqualModulo`. `substitution_closed` and `substitution_bridge` require a
signing-only substitution and establish closure plus the mapping equation.
`surface_equality` applies these results to the actual parsed term language.
These reuse V4's normalizer and its already-proved correctness; that earlier
work is not a new V11 contribution. Verification succeeds precisely when the
normalized message and signing/public-key arguments match. No inability to
forge is assumed as a replacement for a derivation proof.

The signing-only valuation premise is a term-algebra boundary, **not a new
protocol attacker assumption**. The original custom execution core and its
attacker are unchanged. Proving that official attacker valuations are covered,
including substitution sorts and derivability, is a separate open obligation.

## Actual candidate and failure handling

`source_stateful_v6` prepares an explanatory `reference_connection` with no
authority. The closed instance contains mandatory `actualReferenceCheck`,
`actualReferenceSyntax`, `actualReferenceTermMeaning`,
`actualReferenceSigningEquality`, `actualReferenceSigningSubstitution`.
The term statements use `actualReferenceTerms` from the full actual rule list;
they apply to all such terms, not just a hand-selected verification example.
The full reference theory retains all actual formulas, connected by V10 to
the existing actual formula AST and custom-core theorems. Nonempty execution
remains separately required for the authentication demonstration.

`check_source_proof_bundle.py --require-reference-syntax` requires the entire
scope and all audited declarations. Only a fresh real Lean run can set
`reference_grammar_embedding_proved` / `signing_reference_algebra_proved`.
Saved flags, rehashed proposals, test doubles, missing declarations, changed
reference bytes or old candidate bindings cannot grant those results.
Timeout, cancellation and tool failure retain their existing separate states.
Without the new requirement option older scoped checks remain available;
unsupported reference scope never acquires the new result flags.

## Remaining trust and blockers

The raw filesystem/UTF-8 to Lean literal bridge, JSON parsing/static requirement
interpretation, name-number extraction, Python proposer/renderer, host identity
and tool adapter remain explicitly trusted where not covered by checked
propositions. The Python proposer is *not* trusted for new grammar conclusions:
the mandatory Lean check rejects a lying proposer. The translation of official
documents/code into our reference definitions remains unverified.

`actual_surface_decode_sound` advances only at the **manually formalized
reference** layer. `admitted_equational_semantics_adequate` advances only for
the specified signing/pairing algebra and carrier. Official parser/substitution
implementation, equality/DY adequacy, official run coverage, restriction and
formula satisfaction preservation remain open. Real Tamarin target validation,
independent natural-language fidelity and user confirmation are absent.
`typed_signature_key_identity.concrete_refinement_unproved` stays blocking.
No source/model/protocol change or production acceptance relaxation is made.

## Reproduction

Use the existing venv and local Lean, with no model or Tamarin protocol call:

```powershell
.venv/Scripts/python.exe tools/testing/run_test_group.py core
.venv/Scripts/python.exe tools/testing/run_test_group.py api
.venv/Scripts/python.exe tools/testing/run_test_group.py search
.venv/Scripts/python.exe tools/reproducibility/reproduce.py formal --lake D:\sylph-tr\tools\environment\lake-wsl.cmd --output <new-report-directory>
```

The task artifact supplies `prepare_actual.py` for the unchanged public request,
with authentication, input, full-theory and reference requirements enabled,
raw logs, exact tool identity and per-declaration audits. Historical results
only support their frozen source; consult the current receipt, not test counts
in older reports. No official parser differential or Tamarin protocol run was
performed as part of this work.

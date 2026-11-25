# Trusted Computing Base and Proof Boundary

## Trusted base

The machine-checked claims rely on:

1. the Lean 4.33.0 kernel and compiler toolchain selected by
   `lean-toolchain`;
2. the hardware, operating system, and process environment executing Lean;
3. Lean's standard logical foundations reported by `#print axioms`, principally
   `propext` and `Quot.sound` where finite equality and list machinery use them;
4. correct interpretation of the formal definitions as the paper's intended
   mathematical model.

No third-party Lean package is imported. No project-defined axiom or proof
placeholder is used. Some V6 run simulation, reflection and formula-transfer
results additionally use Lean's standard `Classical.choice`; the direct finite
checker results and the verification-origin additions have their own recorded
axiom sets. The per-declaration audit is authoritative; do not infer that all
modules share the smallest dependency set.

## Explicit theorem parameters are not hidden axioms

Several results are intentionally conditional:

- `IncrementalKernel` contains step-preservation and Finish assumptions;
- compiler trace equivalence assumes forward and reverse simulations;
- `BoundVerifier` contains a `sound` field connecting an external check to a
  security goal.

Lean verifies that the conclusions follow from these parameters. The artifact
does not claim that the current Python or Tamarin adapters already construct
all of them. They are interface proof obligations and are visible in theorem
types.

## Direct-construction trusted boundary

The strongest unconditional online-generation results operate over the direct
partial-Tamarin calculus in `TamarinConstruction.lean`:

- committed facts and binders are preserved by completion;
- sealed-rule binder and fact membership is frozen;
- the nine stable certificates are executable and sound;
- Boolean static and Finish checks reflect their logical predicates;
- required-action contract coverage is executable and reflected.
- the concrete direct boundary preserves the invariant across runs, and a
  successful generated Finish is statically good.
- concrete direct-trace dependency edges erase into the declared static attack
  graph, and conservative backwards slicing contains every ancestor represented
  by that fragment;
- earliest mapped rollback precedes every represented cause and suffix
  regeneration preserves the prefix before that boundary.

The external security conclusion in `ProtocolContract.lean` is conditional on
a concrete `BoundVerifier.sound` proof. Digest equality prevents evidence from
being replayed across different formal theory or contract inputs, but collision
resistance of a future concrete SHA-256 encoding and correctness of byte-level
serialization are not proved here.

## Out-of-scope implementation trust

Until refinement is completed, the following components are outside the proved
trusted path:

- Python state mutation and action authorization;
- Python term and `.spthy` rendering;
- JSON serialization between Python and Lean;
- subprocess invocation and parsing of Tamarin output;
- Python construction of attack edges and mapping to the generation ledger;
- the Tamarin prover implementation and its dependencies;
- language-model behavior and beam-search ranking.

These components may be tested by the larger project, but those tests are not a
substitute for the open refinement theorems.

## Threats to validity

The current SignedChallenge instance additionally composes
`AuthenticationOriginV6`, `ChallengeUniquenessV6` and
`AuthenticationFormulaV6` into a proof of its actual injective formula in the
defined execution core and transfers that property to the source core. These
results do not assume authentication, one session, a fixed schedule or unique
key registration. Their finite certificate predicates inspect the complete
actual rules and are sufficient conditions, not a complete protocol classifier.
Nonempty execution is checked by a separate closed operational witness.

`AuthenticationInputV6` proves ordered named/numeric field evaluation and tuple
agreement under a checked reference map. Python's extraction of that map and
those fields, the complete JSON translator and renderer remain trusted.
`GuardRestrictionV6` proves guarded-core execution iff guard-erased-core
execution with the defined Eq trace predicate. Neither connection proves the
official parser, equational theory, auxiliary-step coverage or formula domain.
See `docs/development/authentication-proof-closure.md` for exact open obligations.
The actual proof bundle is freshly reconstructed and kernel-checked; the saved
report, hash or scoped success flag is never a production acceptance credential.

Comparison correction additionally trusts Python's selection of the uniquely
declared source constraint and canonical JSON-to-byte encoding. The actual
before/after byte lists are consumed by a closed Lean proof, independent of the
proposal constructor. SourceComparisonV6 uses the existing source evaluator and
V4 equality relation; it does not prove the correctness of Python extraction,
natural-language interpretation or the official Tamarin parser. All actual
target bytes still pass the separate source-obligation/canonical checks and
full verification gates. A checked footprint is not an acceptance authority.

- **Model adequacy:** the finite term/fact fragment omits parts of Tamarin.
- **Certificate coverage:** soundness is proved, but semantic completeness is
  not claimed.
- **Integration drift:** application code can diverge from the formal model
  until a shared executable kernel or refinement layer is introduced.
- **External verifier trust:** final security inherits the soundness boundary of
  Tamarin and its adapter.
- **Hash interpretation:** the formal model uses abstract natural-number
  digests; concrete collision resistance is an engineering assumption.
- **Causal minimality:** the proved result is conservative dependency coverage,
  not a unique or counterfactually minimal actual-cause theorem.

These limitations are deliberate and are reflected in `CLAIMS.md`; none is
silently promoted to an unconditional theorem.

## Decoded source contract bridge (2026-10-28)

`SourceContractV7` proves independent named operation evaluation and a
bidirectional same-state/same-trace connection to `SourceStatefulV6`, conditional
on its executable complete-program certificate. The actual SignedChallenge
instance connects this bridge to the existing injective agreement and separate
nonempty execution witness. Shared primitives include the term algebra,
address-based local store, declaration resolution, execution admissibility,
state update and attacker steps. No new axiom or official Tamarin semantics is
introduced. See `docs/development/input-semantics-bridge.md` for exact scope.

Raw JSON parsing, Python schema/static requirement checks, named-view extraction,
address/signature selection and Lean literal rendering remain trusted. The
retained complete JSON declaration inventory is not itself a Lean theorem.
The actual-surface consumption certificate is Python engineering evidence;
all five official mathematical bridge obligations stay open. A successful real
Lean compilation of the scoped instance still does not grant strict acceptance.

## Raw rule grammar certificates (2026-10-28, V8)

`SurfaceSyntaxV8` proves that its executable raw-character/token certificate
entails an inductive restricted rule grammar, and that admitted constructor
tokens have the independently defined compositional meaning for every explicit
valuation. The actual exported instance covers all four SignedChallenge rules.
This is not merely equality with a Python parser, nor full official parsing.

The subsequent `RuleCoreV9` proves sequential local-binding evaluation and
complete ordered fact interpretation for the decoded V8 trees, for all core
valuations. Its checked component projection references the actual target used
by authentication; multiset correspondence preserves multiplicity and ordered
arguments, but is not itself a new run/official-formula theorem. Name-map
extraction, whole-text parsing and official let/sort semantics remain trusted or
open. See `docs/development/rule-core-connection.md` for exact premises.
Python UTF-8 decoding, source-span selection, the theory/formula inventory,
literal rendering and static interpretation remain trusted. Full official let
substitution, official variable resolution and inclusion into the pinned grammar
remain open; V9's decoded local interpretation has the narrower proof above.
`decide +kernel` checks proof terms in Lean; no `native_decide`, `#eval`
success or added reduction axiom is used to confer this qualification.
See `docs/development/input-surface-soundness.md`. These statements leave all
official bridge, target verification, fidelity and confirmation gates intact.

## Whole restricted text and projected-core runs (2026-10-29, V10)

`FullTheoryV10` now adds an independently defined full signing-theory grammar.
The certificate proves coverage of the represented complete text, in order,
including rules, restriction and all lemma formulas. Python span selection is
no longer a premise for that represented-text claim. `FormulaSyntaxV10` provides
explicit precedence and scoped resolution to the existing formula AST.
This is restricted project syntax, not proven inclusion in official syntax.

`RuleExecutionV10` proves component-equivalent custom cores simulate steps and
finite runs, preserving multiset multiplicity and event batches. The actual
projected rules are checked in both directions against `probeV4Target`; existing
authentication and existential execution statements transfer through these
relations. Formula transfer applies to `FormulaSemanticsV6`, proved invariant
under permutation inside a batch, not arbitrary order-sensitive observations.

Raw filesystem/UTF-8-to-literal identity, raw JSON and static requirement
interpretation, name-number extraction and source/tool identity enforcement
remain trusted. Literal conversion and all new grammar/run statements are
checked by the kernel, with no native reduction axiom. Official equational,
attacker, operational, restriction and formula bridges remain open. Neither
new report flag closes a production refinement blocker. See
`docs/development/full-surface-semantics.md` and the current task receipts.

V11 adds `ReferenceSyntaxV11`'s independent reference AST/productions and a
full-text embedding theorem under explicit executable side conditions.
`SigningReferenceV11` proves interpretation/substitution correspondence and
normalization equality iff reference signing/pairing congruence, restricted to
signing-only terms and valuations. Official source transcription and shared
character-lexer correspondence remain unverified; no official parser, DY/run,
restriction or formula implementation is certified. The original attacker is
unchanged. Reference source/manifest hashes enter candidate checker identity;
new scoped proof flags cannot discharge production blockers. See
`docs/development/reference-syntax-equations.md` for precise statements and TCB.

V12 adds an independent ground signing/pairing carrier, congruence and public-
function deduction system. Its embedding is exactly the ground signing-only
core subset; equality corresponds in both directions on that carrier. Deduction
is proved only reference-to-core, retaining the stronger original MAC-capable
core. The explicit MAC carrier counterexample is not a signing-goal conservativity
counterexample. Sort-checked substitution and complete actual rule occurrence
profiles are checked separately from public-name and binder identity.

`ReferenceExecutionV12` replaces input and guard premises with the new reference
relations but SHARES custom-core state matching, instantiation and fresh
allocation primitives. Every admitted step/run has identical core states and
event batches. The actual instance connects this to its existing authentication
formula and proves a separate four-step reference execution satisfying the
original executability formula. This is not an independent official MSR model.
Official KU/KD normalization, administrative steps/actions, state semantics,
restriction and formula satisfaction remain open. Source transcription, raw
JSON/static meaning, name extraction, literal/file binding and runtime identity
remain trusted. New coverage flags never close a production blocker; see
`docs/development/intruder-execution-bridge.md` for premises and fixed references.

`SourceRepairV13` proves local transcript checking/evaluation and adjacent
build/comparison composition using the existing V6 interpreter. Current bindings,
ordered fields and the non-aliasing condition are explicit; mismatched terms
disable the resulting guard. The actual exporter instantiates build semantics
from every actual source prefix and requires its binding/read/pack premises.
Python extraction, name encoding and literal emission remain trusted. These
results neither prove arbitrary repair-edit composition nor authorize proof
reuse, protocol redesign, official Tamarin adequacy or strict acceptance.

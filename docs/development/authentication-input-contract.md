# Named input fields and the V6 source interpreter

`AuthenticationInputV6` closes one limited connection: independently selected
named fields and their numeric references have the same ordered evaluation in
the existing `SourceAtomicV5` interpreter for every corresponding runtime local
environment. It also preserves tuple construction and prevents distinct
declaration names from aliasing a checked numeric reference.

This is a conversion property, not an authentication theorem. It does not prove
the JSON byte parser, natural-language fidelity, the complete environment or
operation translator, the target parser, or official Tamarin semantics.

## Independent inputs

`authentication_input_contract.prepare_contract(environment, plan, witness)`
reads named declarations and operation fields from the supplied frozen inputs.
It reads encoded references from the already exported **actual source programs**.
It never invokes a planner, compiler, lowerer, or the V6 exporter to manufacture
an expected source program. The repository's environment validator remains an
explicit Python dependency and trusted component.

It checks the following independently:

- Declared value, key, and state reference domains and collision freedom.
- Public atom identity, per-step actor, and public value interpretation.
- The key identity, owner, public/private distinction, and pairing carried by
  every source transaction, including registration.
- State owner, access list, persistence, arity, and ordered payload fields in
  every transaction.
- Source fresh creator/reference, state consumption mode, receive/send fields,
  transcript fields, comparisons, signing/verification references, and ordered
  event arguments and verification requirements.
- Declared transcript component order, so changing both a plan and its exported
  numeric fields cannot silently replace the environment declaration.

These Python declaration checks do not themselves become Lean proofs of key or
state behavior. Existing operational invariants and candidate checks remain
necessary. Unrepresented steps are explicitly listed in `unsupported_steps`;
they cannot be interpreted as covered by this certificate.

## Kernel-checked proposition

For a checked reference table `R`, original named list `F`, and actual encoded
list `N`, `checkB R F N = true` entails:

1. the names and numeric identities in `R` agree without collisions;
2. the named list resolves to exactly `N`, preserving order and multiplicity;
3. for arbitrary corresponding named/numeric locals, `namedRead named F` equals
   `SourceAtomicV5.readRefs numeric N`;
4. packing either result produces the same tuple.

`interpretNames R numeric` provides a concrete corresponding named environment
for every numeric local state. This relation is rebuilt from current locals;
shadowing or rebinding does not resurrect a prior value or a prior verification
record. The theorem does not use variable spelling as a session identity.

The public SignedChallenge currently has 24 such ordered-field clauses. This
number describes that fixed candidate, not universal protocol coverage.

## Trusted boundary and evidence

Python still reads the JSON, selects declarations, constructs the reference
table and clauses, and renders Lean syntax. Kernel compilation checks the
rendered closed premises and universal field-evaluation theorem, but it does not
prove that those rendered literals faithfully represent the original bytes.
The existing input/source hashes and independent bundle reconstruction bind
those operations operationally; they are not mathematical parsing proofs.

The certificate always has `proof_authority: none`,
`json_translation_soundness_proved: false`, `protocol_security_proved: false`,
and no discharged blockers. Neither it nor its saved hash is a production
acceptance credential. Full JSON/named-declaration soundness remains open.

## Validation

The unit module `tests/unit/test_authentication_input_contract.py` checks the
actual public elaboration/compiler path and paired mutations. Its real Lean
test checks the true instance and verifies that a false ordered-field premise
fails kernel compilation. This negative result is a false conversion
certificate, not a discovered protocol attack.

`AuthenticationInputV6Tests.lean` supplies 12 finite witnesses for ordering,
missing fields, identity collisions, rebinding, missing locals, and tuple
association. The generic theorems quantify over arbitrary runtime locals;
these witnesses are regression examples, not their proof.

## Subsequent executable contract bridge

The 24 ordered-field certificates remain intact. The next layer is documented
in [input-semantics-bridge.md](input-semantics-bridge.md): a complete decoded
executable operation/declaration representation has independent evaluation and
a checked bidirectional finite-run correspondence. It transfers the existing
authentication and nonempty execution results. Python extraction and static
requirement interpretation remain in the TCB; this is not raw JSON correctness.

# Paper A: Tamarin-to-Lean bridge integration report

Date: 2026-08-23  
Scope: raw `.spthy`, T7 semantic bindings, cross-rule freshness, T8 proof
evidence, certificate/gate integration

## Outcome

The Lean proof core is now connected to the raw-Tamarin engineering path by a
fail-closed translation validator.  Raw `.spthy` remains the protocol
specification language; the typed data is evidence that must deterministically
re-render to units in the exact source bytes, not a new candidate DSL.

The connected acceptance chain is:

1. bind the exact candidate source SHA-256;
2. require one typed translation witness for every raw Tamarin rule;
3. reject custom equations, includes, processes, and unsupported term
   constructors as `unknown`;
4. translate the supported rules into the same term/fact/rule representation
   used by the Lean reference semantics;
5. independently resolve identity, session, payload, and freshness paths from
   a received signature to the declared Commit arguments;
6. resolve a generator rule's linear `Fr(n)` premise to its emitted
   `FreshOrigin(n)` action;
7. validate the positive and freshness lemma AST shapes, including the shared
   value and strict `FreshOrigin(n)@j` before `Commit(...,n)@i` order;
8. bind each Tamarin proof record to candidate hash, lemma, quantifier, command,
   version, executable hash, full stdout/stderr, and evidence-record hash;
9. bind the result to the locally audited Lean `proof-manifest.json`; and
10. pass the raw source certificate through the existing fail-closed semantic
    adequacy gate.

Any missing evidence, unsupported syntax, hash mismatch, truncated output,
unknown/falsified/timeout verdict, wrong `Fr` source, slot redirection, or
property-shape drift prevents acceptance.

## Mathematical connection

The implementation maps to the Lean results as follows:

| Engineering evidence | Lean result | Remaining boundary |
|---|---|---|
| accepted rule-step replay | `perform_step_sound`, `replay_sound`, `replay_complete` | raw Tamarin semantics is translation-validated, not fully reimplemented |
| signed field equals Commit argument | `slot_bridge_check_sound`, `slot_bridge_execution_sound` | supported constructor paths only |
| `Fr(n)` equals emitted fresh-origin action | `fresh_generator_check_sound`, `fresh_generator_execution_sound` | global temporal connection uses Tamarin |
| four slots plus cross-rule origin | `cross_rule_semantic_bindings_check_sound` | exact candidate paths are independently checked |
| positive exists-trace proof | positive witness/vacuity obligations | Tamarin proof soundness remains in the TCB |
| all-traces freshness/agreement proof | `executable_certificate_sound` premise | unrestricted Tamarin is conditional, not claimed Lean-proved |
| finite witness universe | `bounded_universal_check_sound`, `complete_bounded_certificate_sound` | unconditional only for the declared alphabet and bound |

The earlier same-rule `Fr` example remains a valid small reference theorem but
is not used as the production freshness pattern.  Production uses a realistic
cross-rule chain: generator `Fr -> FreshOrigin`, receiver signed-field ->
Commit, and a verified all-traces lemma linking the two action events.

## Real Tamarin validation

The connected example is
`formal/semantic_adequacy/examples/connected_bridge.spthy`.  It was checked in
the configured Linux VM with:

- Tamarin 1.12.0;
- Maude 3.5.1;
- Tamarin Git revision
  `82780bbaf3328a45f624ddb41e51bf75425f851c`;
- executable SHA-256
  `9d3fcbaa65aeea244cff5b8074338d129427161cc8b02e5aee72d30ee072acc9`;
- `--quit-on-warning`; and
- per-lemma `--prove=<lemma>` replay.

Observed results:

| Lemma | Quantifier | Result | Steps |
|---|---|---:|---:|
| `exists_commit` | exists-trace | verified | 5 |
| `freshness_origin` | all-traces | verified | 5 |

All Tamarin well-formedness checks succeeded.  The real integration test then
fed the untruncated, source-bound transcripts into the formal bridge and the
semantic gate accepted the certificate.

The first real run was intentionally retained as an iteration lesson: Tamarin
rejected a version that used fresh-sort variables in receiver rules and
lemmas.  The corrected model uses `~N` only at `Fr` generation, an ordinary
message variable `N` at reception and in trace formulas, and action events for
the cross-rule relation.

## Tests

Deterministic bridge tests cover:

- exact source, four slots, `Fr`, proof evidence, and gate acceptance;
- model-side payload-to-session redirection;
- property-side temporal-order drift while retaining both action names;
- incorrect fresh-source fact;
- source or transcript tampering;
- a gold rule hidden in a comment next to a drifted real rule;
- custom equations returning `unknown`; and
- absent evidence failing closed.

The networked test `tests.test_real_verified_tamarin_bridge` is opt-in with
`RUN_REAL_TAMARIN_BRIDGE=1` and uses an isolated remote directory that is
removed after the run.

## Files

- `src/sylph_tr/adequacy/verified_bridge.py`: translation validator, formula
  checks, proof evidence binding, and Lean manifest binding;
- `src/sylph_tr/adequacy/source_certificate.py`: raw-source certificate
  integration;
- `src/sylph_tr/adequacy/gate.py`: raw `.spthy` gate path;
- `formal/semantic_adequacy/SemanticSlots.lean`: same-rule and cross-rule T7
  theorems;
- `formal/semantic_adequacy/examples/connected_bridge.spthy`: real checked
  model;
- `tests/test_verified_tamarin_bridge.py`: deterministic adversarial tests;
  and
- `tests/test_real_verified_tamarin_bridge.py`: real Tamarin transcript-to-gate
  integration test.

## Honest limitations

This connection does not turn unrestricted Tamarin into a Lean theorem.
Tamarin's all-traces result remains the explicit T8 premise.  Translation is
fail-closed and currently supports pairing, public keys, signatures, MAC,
symmetric/asymmetric encryption, hashing, atomic variables, and public names;
custom equations and unsupported destructors return `unknown`.

Formula validation currently recognizes the canonical positive-event form and
the canonical cross-rule freshness implication.  Logically equivalent but
syntactically different formulas are conservatively rejected rather than
silently trusted.  Natural-language-to-contract fidelity still requires the
candidate-blind dual-annotation and adjudication process.

## Connection artifact hashes

| Artifact | SHA-256 |
|---|---|
| `proof-manifest.json` | `BC9635F54C0EC3A30CF48ADD727F64CE18FCA7B253E4D299B0B7745B1205276E` |
| `SemanticSlots.lean` | `82D3EC025E10D9B76A85238D8AA2F032DF3F205E82451D625F05A0D7DC34541E` |
| `connected_bridge.spthy` | `40ECA6842E49E58A8130F4E17C919CF0F490D8D76B5AA680676DD31B2567C644` |
| `verified_bridge.py` | `3C176D09E0D2E3A3638F819CF18764A49FEAB5455CFA07DE25F23BDF21AE5DF8` |
| `source_certificate.py` | `2595B047B3D676ADA39F2DEF6C8EEB7FA59BBEB1B2BB32B2CAE7336C7012B1DA` |
| `gate.py` | `E182CBA69208077C01E0B1E3147E8A03BE786039815676A7853F310935DAF777` |
| `contracts.py` | `CCA1D50F8747235B7A61CF236DD4B0D261AA71135D1B63A6E8E847396D71338C` |
| `annotation.py` | `E907140E7E37211CB0431C012D3C4A572303AF20E68571766959975B2D91034C` |
| `formula_pattern.py` | `B4ABF32CFF04CA7BADAF952667411C5215CCF97BB23CEE90A11D99CCDE5466AF` |
| `firewall.py` | `659156975135FB51FD4F3F35768B6A4606D62F4AD22A81B5E9534162BBE35ACD` |
| `factorial.py` | `6F13E52B88628D3BFAC9B82539A62E6A538D41F63075299E948D378DB46D43E4` |
| deterministic bridge tests | `038E43571D0D632996FB93A4FE67A75A2BAEFB25D7B5CF0CEA35217D6E16CC8E` |
| firewall tests | `E8588EE7475232F4276D37B3E04188D0487F3E978B0F013620C0A9DF351BC07C` |
| real Tamarin bridge test | `A3B3C3D9CF4700513495D1445EEF9B6FA77C071AE6F3415E2F18752EB4CC66CD` |

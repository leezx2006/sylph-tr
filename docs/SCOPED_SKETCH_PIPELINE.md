# Scoped Protocol Sketch Pipeline

The canonical typed-DSL workflow now implements this fail-closed sequence:

```text
LLM ProtocolIntent + Protocol DSL sketch
  -> deterministic Protocol DSL validation
  -> scoped typed IR elaboration
  -> conservative rule-local derivability
  -> per-rule Tamarin prefix seals
  -> complete static Tamarin check
  -> per-property Tamarin proofs
```

The registered finite-hole sketch workflow enters the same sequence after its
host-owned sketch instantiation. The public LLM catalog contains 15 signed v2
families. The model may select a family and fill only the declared identifier
and public-role-variable holes; it cannot edit rules, terms, events, state, or
lemmas. Every public-role completion is a bijective alpha-renaming, checked by
an exact reverse round trip to the signed source model.

## Trust boundary

The LLM may propose only `ProtocolIntent`, a bounded Protocol DSL document, or
a hash-bound Protocol DSL patch. It cannot provide Tamarin source, rule AST,
property AST, source hashes, provenance certificates, or Seal results.

The deterministic elaborator emits `sylph-tr.scoped-protocol-ir/1.0`. Every
rule-local value has:

- a stable `term_ref` of the form `RuleName::symbol`;
- a semantic type;
- a role-local origin (`fresh`, `received`, `linear_state`,
  `persistent_fact`, `public`, `initial`, or `derived`);
- exact introduction paths and derivation dependencies;
- exact send, state, and event use paths;
- provenance edges from origins to references and references to uses.

Symbol spelling alone never establishes availability. Each transition is
analyzed with a fresh rule context. Values from earlier transitions survive
only through an explicit state premise; private and shared keys are available
only when the transition declares the corresponding `requires_knowledge`
premise.

## Conservative derivability

The local checker supports tuples, explicit state, fresh values, declared
keys, hashes, signatures, symmetric/public-key encryption, MACs, and DH
constructors. It intentionally rejects hidden pattern bindings beneath hashes,
MACs, DH shares, unknown destructors, or ciphertexts for which the rule has no
decryption key. False rejection is permitted at this layer; false acceptance
is not treated as proof.

Ordinary Tamarin `signing` is opaque to message recovery: receiving a signature
does not bind variables that occur only in its signed payload. Payload recovery
is enabled only by the distinct `revealing_signature` term, which selects the
`revealing-signing` builtin. The two modes are rejected if mixed in one theory.

For example, receiving a ciphertext that merely contains `sid` does not put
`sid` in the rule context. The accepted repair is to consume an earlier state
fact carrying `sid` or to provide an explicit legal decryption dependency.

## Rule Seal semantics

After local derivability passes, host-authored typed DSL rules are sealed using
theory prefixes:

```text
prefix 1 = declarations + rule 1
prefix 2 = declarations + rules 1..2
...
prefix n = declarations + rules 1..n
```

Each prefix is checked by the configured Tamarin executable with
`--quit-on-warning`. A rule is sealed only when Tamarin reports both syntax and
wellformedness success. The first rejected prefix terminates the stage and is
mapped back to its rule name, prefix hash, source artifact, and diagnostic.

A Seal establishes only syntax and wellformedness for that exact prefix. It
does not establish executability or a security property. Those claims are made
only by the final per-lemma proof stage.

Signed imported v2 models use the library certifier's full-theory-context Seal
mode: Tamarin checks the exact complete generated theory once, and every
segmented rule receives a checkpoint binding its specialized rule hash to that
same successful syntax/wellformedness result. This avoids artificial prefix
source-saturation blowups while still giving each rule an auditable Seal.

## Evidence

The workflow exposes and persists:

- `scoped_ir` and `scoped_ir_sha256`;
- `local_derivability` and its violations;
- `rule_seal_report`, per-prefix sources, Tamarin identity, diagnostics, and
  hash-bound checkpoints;
- the final `.spthy` model;
- complete static-check and per-property proof results.

The finite sketch server stores these under its canonical workflow directory.
The offline verifier writes equivalent evidence through:

```powershell
python tools/generation/verify_protocol_sketches.py signed_one_pass_authentication/v2 `
  --tamarin tools/environment/tamarin-wsl.cmd `
  --auto-sources --timeout 120 `
  --output artifacts/protocol-sketch-v2-instance-a

# A second, distinct alpha-renamed instance
python tools/generation/verify_protocol_sketches.py signed_one_pass_authentication/v2 `
  --instance-label B --auto-sources --timeout 120 `
  --output artifacts/protocol-sketch-v2-instance-b
```

## Authentication and primitive semantics

The Protocol DSL and standalone PropertyAST compilers share one backend-owned
event-relation formula constructor. Non-injective agreement requires a prior
matching witness. Injective agreement additionally excludes any distinct
trigger event with the same agreement key. The regression theory
`tests/fixtures/theory_regressions/injective_reuse_counterexample.spthy`
machine-checks the boundary: a reused Running event satisfies non-injective
agreement and falsifies injective agreement.

The one-message signed and symmetric delivery sketches are replayable, so their
safe default is non-injective agreement. An explicit injective completion is
still accepted structurally but must fail the final Tamarin proof unless the
protocol is extended with responder-side replay protection.

DH shares render the generator as the public constant `'g'`. Projection is
limited to an explicit binary tuple, is statically index/type checked, and
renders only to Tamarin's equation-backed `fst` or `snd`; arbitrary `projN`
symbols are not generated.

## Remaining formal boundary

The scoped IR checker is a conservative engineering gate, not a reimplementation
or formal model of all Tamarin equational theories. Exact derivation remains
owned by the real Tamarin Rule Seal. A future Python-to-Lean refinement may
prove invariants of the local abstract interpreter, but it must not replace the
Tamarin prefix evidence.

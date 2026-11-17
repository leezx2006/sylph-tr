# Experimental signature semantics

These modules are specifications and proofs for the ongoing signature/encryption
refactor, not a second generation pipeline. They are **not included in the
previous published formal manifest** and do not unlock certification.

`TotpWideTime.lean` is a separate, source-bound arithmetic projection for the
RFC 6238 wide-time duty. Its seven checked theorems do not establish Python
refinement, Tamarin trace integration, or full protocol conformance; see the
[wide-time report](../../docs/development/totp-wide-time-formal-20260924.md).

Latest addition: `SignatureBlock.lean` and its companion tests define and prove
operational correspondence for finite local constructor blocks with assignments,
guards, explicit key availability and observations. The target has checked
constructor destructors, not complete Tamarin semantics. This adds local block
state/observation results; the earlier list of protocol-level obligations below
still applies. See the [block stage report](../../docs/research/signature-block-semantics-20260904-zh.md)
for reproduction, all 12 theorem dependencies, 14 examples and the remaining
Python/Tamarin integration gap.

The development runner `tools/evaluation/run_lean_block_bridge.py` now extracts
source assignments and actual compiled let terms separately from saved pipeline
evidence, emits concrete block-equality/execution witnesses, and checks them in
an isolated Lean build. This covers selected local assignment segments only;
all other operations are inventoried as boundaries. See the [bridge report](../../docs/research/signature-lean-block-bridge-20260904-zh.md).
Passing extracted witnesses does not prove the Python extractor, boundary-state
composition, checked-destructor normalization, or full protocol refinement.

- `SignatureCryptoTerms.lean`: concrete ground messages, explicit owner/key
  identity, a constructor encoding, checked signature verification/decryption,
  and eight term-level theorems. `decode` is a meta-level parser; it grants no
  network knowledge and is not used by the knowledge relation.
- `SignatureKnowledge.lean`: finite straight-line recipes over an explicit
  ground-message/private-key snapshot; an executable conservative checker;
  a separately defined target derivability relation; proofs constructing target
  derivations for every checked output. A closure invariant additionally proves
  that an ordinary signature alone cannot reveal its secret atom.
- The companion `*Tests.lean` files check positive/negative examples, general theorem
  interfaces, and print dependencies of all public theorems.

`SignaturePairFields.lean` additionally composes checked decryption with binary
field recovery. Four theorems show matching recovery, rejection of a decrypted
signature as a pair, and exact matching cipher images for successful decryption
and field extraction. Its separate test file checks the public interfaces and
axiom dependencies. This still does not establish the Python-generated Eq
guard's full correspondence to Tamarin rewriting.

The syntax is a finite set of constructors, **not a finite bound on atoms,
message depth, or program length**. Programs are arbitrary finite lists.
The knowledge relation has no arbitrary atom-generation rule: a secret atom in
the non-recovery theorem is not a public constant. The initial snapshot and
available private keys are explicit premises, not claims of trusted reception.
It is a ground-message subset: private keys are not source message payloads.

Not proved here: Python execution correspondence; type/variable scope
preservation; role permissions or key-use policy; state/freshness/events;
interaction with arbitrary adversarial substitutions; complete Tamarin
equational/trace semantics; forward/backward protocol simulation; natural
language fidelity; computational or implementation security. The opacity
invariant deliberately treats encryption transparently and is not a ciphertext
secrecy proof. The checker is a specification, not yet the production checker.

## Reproduce with the existing local Lean installation

Run from the repository root in PowerShell. Create a fresh output directory;
do not import an old compiled module to validate changed source.

```powershell
$buildDir = New-Item -ItemType Directory -Path ('artifacts/knowledge-check-' + [guid]::NewGuid().ToString('N'))
$env:LEAN_PATH = $buildDir.FullName
$leanExe = 'D:/Lean4/lean/bin/lean.exe'
& $leanExe --version
& $leanExe -o "$buildDir/SignatureCryptoTerms.olean" formal/experimental/SignatureCryptoTerms.lean
if ($LASTEXITCODE -ne 0) { throw 'Term module failed' }
& $leanExe -o "$buildDir/SignatureKnowledge.olean" formal/experimental/SignatureKnowledge.lean
if ($LASTEXITCODE -ne 0) { throw 'Knowledge module failed' }
& $leanExe -o "$buildDir/SignaturePairFields.olean" formal/experimental/SignaturePairFields.lean
if ($LASTEXITCODE -ne 0) { throw 'Pair module failed' }
& $leanExe formal/experimental/SignatureCryptoTermsTests.lean
if ($LASTEXITCODE -ne 0) { throw 'Term examples/audit failed' }
& $leanExe formal/experimental/SignatureKnowledgeTests.lean
if ($LASTEXITCODE -ne 0) { throw 'Knowledge examples/audit failed' }
& $leanExe formal/experimental/SignaturePairFieldsTests.lean
if ($LASTEXITCODE -ne 0) { throw 'Pair examples/audit failed' }
```

Checked with Lean 4.33.0. Public theorem dependencies are either empty,
`propext`, or `propext` plus `Quot.sound`; no user axioms, `sorry`, `admit`, or
assumed compiler simulation. See the [stage report](../../docs/research/signature-key-identity-and-ground-terms-20260904-zh.md)
for evidence, versions and remaining obligations.
The subsequent [pair/Sigfox report](../../docs/research/signature-pair-fields-and-sigfox-20260904-zh.md)
records the new field-access implementation and development-model results.

## Explicit registration policies (experimental)

`KeyRegistration.lean` proves an executable finite registration-schedule checker
equivalent to a per-slot occurrence-uniqueness condition. A slot has a fixed
declared owner; empty traces remain allowed. This does not model key values,
arbitrary Tamarin events, knowledge, or full state transitions, and is not a
Python compiler refinement certificate.

```powershell
$registrationBuild = New-Item -ItemType Directory -Path ('artifacts/registration-check-' + [guid]::NewGuid().ToString('N'))
$env:LEAN_PATH = $registrationBuild.FullName
& 'D:/Lean4/lean/bin/lean.exe' -o "$registrationBuild/KeyRegistration.olean" formal/experimental/KeyRegistration.lean
if ($LASTEXITCODE -ne 0) { throw 'Registration module failed' }
& 'D:/Lean4/lean/bin/lean.exe' formal/experimental/KeyRegistrationTests.lean
if ($LASTEXITCODE -ne 0) { throw 'Registration examples/audit failed' }
```

The [registration stage report](../../docs/research/signature-key-initialization-20260904-zh.md)
records real Tamarin positive/negative controls, explicit modeling assumptions,
and the retained certification blocker.

## Observed event arguments (experimental)

`EventArgumentCorrespondence.lean` defines concrete finite observed traces and
proves that pointwise message encoding preserves and reflects noninjective
agreement over complete, correspondence-ordered field vectors. Its executable
counterexample distinguishes weak sender existence from actual field agreement.
It does not prove Python field-permutation correctness, event placement, or full
Tamarin rule/trace refinement. Certification remains blocked.

```powershell
$eventBuild = New-Item -ItemType Directory -Path ('artifacts/event-check-' + [guid]::NewGuid().ToString('N'))
$env:LEAN_PATH = $eventBuild.FullName
& 'D:/Lean4/lean/bin/lean.exe' -o "$eventBuild/SignatureCryptoTerms.olean" formal/experimental/SignatureCryptoTerms.lean
if ($LASTEXITCODE -ne 0) { throw 'Crypto terms failed' }
& 'D:/Lean4/lean/bin/lean.exe' -o "$eventBuild/EventArgumentCorrespondence.olean" formal/experimental/EventArgumentCorrespondence.lean
if ($LASTEXITCODE -ne 0) { throw 'Event correspondence failed' }
& 'D:/Lean4/lean/bin/lean.exe' formal/experimental/EventArgumentCorrespondenceTests.lean
if ($LASTEXITCODE -ne 0) { throw 'Event tests/audit failed' }
```

See the [event correspondence report](../../docs/research/signature-event-correspondence-20260904-zh.md)
for real positive/negative Tamarin controls and the remaining proof obligations.

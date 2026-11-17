# Paper B security endpoint v2

## Decision

V6 remains immutable historical evidence. V7 introduces a new endpoint and
must be evaluated from new provider calls. No V6 record may be relabeled as a
V7 success.

The V7 primary endpoint is:

```text
executability_proved
and security_goal_proved
and semantic_fidelity_passed
```

Missing, stale, malformed, or failed semantic-fidelity evidence fails closed.

## Strong event interface

Authentication is no longer `Commit/2 -> Running/2`. The endpoint binds:

```text
Running(responder, initiator, sid, transcript, session_key)
Commit(initiator, responder, sid, transcript, session_key)
```

The generated authentication lemma is injective, agrees on all five semantic
arguments, requires a strictly earlier `Running`, and uses `sid` as the unique
session key for injectivity.

Session-key secrecy is attached to:

```text
Secret(initiator, responder, sid, transcript, session_key)
```

Long-term compromise is actor-specific:

```text
RevealLTK(actor)
```

Ordinary secrecy permits a declared long-term compromise of either session
participant. Forward secrecy permits only a matching compromise strictly
before the `Secret` event; a post-session reveal is not an exception.

Executability requires a single trace containing all non-compromise protocol
milestones. `RevealLTK` is excluded from benign reachability.

## Prompt boundary

The provider sees the natural-language task and the public event interface. It
does not see the Property AST, rendered Tamarin lemmas, proof recipe, or
semantic-fidelity judgment. Prompts explicitly state that audit-event placement
does not substitute for modeled cryptographic checks.

## Semantic-fidelity evidence

The endpoint accepts an externally produced
`sylph-tr.semantic-fidelity-evidence/3.0` record bound to:

- exact candidate source SHA-256;
- exact security-contract SHA-256;
- the complete required check set;
- a named evaluator;
- the SHA-256 of the evaluator's complete report;
- an allowlisted Ed25519 evaluator public key;
- the canonical evidence digest.

Required checks cover role, peer, session, transcript, key, threat-model, and
cryptographic-validation binding. Authentication additionally requires event
issuance and injective-session checks; secrecy and forward secrecy add their
respective leak and compromise-timing checks.

The Ed25519 signature prevents the experiment runner from inventing or changing
judgments when it holds only the evaluator public key. Unknown evaluators,
missing trust stores, key-ID mismatches, invalid signatures, legacy unsigned
records, and stale candidate/contract bindings all fail closed. The signature
does not make a flawed evaluator sound; evaluator implementation and policy
remain explicit trusted components.

Generate a private evaluator key and a public trust store outside the artifact
directory:

```powershell
python tools/evaluation/semantic_fidelity_evidence.py generate-key `
  --evaluator independent-oracle/1 `
  --private-key D:\private\fidelity-ed25519.pem `
  --trust-store config\fidelity-trust-store.json
```

Only the trust store is configured on the API or experiment runner through
`SYLPH_TR_SEMANTIC_FIDELITY_TRUST_STORE`. The private key stays in the isolated
evaluator.

## Calibration

The frozen calibration suite contains positive and negative real-Tamarin cases
for injective authentication, session-key secrecy, and forward secrecy. In the
negative cases, executability remains proved while the intended security lemma
is falsified. Run:

```powershell
python tools/evaluation/calibrate_paper_b_v7_security_endpoint.py `
  --evaluator-private-key D:\private\fidelity-ed25519.pem `
  --semantic-fidelity-trust-store config\fidelity-trust-store.json
```

The generated report is stored under
`artifacts/paper-b-full/v7-security-endpoint/calibration/`.

## Remaining research obligation

V2 prevents a proof-only result from becoming a primary success without
candidate-bound fidelity evidence. The next research task is to implement and
validate the independent semantic-fidelity evaluator over real protocol tasks;
the six calibration fixtures validate the endpoint directions, not natural-
language equivalence or real-protocol coverage.

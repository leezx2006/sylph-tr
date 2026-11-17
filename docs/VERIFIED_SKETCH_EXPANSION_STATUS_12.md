# Verified Sketch Library Expansion: Audited 12-Family Checkpoint

Date: 2026-08-30 (Asia/Shanghai)

## Claim boundary

This is an intermediate checkpoint, not the requested 15-family release and
not the final paper experiment. A family is counted only when its signed
certificate passes the independent fail-closed audit. Candidate metadata,
structural admission, manual probes, timeouts, and unknown results are not
counted.

The current machine-checked status is:

- candidate families: 24;
- valid signed certificates: 12;
- public LLM catalog entries: 12;
- audit violations: 0;
- locked toolchain: Tamarin Prover 1.12.0 and Maude 3.2.1.

The 15-family threshold has not been reached. Therefore, the five-arm RAG /
Online / verifier-conditioned repair experiment has not been started.

## Newly certified in this expansion

| Family | Correct lemmas verified | Distinct mutations | Certificate SHA-256 |
|---|---:|---:|---|
| WireGuard / Noise IK | 4 | 2 | `602505e8393f7a1cf4edb0ab74bded2bbc4153b53febeb2b0190afb8cb182db6` |
| OAuth DPoP resource access | 3 | 2 | `c7b318365be63c3051d0b17897da34f026f93b697894d9703e992a1b858ee43d` |
| One-pass signed authentication | 3 | 2 | `19a6757dfcf9abdc0612701f5ae2bad2a98784f66e1e31260c7eee9f1cdec8b7` |
| TLS 1.3 certificate handshake (scoped) | 3 | 2 | `8d3cfe622632e57e0696891cb0e1d8d585b08c3c6b6cd64e00674fb336a7e91f` |
| MLS remove-and-rekey (scoped) | 3 | 2 | `3411e53bbe28ebcad569af932151ce3f13adaa743da82e16dddf6a59746a3a77` |

Each mutation has a typed location, a real Tamarin counterexample, an exact
local inverse patch replayed from the mutant, and full repair regression.
Repairs were not constructed by copying a reference correct model.

## Counterexample-driven theory corrections

Two initially plausible claims were rejected before certification:

1. A server-only TLS 1.3 handshake does not authenticate a client identity to
   the server. The rejected lemma was removed, and secrecy is now asserted only
   after the client validates CertificateVerify and Finished.
2. In the MLS abstraction, allowing the remaining and removed member roles to
   alias made post-removal compromise leak the remaining member's key. The
   state was refined to carry the exact per-group member-key provenance and to
   require distinct member identities.

These are model corrections, not hidden assumptions or relabeled successes.

## Reproducibility and governance correction

The global metadata builder previously rewrote certificate-bound per-family
metadata on a later rebuild. It now treats certified family inputs as immutable:
changes require an explicit materialize, certify, and audit transition. A full
metadata rebuild preserved the source-manifest SHA-256
`ae051b682c0a474bb03d4dc5b554458fc808df7d2ca2d928c2ef11a028715f9b`
and the post-rebuild audit still passed 12/12 with zero violations.

## Remaining work before the 15-family freeze

At least three more structurally distinct families are required. The next
high-value targets are 5G-AKA, WPA3-SAE, and Bluetooth Secure Connections.
They remain candidates because their upstream models require non-trivial
normalization, target-lemma completion, or both. None is counted at this
checkpoint.

Independent expert review of the literature-to-requirement mapping also
remains open. Tamarin proofs establish properties of fixed symbolic models and
threat models; they do not establish complete RFC fidelity, computational
security, or implementation security.

## Reproduction

```powershell
python tools/generation/build_verified_sketches_v2.py
python tools/generation/audit_verified_sketches_v2.py
python -m pytest tests/test_verified_sketches_v2.py tests/test_verified_sketches_v3.py tests/test_oauth_dpop_v3.py tests/test_repair_patch.py -q
```

Expected current results: audit `passed: true`, 12 valid certificates, 12 LLM
catalog entries, zero violations, and 17 passing targeted tests.

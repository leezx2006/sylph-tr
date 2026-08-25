# Paper A architecture smoke v1

Status: retrospective development evidence only.

## Real-Tamarin differential

- Fixed candidates: 10
- Structural observer supported: 7
- Tamarin wellformedness accepted: 8
- Pre-attestation structural over-acceptance: 1
- Tamarin-accepted coverage loss: 2
- Canonical `Supported_F`: 6
- Dangerous canonical false-supported: 0

The structural parser is not claimed sound. Production `Supported_F` additionally requires source-witness integrity and a source-bound passing real-Tamarin attestation.

## Controlled drift replay

- Families: 2
- Joint mutants passing their named internal Tamarin gate: 2/2
- Joint mutants rejected by adequacy evaluator: 2/2

These are frozen synthetic development mutations, not a natural prevalence estimate.

## Annotation boundary

Information-flow and hash-binding mechanisms were exercised. No synthetic response is reported as human agreement. Candidate blindness does not establish error independence.

Report SHA-256: `771cb123eef5cb735440fc18022a9c95b9458058cccc3e6fd3370499852b2c1f`

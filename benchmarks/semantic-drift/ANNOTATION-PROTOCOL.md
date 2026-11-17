# Candidate-blind contract annotation protocol

Annotators receive only a packet containing the source requirement, protocol
identifier and family, split label, frozen family template, obligation ontology,
and hashes. They must not receive or inspect any generated DSL, Tamarin model,
generated property, verifier log, mutation, candidate output, generator context,
or the other annotator's response until adjudication has been locked.

For each of `T+`, `T-`, `B`, and `X`, record either `covered` or
`not_applicable` with a requirement-grounded rationale. A missing component is
not interpreted as not applicable. Every obligation must carry its component
label and use an evaluator kind permitted by the protocol-family template.

For every security-relevant noun or relation in the requirement, record the
smallest checkable obligation that preserves it. In particular, check:

- roles and peer direction;
- freshness, session, transcript, payload, and key bindings;
- cryptographic validation required before acceptance;
- authentication strength and replay/injectivity requirements;
- secrecy targets and attacker knowledge;
- permitted compromise identity, key, scope, and timing;
- linear versus reusable state;
- a complete honest trace reaching every security trigger.

Use `rationale` and `requirement_span` only as evidence. They are excluded from
exact semantic-obligation agreement. Do not coordinate with the other
annotator. The adjudicator sees both locked submissions and the source
requirement, but still no candidate.

Create packets:

```powershell
.\.venv-vector\Scripts\python.exe tools/research/annotation_workflow.py packet `
  --requirements requirements.json --output-dir blind-packets
```

Lock one independent submission:

```powershell
.\.venv-vector\Scripts\python.exe tools/research/annotation_workflow.py submit `
  --packet blind-packets/case-001.packet.json `
  --annotator-code ann-a --obligations ann-a-obligations.json `
  --attest-candidate-blind --attest-no-generator-context `
  --attest-no-other-annotation --attest-no-coordination `
  --component-dispositions ann-a-components.json `
  --output locked/case-001.ann-a.json
```

Adjudicate the two locked drafts:

```powershell
.\.venv-vector\Scripts\python.exe tools/research/annotation_workflow.py adjudicate `
  --packet blind-packets/case-001.packet.json `
  --left locked/case-001.ann-a.json --right locked/case-001.ann-b.json `
  --resolved-obligations resolved.json --rationale-file rationale.txt `
  --adjudicator-code ann-c --attest-candidate-blind `
  --output contracts/case-001.contract.json
```

The tool fails closed on candidate-bearing packets, positive candidate-access
attestations, modified hashes, reused annotator identities, or invalid
obligations. Only the resulting `dual_annotator_adjudicated` contract is
eligible for confirmatory analysis.

Candidate blindness is an auditable information-flow property, not a guarantee
of error independence. Two annotators can share the same protocol misconception.
Exact-obligation Jaccard/F1 and component-disposition agreement measure
reproducibility only; adjudication and external-validity analysis remain
necessary.

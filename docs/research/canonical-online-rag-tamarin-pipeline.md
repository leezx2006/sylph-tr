# Canonical Online + RAG + Tamarin pipeline

`sylph_tr.benchmark.canonical_pipeline.run_canonical_pipeline` is the single
success-classification entry point for the proposed direct method.

Its fixed stages are:

1. typed action generation through the proof-backed direct boundary;
2. verifier-conditioned retrieval before every model proposal;
3. backend-owned canonical `.spthy` rendering;
4. full static Tamarin checking;
5. backend-owned executability and security lemmas;
6. verification of independently signed semantic-fidelity evidence.

The only success predicate is:

```text
generation_completed
and tamarin_static_passed
and executability_proved
and security_goal_proved
and semantic_fidelity_passed
```

The Direct API, UI, and Paper-B online matrix use this entry point. A Direct
workflow whose Tamarin proofs pass but whose signed fidelity evidence is not yet
available terminates as `awaiting_fidelity`, not `succeeded`. Evidence can be
submitted at:

```text
POST /api/direct-generation-workflows/<id>/semantic-fidelity
```

Formal benchmark retrieval must construct `RetrievalScope` with
`benchmark_isolation_required=true`, a non-empty evaluation case ID, and exact
excluded reference/source hashes. Missing isolation data raises before any model
call.

## AutoSM boundary

The current direct action calculus does not cover the full Sapic+/Tamarin
language and official property interfaces present in all AutoSM tasks. The old
AutoSM scripts still implement a legacy complete-source comparison and must not
be reported as results of this canonical pipeline. Migrating them requires an
expanded typed protocol AST plus a lowering for the hidden official property
AST. Until that adapter exists, claiming UI/Paper-B canonical results as an
AutoSM canonical comparison is prohibited.

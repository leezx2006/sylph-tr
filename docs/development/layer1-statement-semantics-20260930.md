# First-layer statement semantic checks

Implemented on 2026-09-30. This is a read-only diagnostic component for English source inputs. It does not replace schema validation, structural consistency checks, independent source review, or security verification.

## Entry points

- Library: `src/sylph_tr/requirements/statement_semantics.py`, function `check_statement_semantics`.
- Offline runner: `tools/evaluation/verify_layer1_semantics.py`.
- Candidate GET responses now include `statement_semantic_preview` when an editable candidate exists. The backend process must reload to use the new code. No frontend display was added.

Example from the repository root:

```powershell
python tools/evaluation/verify_layer1_semantics.py --source source.txt --candidate candidate.json --output new-report.json
```

`--source` accepts exact UTF-8 English text, or a `.json` source-version manifest. Alternatively, use `--case-file` with a JSON object containing `source_text` and `candidate`. Add `--contract` to compare pinned expected values. Existing output files are never overwritten.

Exit 0 means no diagnostic or uncovered source segment was found; it does **not** mean semantic approval. Exit 1 means review is needed. Exit 2 means invalid input, stale binding, or an output/file error. Historical candidates remain readable; unsupported source input produces a preview error rather than changing the stored record.

## What the report checks

The statement ledger records source positions, mapped facts, logic groups, uncovered source segments, and review dimensions. English condition, quantifier/scope, and modality markers trigger review prompts; they do not prove an omission.

Source-local heuristics flag suspicious object kinds, algorithms declared as roles, unsupported claims that a knower list is complete, and checks consuming a different message. These are pending-review suspicions, not confirmed errors.

Optional contracts compare object kinds, exact field values, or message/check input bindings. Free-text comparison is literal equality, not paraphrase entailment. A caller must establish whether an expected value faithfully reflects the source; the checker does not certify the contract itself.

## Contract and evidence binding

Contracts use schema `sylph-tr.statement-semantic-contract/1.0` and checker version `sylph-tr.statement-semantics/1.0`. Exact top-level keys are `schema_version`, `checker_version`, `source_sha256`, `source_version_sha256`, `candidate_sha256`, `rules`, and `contract_sha256`. The last field is the canonical hash of the other fields. Each rule contains `id`, `statement_id`, `source_segment_ids`, `kind`, `target`, `expected`, and `reason`.

Rules must refer to the statement's own source citations and relevant mapped targets. Changed source, candidate, checker version, or contract digest rejects the old contract. Reports bind these versions and their own contents; validation recomputes the report rather than trusting its hash alone. See `artifacts/layer1-statement-semantics-20260930/wrong-primitive-contract.json` for a runnable example.

Every statement remains `unassessed`. The report never grants repair paths, handoff approval, semantic fidelity, or security verification. It makes no model or prover calls. Existing repair and review gates are unchanged.

## Verification

- New unit, CLI, and runtime tests: 44 passed.
- Related repair, source review, and handoff unit regressions: 93 passed.
- Saved-response, repair runtime, first-call failure, async submission, and English-source runtime regressions: 23 passed.
- Frozen TOTP, DPoP, and Sigfox candidates produced reports with respectively 33, 72, and 3 diagnostics. These counts include review dimensions and coverage warnings, and are **not confirmed error counts or accuracy measurements**.
- A synthetic signature-to-hash mutation produced an exact field mismatch against a pinned signature expectation. This is a comparator control, not a real model extraction or independently reviewed benchmark.

Evidence is in `artifacts/layer1-statement-semantics-20260930/`, including failed-first test records, passing JUnit records, frozen reports, and the synthetic control. No paid model calls were made. No RAG, LoRA, or second-layer policy was changed.

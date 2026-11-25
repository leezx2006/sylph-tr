OpenID4VCI IAE presentation prototype:20 NEW exploratory SFT examples, first merged as v21 total7337. Subsequent checkpoints may add partner data. MIT upstream model/license is pinned by source-reference.json. See source-plan-mapping.json for preserved source semantics, explicit authored variations and abstraction gaps; there is no original full-protocol qualification.

The private direct-signature-key-binding/1.0 capability authorizes a proof key only after a real local issuer signature covers that exact current key. Distinct key observations additionally require explicit source/runtime equality. It does not replace the key with a hash, a static Wallet public key pin, a global identity witness or DH authority. Old hash-binding and CSR SignatureCheck meanings remain unchanged. Original parent545 actually rejects the new source fields.

Actual validations:20 v3/action-schema/type compiles;20 full independent source-target rule/local-term/all2goal/5step-formula comparisons;14 actual capability misuse rejections;200 wrong .spthy files rejected with5 generator entrypoints disabled.29 legacy representative targets actually recompiled byte-identically on the new source, not the whole7317.

Actual host RAG14normal/4controlled redundancy/2controlled empty, Qwen2.5-Coder-7B-Instruct tokenizer; max total14344. Input contains only two plans and host RAG; assistant contains complete code.20-row exact source restore+recompile+RAG/token rebuild ran in a separate process and reproduced train bytes exactly. Original data cases and separate reproduction logs are preserved.

Use dataset-20/train.jsonl for exploratory assistant-only SFT. All variants share inspected development ancestry. Validation/test/formal sets remain empty; strict0; human_reviewed=false. Original access-token/issuance endpoint, randomized response encryption, dynamic principal setup, OnlyOnceV/full source correspondence and original key-continuity formulas remain pending. Tamarin/Lean and native full execution/security results are not_checked.

Rebuild data in the repository from pinned parents:
 .venv\Scripts\python.exe -X utf8 artifacts/rag-codegen-openid-direct-key-20261021-v1/build_dataset.py --output fresh-dataset-20
Restore source without overwriting an existing folder:
 .venv\Scripts\python.exe -X utf8 artifacts/rag-codegen-openid-direct-key-20261021-v1/wire_private.py --output fresh-runtime
A full20-row actual reproduction has already been saved in reproduction-receipt.json. Existing folders are never overwritten. The source helper maps are provenance evidence, not a public application source adoption.

Evaluation entry prepares40 paired development prompts with/without RAG and evaluates supplied outputs by independent correspondence, goal coverage and guarded actual executability evidence. It never invokes a model. The2 compiler-reference rows actually evaluated have complete code/plan/goals pass, execution unknown; these are not model results.

This delta ZIP includes data, runtime and checks but references repository parents for original sources and shared parser/normalizer/helpers. No model weights or training run.

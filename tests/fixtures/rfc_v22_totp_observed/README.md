# Frozen TOTP extraction 2.2 observation

This directory holds byte-for-byte copies of the public request, output schema, source catalog, host report, observed draft, and untrusted provider response from `artifacts/layer1-handoff-20260924/rfc-v22-totp-observed1`. The source-verification report and v7 task checklist are the same frozen inputs used by the 2.1 observation. No API credential is included. `source-bridge-v1.json` is a separate read-only report reproducible with `tools/evaluation/compare_rfc_v22_totp_observed_source_obligations.py`.

The host report records one model call, an unconfirmed draft with structural conflicts, no second-layer or prover call, and `correct_layer1_label_issued=false`. The location bridge finds source positions for all 12 old obligations but also shows unmapped sentence-level statements inside two broad old obligations. Neither report is an approved protocol interpretation or training label. The original experiment directory remains separate.

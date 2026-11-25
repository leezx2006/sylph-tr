# Imported V7 QLoRA evidence

This directory records the separately published 2026-10-12 experiment, released
on 2026-10-15. Original files under `evidence/` retain their exact bytes and
hashes. `PROVENANCE.json` and `configs/training/v7-release.json` bind them to the
Release archive, not to a new execution on the current checkout.

The six synthetic, related-family cases are development evidence after release
and inspection. They are not a new independent held-out benchmark. Data,
reference outputs and Adapter weights remain in the explicitly imported local
artifact tree and are never loaded into RAG or candidate prompts.

Recompute aggregate counts with `python tools/training/manage_v7_release.py results`.
All six final successes used the compiler fallback. The original tuned pass also
had incomplete executability coverage. Neither can be advertised as 100% LoRA
success or complete natural-language semantic correctness.

See [integration and reproduction](../../docs/development/lora-v7-integration.md)
for artifact validation, current candidate checks, resources and open obligations.

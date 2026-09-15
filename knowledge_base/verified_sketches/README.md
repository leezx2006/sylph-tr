# Verified protocol-sketch library

This directory deliberately separates two kinds of knowledge:

- `manifest.json` / executable sketches: finite host-owned skeletons. An LLM may
  select one and fill declared holes, but the resulting instance has no proof
  authority until the canonical workflow recompiles it and runs real Tamarin.
- `patterns.json`: provenance-backed design evidence for retrieval and selection.
  A pattern is not executable proof evidence and cannot satisfy an evaluation
  endpoint.

Build the generated catalog with:

```powershell
python tools/generation/build_verified_sketch_library.py
```

Reference-instance certification is fail-closed. Refresh it from real Tamarin
reports with one or more `--validation-report <report.json>` arguments. A
reference certificate only makes a skeleton eligible for LLM selection; it does
not certify a newly filled completion.

The provider-neutral interface is implemented in
`src/sylph_tr/generation/protocol_sketch_library.py`. The Codex 5.6-sol adapter
is `tools/generation/select_protocol_sketch_with_llm.py`. Benchmark runs must
pass excluded sketch IDs and excluded source IDs; the host removes those items
from the prompt and rejects them again after model output.

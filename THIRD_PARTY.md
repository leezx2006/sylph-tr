# Third-party provenance

The existing source registry is [knowledge_base/source_registry.json](knowledge_base/source_registry.json).
It records upstream locations, revisions and reported licenses, including
GPL-3.0, MIT, MPL-2.0, CC-BY and CC-BY-NC-SA materials. These records are
provenance, not a new blanket license or a completed legal review.

The separately released V7 experiment uses Qwen2.5-Coder-7B-Instruct. Its original
base-model LICENSE and metadata are preserved during explicit artifact import;
base weights are not included. `benchmarks/lora-v7/PROVENANCE.json` records the
Release asset and copied evidence identities. This import grants no new license
to original project code or third-party training materials and does not certify
all dataset rights. Historical training inputs stay in the local artifact tree.

| Material | Existing provenance / reproduction contract |
| --- | --- |
| Canonical RAG snapshot | `knowledge_base/distribution-manifest.json`, `active/manifest.json`, source registry and per-record provenance |
| Governance databases | `knowledge_base/governance/manifest.json`, `model_level_manifest.json`, `cross_protocol_graph_manifest.json`; original LFS data preserved |
| Certified sketches | `knowledge_base/verified_sketches-v2/families/*/UPSTREAM_LICENSE.txt` and source/certificate manifests; preserve exact bytes |
| CrypFormBench acquisition | `benchmark/SNAPSHOT.sha256` and existing pinned fetch script; downloaded upstream tree is excluded |
| Nine Phase 2 public test references | Exact files under `knowledge_base/sources/sylph-tr-phase2-models/` selected by the frozen `benchmarks/effectiveness/verifier-search-repair-v1.json`; the existing source registry records MIT for these independently authored abstractions |
| Embedding model | Distribution manifest fixes source, pooling, dimension and ONNX hash; model files are excluded from Git |
| Python/frontend dependencies | `pyproject.toml`, `constraints/`, frontend package manifest and pnpm lockfile; install from their upstream distributions |
| V8 LoRA adapter and its base | Step 450 is distributed as an adapter. The base and tokenizer are obtained separately from Qwen. See [V8 manifests and setup](deploy/v8/README.md) and the [upstream Apache-2.0 license](deploy/v8/QWEN-LICENSE.txt). |

The original code's lack of an open-source grant does not override any upstream
license. Before distributing mixed derived datasets, the owner must determine
the applicable upstream notices and redistribution terms. This preparation
preserves existing licensed material and does not assert that every data source
has completed that review. It does not relicense or regenerate frozen datasets.
The nine Phase 2 references are preserved byte-for-byte with their existing
provenance; they are not official implementations of the named standards. Their
existing recorded license is not changed by the owner's current decision about
the rest of the repository. They are public historical test inputs, not new
held-out evidence or newly approved retrieval material.

Already versioned legacy benchmark `oracle.yaml` and `hidden_*.spthy.inc`
files are public development/evaluation fixtures, not unseen held-out evidence.
They must remain excluded from generation and retrieval contexts. New private
blind-oracle files and reviewer keys are excluded from release exports.

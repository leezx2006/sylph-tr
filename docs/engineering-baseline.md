# Stable engineering baseline

This repository has explicit dependency and test boundaries. Run all commands
from the repository root unless a command changes directory.

## Core and verifier-guided search

```bash
python -m venv .venv
python -m pip install -c constraints/core.txt -e .
python tools/testing/run_test_group.py check
python tools/testing/run_test_group.py core
python tools/testing/run_test_group.py search
```

These groups do not load a neural embedding model and do not require a real
`tamarin-prover`. Search tests use deterministic fake proposers and fake
verifier reports; they prove search control-flow and fail-closed behavior, not
the validity of a Tamarin model.

## Vector and RAG

Use a separate environment so native FAISS and ONNX allocations cannot leak
into core or API processes.

```bash
python -m venv .venv-vector
python -m pip install -c constraints/core.txt -c constraints/vector.txt -e ".[vector]"
python tools/testing/run_test_group.py vector
```

`constraints/core.txt` and `constraints/vector.txt` also lock the tested
transitive dependency graph; CI uses these exact files. The vector extra pins
FAISS, FastEmbed, NumPy, and ONNX Runtime. The neural
encoder explicitly registers mean pooling; it does not rely on FastEmbed's
changing default for the upstream model name. Vector test modules run in
separate child processes and propagate every failure.

The canonical active JSONL/SQLite snapshot is stored through Git LFS because
the current acquisition scripts do not yet reconstruct every curated source
family. Derived semantic, property-template, and FAISS indexes are not versioned:
CI rebuilds them from hash-bound inputs. The embedding model is downloaded into
an external cache and its ONNX SHA-256 is checked. Run the same preflight locally:

```bash
python tools/reproducibility/verify_distribution.py --require-model \
  --model-cache /path/to/fastembed-cache
```

The preflight rejects LFS pointers, wrong sizes, wrong hashes, machine-absolute
manifest paths, and a mismatched model. Cache hits never replace these checks.
FAISS reductions can differ by a few floating-point bits across CPU/thread
layouts, so byte-identical derived files are not the portability criterion.
The build contract instead fixes every input hash, model hash, runtime version,
pooling mode and dimension, records each output hash, and checks a single-thread
probe vector exactly. Logical metadata rows and retrieval behavior are tested.

## File ownership and benchmark materialization

```bash
python tools/reproducibility/audit_file_ownership.py \
  --output artifacts/file-ownership-audit.json
python tools/crypformbench/fetch_snapshot.py
python tools/evaluation/verify_fixed_effectiveness.py
```

`knowledge_base/distribution-manifest.json` is the machine-readable ownership
contract. Source acquisition worktrees, model caches, raw verifier logs and run
artifacts are local-only. The 266 MiB CrypFormBench checkout is reconstructed
from its pinned commit archive, checked against `benchmark/SNAPSHOT.sha256`, and
never used as RAG context.

The fixed effectiveness manifest is
`benchmarks/effectiveness/fixed-evaluation.json`. It locks the 51 paired Hybrid
RAG samples plus the historical five two-stage and three VOST samples. Historical
evidence is not evidence that the current code was rerun. The authorized
five-case DeepSeek/Tamarin 1.12.0 experiment executed on 2026-08-13 is stored in
`benchmarks/effectiveness/real-results-20260813.json`, with compact raw evidence
under `benchmarks/effectiveness/real-evidence-20260813`. It produced no strict
success in any condition; a failed experiment is preserved as a failed result.

The old 51-pair script did not provide a true closed-book control: both arms
already received the server's default Hybrid context, while the named RAG arm
received three additional chunks. Keep it as a historical augmentation
comparison, not as an absolute RAG effect estimate. Current A/B runs bind
`retrieval_mode=closed_book` and `retrieval_mode=hybrid` explicitly.

To rerun the unchanged five cases, use a backend connected to real Tamarin and
an explicitly authorized model account:

```bash
python tools/generation/evaluate_current_small.py \
  --reasoning-mode two_stage \
  --retrieval-mode hybrid \
  --output artifacts/effectiveness/two-stage
python tools/generation/evaluate_current_small.py \
  --reasoning-mode verifier_guided_search \
  --retrieval-mode hybrid \
  --beam-width 4 --candidates-per-node 4 --max-depth 6 \
  --max-model-calls 40 --max-tamarin-calls 30 \
  --max-wall-seconds 600 --per-tamarin-timeout 60 \
  --output artifacts/effectiveness/verifier-guided
```

The conservative ceiling is 230 DeepSeek requests (up to 30 for five
two-stage roots and 200 inside five searches), 1.84 million output tokens,
160 Tamarin calls, and roughly 50--100 wall-clock minutes before parallelism
or early stopping. For a true RAG control, repeat the two-stage command with
`--retrieval-mode closed_book`. These ceilings are not authorization to run a
new experiment.

## API and workflow integration

```bash
python -m pip install -c constraints/core.txt -e .
python tools/testing/run_test_group.py api
```

The API tests use real HTTP and LangGraph workflow code while RAG responses,
Tamarin calls, and patch proposals are deterministic fakes. Persisted RAG
artifacts and the real six-channel retriever are covered by the vector group.
The verifier-guided API cases assert budget propagation, failure-code-guided constrained repair
search, auditable DAG output, and that timeout/unverified results never become
verified results.

## Real Tamarin integration

Set `TAMARIN_PROVER` to an actual executable, then run:

```bash
tamarin-prover --version
python -m pip install -c constraints/core.txt -e .
python tools/testing/run_test_group.py real-tamarin
```

Without that executable, `tests.test_real_tamarin` is an integration skip. No
fake-verifier result should be described as real Tamarin verification. CI only
enables this job through an explicit manual input on a self-hosted runner
labeled `tamarin`, and prints the tool version before tests.

## Web

```bash
cd apps/benchmark-web
pnpm install --frozen-lockfile
pnpm run build
pnpm run test:rendered
```

The package manager and version are declared in `package.json`. Scripts do not
shell out to npm.

## Final local checks

```bash
python -m compileall -q src tests tools/testing
python tools/crypformbench/fetch_snapshot.py --verify-only
python tools/evaluation/verify_fixed_effectiveness.py
sylph-tr benchmark validate benchmarks/sylph_tr_legacy/cases
git diff --check
```

CI executes the same test-group runner. Its pip and pnpm caches only cache
downloaded packages; generated test results and verifier certificates are not
restored from CI caches.

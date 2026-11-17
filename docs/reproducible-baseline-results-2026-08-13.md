# Reproducible baseline and fixed-sample effectiveness results

Date: 2026-08-13 (Asia/Shanghai)

## Status

The local release candidate is reproducible from its declared inputs and passes
all free test layers. It is not yet obtainable from a literal Git clone because
the release files are still untracked in the user's worktree and the five LFS
objects have not been added or published. Creating a repository commit or
publishing LFS objects was explicitly outside this task's authorization.

After the free baseline was fixed, the user authorized a paid effect experiment.
The fixed five cases were run against DeepSeek and a VM-hosted real
`tamarin-prover` 1.12.0. The Windows host itself still has no local Tamarin.

## Clean release-candidate verification

A 574-file, 504,081,177-byte release candidate was exported from tracked files
plus audit-approved ordinary-Git/LFS worktree files. Deleted legacy paths and all
of the following were absent: `.env`, acquisition sources, model cache, derived
FAISS/SQLite indexes, benchmark checkout, and run artifacts.

In that isolated directory:

- core dependencies installed from `constraints/core.txt`; `pip check` passed;
- the pinned CrypFormBench archive produced 511 hash-verified files;
- Python compileall passed;
- core: 102/102 passed before the final CI-contract test was added;
- verifier-guided search: 16/16 passed;
- API/LangGraph: 18/18 passed with deterministic fake model/verifier components;
- the 240 MiB ONNX model was downloaded to a new external cache and its SHA-256
  was verified as `634d0f66c29dc934c8fa72b8a4fe91dd4d420a22f1d82a241058d4316e659a99`;
- property-template index rebuilt with 10 templates;
- semantic index rebuilt with 1,675 documents;
- neural vector index rebuilt from zero in 755.351 seconds: 26,938 vectors,
  384 dimensions, 19,003 trusted and 7,935 restricted records;
- vector/RAG: 31/31 passed before two final vector-build contract tests were
  added; those two tests subsequently passed in the primary isolated vector
  environment, giving the final 33-test layer;
- Web installed with the frozen pnpm lock and built under official Node
  22.22.0; rendered HTML tests passed 2/2.

The clean neural build recorded:

- `vectors.faiss`: `17ad419ab433d6e3e7eede7881a0d75a1f4e037d6832b54cc010ebb0c4e83ccb`;
- `metadata.sqlite3`: `e0e0cb844526abd9d49f011805c7ab9676ad191581e11b4ce8bf8e81b1ff6948`.

These byte hashes differ from an older Windows build because parallel ONNX/CPU
floating-point reduction is not byte portable. All 26,938 metadata rows were
identical; paired vectors had minimum cosine similarity 0.999996662 and mean
cosine similarity 1.0. The portable contract therefore binds exact input/model
hashes, versions, pooling, dimensions and a single-thread exact probe vector,
and records (rather than presupposes) each build's output hash.

## Final local grouped results

- Python compileall: passed.
- Core: 104/104 passed.
- Verifier-guided search: 16/16 passed.
- API/LangGraph: 19/19 passed.
- Vector/RAG: 34/34 passed in isolated module processes.
- Web production build: passed; rendered tests 2/2 passed.
- Benchmark contracts: 7/7 validated with a fake Tamarin used only by the
  contract test fixture.
- CrypFormBench snapshot: 511/511 files matched the pinned commit manifest.
- `git diff --check`: passed (line-ending conversion notices only).
- CI YAML parsed successfully and its local paths/dependency-layer contract test
  passed.
- Host real-Tamarin integration: executable absent; one integration test skipped
  for that exact reason. The separate effect experiment below used the real VM
  binary and retains its machine evidence.

## Historical 51-pair retrieval augmentation result

The 51 paired historical records and their verifier artifacts passed all frozen
hash checks. The evidence records Tamarin Prover 1.12.0 and is historical; it was
recomputed from saved evidence, not rerun on this Windows host.

| Metric | Baseline | Hybrid RAG | Paired difference |
|---|---:|---:|---:|
| parser accepted or timed out | 7/51 (13.73%) | 25/51 (49.02%) | +35.29 pp |
| strict analyzed | 2/51 (3.92%) | 2/51 (3.92%) | 0 pp |
| verified exists-trace | 1/51 (1.96%) | 1/51 (1.96%) | 0 pp |

For parser entry, the paired bootstrap 95% interval is +17.65 to +52.94
percentage points and exact two-sided McNemar p = 0.0005335 (22 RAG-only versus
4 baseline-only successes). For strict analysis and verified exists-trace,
McNemar p = 1.0. The saved records show that adding three retrieved chunks
improved entry into verification, but not final strict success. Code audit found
that the old baseline was not closed-book: the server already inserted default
Hybrid context into both arms, then the named RAG arm received three more local
chunks. This is therefore an *additional retrieval augmentation* effect, not
proof that Hybrid RAG beats no RAG. The old evidence and hashes remain unchanged.

Historical fixed small samples remain unchanged: two-stage 0/5 and VOST-CoT
0/3.

## Real DeepSeek and Tamarin fixed-sample experiment

The experiment used the unchanged five historical cases, DeepSeek Chat at
temperature 0, one repetition, the current 26,938-vector Hybrid RAG, and real
Tamarin 1.12.0 in the VM. Generation completion or parsing alone is not success.

| Condition | Generated candidate | Parse | Wellformed | Strict success |
|---|---:|---:|---:|---:|
| closed-book, two-stage | 1/5 | 1/5 | 1/5 | 0/5 |
| Hybrid RAG, two-stage | 0/5 | 0/5 | 0/5 | 0/5 |
| Hybrid RAG, verifier-guided search | 1/5 | 1/5 | 0/5 | 0/5 |

The Hybrid-versus-closed-book strict delta is 0 percentage points. The search
versus two-stage strict delta is also 0 points; pass@1 and pass@k are both 0/5.
All strict pairs are concordant failures, so exact McNemar p=1.0. With only five
cases, the Wilson 95% interval for each observed 0/5 rate is approximately
0--43.45%; this pilot cannot establish either benefit or equivalence.

Search did produce one measurable intermediate improvement: on
`signed_identity_binding`, Hybrid two-stage produced no candidate, whereas
verifier-guided search reached real Tamarin. Tamarin parsed it but rejected it
as not wellformed because `responder_verify_commit` could not derive `~nonce`
and `ltk_initiator` from its premises. Search then made ten model calls, used
34,438 reported tokens, performed one internal Tamarin call, and rejected four
proposed patches at deterministic typed-patch gates. It stopped with
`no_valid_children`, zero closed obligations, and did not claim verification.

The negative result is still diagnostic: failures are dominated by Protocol
IR/action mapping, rule-variable binding, and patch-schema adaptation before a
candidate can benefit from deeper proof search. Increasing beam width alone is
unlikely to help until proposer compliance and deterministic repair templates
for those failure classes improve.

Normalized results are in
`benchmarks/effectiveness/real-results-20260813.json`; 19 compact raw evidence
files (505,389 bytes) are in
`benchmarks/effectiveness/real-evidence-20260813`. Both the Tamarin binary and
embedding model are SHA-256 bound. The order was not randomized, there was one
repetition, and failed generation requests do not retain complete provider token
usage, so the report does not invent a total token cost.

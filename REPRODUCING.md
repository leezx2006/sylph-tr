# Reproducing Sylph-TR

For the integrated November 2026 distribution, start with the [archive and console instructions](docs/integrated-release-20261125.md), [V8 generation guide](deploy/v8/README.md) and [archived experiment reports](docs/research/results/autosm18-20261124/README.md). Sections about the earlier V7 release apply to that checkpoint.

The [current experiment runner](docs/competition/experiment-execution.md) provides
a closed public manifest, zero-dispatch dry-run, phase-matched mechanism controls,
durable budgets and host-authenticated resume. It does not run models. Real
Tamarin requires demonstrated runtime limits and a separate plan-bound operator
authorization; none of these commands grant requirement confirmation or acceptance.

This is a research prototype source repository with a separately archived V7
QLoRA Adapter experiment and explicitly limited formal guarantees. Start with the offline public smoke
run. Every command below is run from the checkout root unless stated otherwise.
Outputs belong under `.local/`; use a new run name rather than overwriting evidence.
Current schema/entrypoint qualifications are listed in
[the contract map](docs/architecture/current-contracts-zh.md). In particular,
the public pilot package version `3.0` is not its internal source-plan version:
its frozen draft remains `requirement-semantic-plan/1.0`. It exercises an offline
structural path and does not grant current v3 workflow admission. The hand-authored
`examples/lora-v7/request.json` is the current v3 candidate request.
Keep the native `TEMP`/`TMP`/`TMPDIR` outside the checkout: isolated model CLI
workspaces must not sit beneath repository or evaluator files. The reproduction
entry rejects an in-repository native temporary root. Test reports and optional
pytest `--basetemp` directories may remain under `.local/`.

## 1. Checkout and Python environment

Reference CI environment: Ubuntu 24.04, Python 3.12, Node 24.19.0,
pnpm 11.19.0, and the exact toolchain in `formal/lean-toolchain`.
Windows uses Python 3.12 and either native Lean or an explicitly configured WSL
adapter. Python package metadata permits 3.10+, but that is not a claim that
every Python/OS combination has been tested.

```sh
git clone https://github.com/leezx2006/sylph-tr.git
cd sylph-tr
git lfs install --local
git lfs pull
python -m venv .venv
```

Activate the environment: `source .venv/bin/activate` on POSIX, or
`.\.venv\Scripts\Activate.ps1` in PowerShell. All subsequent `python` and `pip`
commands must use that environment.

```sh
python -m pip install -c constraints/core.txt -c constraints/test.txt -e ".[test]"
python -m pip check
python tools/reproducibility/verify_distribution.py
```

Installation may access the package registry. Reproduction profiles themselves
do not install dependencies, download weights, call language models or launch
Tamarin experiments. LFS contains seven existing data objects (about 1.06 GB / 0.99 GiB);
the distribution preflight checks the five canonical RAG inputs and the export
manifest additionally hashes the two governance databases. LFS bandwidth/storage
must be available on the target Git hosting account. A web upload of individual
large files is not an equivalent installation route.

## 2. Fast public smoke run

For the current v3 competition development preparation (six variants of one
protocol family, no model/Tamarin), see [the competition guide](docs/competition/README.md).
Use `tools/evaluation/prepare_competition.py prepare`; `--lean` optionally runs
installed Lean on actual candidates. The original smoke fixture below stays frozen.

```sh
python tools/reproducibility/reproduce.py smoke --output .local/reproduce/smoke-01
```

Expected: exit code 0 and `status=passed` in `report.json`. The CLI loads, every
test module is assigned once, and two public candidates pass their specified
offline expectations through actual elaboration, compilation and independent
source/target checks. The positive reaches the finite gate; the negative changes
linear target state to persistent state and must be rejected. This is neither
a measured LLM result nor an observed Tamarin attack. `ready`, `accepted` and
`user_confirmed` remain false. See [the complete protocol](docs/development/public-trace-pilot-v3.md).

An additional current-schema, offline preparation entry is:

```sh
python tools/training/manage_v7_release.py prepare --request examples/lora-v7/request.json --output .local/v7/prepare-01
```

`prepare` does not run the model. Keep its current source text, v3 request and
output hashes together; it neither confirms the requirement nor replaces Lean,
Tamarin or independent review. Do not substitute it for the frozen old pilot
when reproducing historical results.

## 3. Full supported offline engineering checks

First install the exact Lean toolchain using your normal tool manager. For
example, with an existing elan installation, run `elan toolchain install` with
the literal value in `formal/lean-toolchain`. This is an explicit download step,
not part of the offline runner. Windows users may set `SYLPH_TR_LAKE_PATH` to an
existing native executable or reviewed adapter. The included WSL adapter assumes
`Ubuntu-24.04` and `/opt/lean-4.33.0-linux/bin/lake`; it is not a universal installer.

```sh
python tools/reproducibility/reproduce.py formal --output .local/reproduce/formal-01
python tools/reproducibility/reproduce.py indexes --output .local/reproduce/indexes-01
```

The formal profile builds current modules and checks all seven audit entrypoints (base and V1–V6),
including audit completeness and the absence of project axioms/sorryAx.
Standard Lean axioms are reported. Legacy `formal/scripts/verify.*` and
`formal/artifact-metadata.json` describe the historical 151-theorem artifact;
they are not the current canonical inventory and are not rewritten here.
The indexes profile rebuilds only the property-template and deterministic
semantic databases. It preserves frozen manifests and does not load neural models.
Search also needs nine small, previously public Phase 2 reference models. These
are now explicitly versioned at their original paths under
`knowledge_base/sources/sylph-tr-phase2-models/`; release checks compare them with
the frozen task hashes. All other acquisition trees remain excluded. Do not
substitute newly generated models or relax the frozen reference/AST checks.

Install frontend dependencies for the API integration group:

```sh
cd apps/benchmark-web
pnpm install --frozen-lockfile
cd ../..
python tools/reproducibility/reproduce.py core --output .local/reproduce/core-01
python tools/reproducibility/reproduce.py api --output .local/reproduce/api-01
python tools/reproducibility/reproduce.py search --output .local/reproduce/search-01
```

These groups include real Lean integrations but use controlled model/prover
doubles for workflow tests. A missing mandatory Lean dependency fails. An
opt-in real Tamarin test may be skipped; record skips explicitly. Never quote
historical pass counts as the result of a new run. Reports retain commands,
exit codes, logs and elapsed times. Interruptions/tool failures cannot yield
`passed`. These profiles do not grant workflow confirmation or final acceptance.

Frontend verification, when changed:

```sh
cd apps/benchmark-web
pnpm run typecheck
pnpm run lint
pnpm test
```

`pnpm test` includes build and rendered-page checks. Run the local Windows console
using [the launcher guide](tools/environment/README.local-console.md); remote
deployment uses explicit authentication and separate trust configuration.

## 4. Optional resource-dependent verification

| Resource | Reproduction entry | Required distinction |
| --- | --- | --- |
| Neural/vector RAG | [RAG rebuild instructions](docs/development/reproducible-rag-builds-zh.md), then `python tools/testing/run_test_group.py vector` in the vector environment | Explicit model download, pinned ONNX hash, derived FAISS build; not part of the smoke run |
| Trusted public catalogue | Configure and validate the public catalogue/manifest required by the runtime | Missing configuration means atomic assistance only; never silently use the old corpus |
| Tamarin/Maude | `python tools/environment/check_proof_runtime.py`, then explicitly authorized real tests | Requires supported bounded execution, exact tools and enforced budgets |
| Independent fidelity | Configure the public-key trust store; private reviewer keys stay elsewhere | Lexical citation coverage is not natural-language entailment |
| Historical experiments | `python tools/testing/check_historical_resources.py` | Missing originals remain missing; current code cannot inherit old metrics |
| Released V7 QLoRA experiment | [V7 import and candidate instructions](docs/development/lora-v7-integration.md), [CPU/CUDA workflow](docs/development/local-lora-workflow.md), `python tools/training/manage_v7_release.py results` | Release attachments are separate from Git/LFS; verify original hashes. Real inference needs the bound local 7B base and the pinned runtime for the selected `cpu_nf4` or `cuda_nf4_bf16` profile. CPU availability does not prove equivalence to the historical CUDA run; recorded CPU attempts timed out. |

Token estimates are not provider-exact usage. A neural model cache, derived
indexes, external provider accounts, independent review and original frozen
experiment inputs are separate resources. Their absence is not a failed Git clone.

## Existing engineering evidence and local Windows verification

The [evidence ledger](docs/research/current-evidence-20261018-zh.md) records the
exact previous snapshot and results. A new checkout has no pass count until its
own commands complete. On the recorded local Windows environment the full test
groups used Python 3.12.14, pytest 9.1.1 and a separately staged test dependency
directory. If reproducing that local environment, use the actual paths:

```powershell
$env:PYTHONPATH = 'D:\sylph-tr\.local\test-deps;D:\sylph-tr\src;D:\sylph-tr\tests'
$env:PYTHONUTF8 = '1'
$env:PYTHONIOENCODING = 'utf-8'
.venv/Scripts/python.exe tools/testing/run_test_group.py check
```

These local directories are not public dependencies. Other machines should use
the constrained installation above and record installed versions. Do not print
or copy `.env` or reviewer secrets into logs. The current local runner does not
set a timeout for each reproduction subprocess; CI job limits are different.
Until that engineering gap is repaired, supervise local runs with an external
deadline and retain incomplete logs instead of interpreting interruption as pass.
Current CI prints axiom outputs directly, while the local `formal` profile also
checks the expected count and permitted axioms; do not claim both have the same
machine-enforced audit gate.

## 5. Prepare and verify upload contents

```sh
python tools/reproducibility/check_release.py --output .local/release-audit.json
python tools/reproducibility/export_release_candidate.py .local/releases/upload-01
python .local/releases/upload-01/tools/reproducibility/check_release.py --snapshot --root .local/releases/upload-01
```

The export includes current tracked modifications and intended untracked source,
without changing this repository's index. It refuses existing output directories,
private/hidden paths, unmaterialized LFS objects, oversized ordinary Git objects,
linked paths and high-confidence credential patterns. It produces per-file
SHA-256, a complete tree identity, and the original HEAD/dirty status. It does
not include `.git` history, `.env`, `.local`, environments, weights or run caches.
Secret scanning covers high-confidence patterns in files up to 8 MiB; it is not
a complete credential, historical-Git, or third-party-license audit.

For an existing remote, review and commit intended changes in the original
checkout, using LFS. For a new empty remote, the exported directory can be
initialized as a new repository. Do not force-push a new unrelated history over
the existing project. `release-snapshot.json` is a transport inventory, not a
signed proof certificate. Recompute the export whenever source changes.
It is intentionally ignored by Git: ordinary source text may be normalized on
commit/checkout. A fresh clone derives its own source inventory; it must not
inherit a transport manifest for different worktree bytes. Frozen evidence uses
its existing byte-preserving attributes and manifests.

The Python wheel is a CLI/library packaging check; the full research system
also needs this repository's formal sources, schemas, public fixtures and data.
Do not present a standalone wheel installation as a complete experiment artifact.

This repository intentionally has no open-source license grant at this time.
Read [publication status](NOTICE.md) and [third-party provenance](THIRD_PARTY.md)
before redistribution. No push, hosting upload or permission change is performed
by any of these preparation commands.

当前审计修复的运行边界、离线环境隔离与精确命令记录见 [运行边界与审计复核](docs/development/code-audit-boundaries.md)。该页明确区分本机证据与公开分发材料。

实际 SignedChallenge 原文规则证书使用原有 V6 导出/复核入口；可向
`tools/evaluation/check_source_proof_bundle.py` 同时传入
`--require-authentication --require-input-contract --require-surface-syntax`。
后一个开关要求全部实际规则的受限语法证明及项解释声明，不能静默省略。
旧 bundle 随检查器/语法定义变化失效，须从保留的实际输入重新导出。
原始 JSON、原文跨度选择、完整 theory/formula 和官方语义仍有可信/未证边界，
见[输入与目标解析保真](docs/development/input-surface-soundness.md)；成功回执不构成严格接受。

同时加入 `--require-rule-core` 可强制核对全部实际规则树的局部绑定/事实解释及
核心分量声明。新增证明的起点是解码规则树和显式名字映射；它不会关闭官方
语义或严格验收义务。详见[规则到核心的连接](docs/development/rule-core-connection.md)。

在上述入口增加 `--require-full-theory`，强制复核完整目标文本的受限理论语法、
全部实际公式及投影核心运行对应。它复用同一实际候选、认证和非空执行见证。
原有原文选片边界由完整字符覆盖证书缩小；原始 JSON、名字提取、官方语义、
真实目标验证、独立保真和用户确认仍不由该证书解决。详见
[完整目标文本与执行连接](docs/development/full-surface-semantics.md)。

继续增加 `--require-reference-syntax` 可要求 V11 的固定参考语法嵌入和签名/配对项代数证明。
该选项仍需完整候选重建、真实 Lean 编译和逐声明公理审计；不运行 Tamarin，也不关闭
官方语义与生产验收 blocker。官方参照文本及许可位于 `formal/references/tamarin-1.12.0/`；
其摘要纳入候选检查器身份。精确范围见[参考语法与签名等式](docs/development/reference-syntax-equations.md)。

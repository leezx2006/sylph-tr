# Sylph-TR 整合版 · 2026-11-25

从 GitHub Release 的 Assets 下载 **Sylph-TR-v2026.11.25-full.zip**，解压到一个新目录。包内有完整工程、七份 Git LFS 检索与治理数据、V8 step-450 适配器、样例需求计划和动作计划，以及实验一和实验二的正式报告。校验文件为同一 Release 的 **SHA256SUMS.txt**。下载需要仓库访问权限。[GitHub Release](https://github.com/leezx2006/sylph-tr/releases/tag/v2026.11.25)

## 在 Windows 启动工作台

安装 Python 3.12、Node.js 24 和 pnpm 11.19.0。打开 PowerShell，进入解压后含有 `start-demo.cmd` 的目录，执行下列命令。

```powershell
python -m venv .venv
.\.venv\Scripts\python.exe -m pip install -c constraints/core.txt -c constraints/test.txt -e ".[test]"
Push-Location apps/benchmark-web
pnpm install --frozen-lockfile
Pop-Location
.\start-demo.cmd
```

打开 http://127.0.0.1:3000/，载入签名挑战响应示例。启动器首次构建网页，并在本机配置回环服务的认证。模型调用与实际证明需要配置相应服务和工具。[控制台说明](../tools/environment/README.local-console.md)

## 离线验证与 V8 生成

在上述环境中运行以下两条命令。第一条检查分发源码与资源的完整性，第二条运行 CLI、测试清单、签名挑战响应正例和一次性状态故障反例。再次运行时请为输出选择新目录名。

```powershell
.\.venv\Scripts\python.exe tools/reproducibility/check_release.py --snapshot
.\.venv\Scripts\python.exe tools/reproducibility/reproduce.py smoke --output .local/reproduce/first-run
```

V8 的命令行入口从本地 SQLite 检索相关内容，连同需求计划和动作计划构造一次生成请求。下载包已在 `.local/models/v8/` 放好适配器和配置。实际生成另需 CUDA、推理环境和指定版本的 Qwen 基座；工作台中的 V7 选项对应原 V7 服务。[V8 命令与依赖](../deploy/v8/README.md)

```powershell
.\.venv\Scripts\python.exe deploy/v8/run.py pack --requirements examples/lora-v8/requirement_semantic_plan.json --actions examples/lora-v8/semantic_action_plan.json --index knowledge_base/active/tamarin_rag.sqlite3 --out .local/v8-request.json
```

检出 Git 仓库的用户先运行 `git lfs pull`，用 `tools/reproducibility/check_release.py` 检查 Git 快照，并按 V8 说明下载适配器。整包另含属性模板索引、确定性语义索引及其校验值。V8 示例可直接使用随包的 SQLite 库。完整混合检索另有可选神经向量通道；它需要独立的向量环境与嵌入模型。按复现说明装好向量依赖后，在仓库根目录运行以下命令，在自己的机器上生成元数据和索引。[完整复现说明](../REPRODUCING.md) · [检索索引的来源和重建](development/reproducible-rag-builds-zh.md)

```powershell
python tools/rag/prepare_embedding_model.py --cache .local/vector-deployment/model_cache
python tools/rag/build_full_vector_store.py --output-dir .local/vector-deployment/neural-store --model-cache .local/vector-deployment/model_cache
$env:SYLPH_TR_VECTOR_STORE_ROOT=(Resolve-Path .local/vector-deployment/neural-store).Path
$env:SYLPH_TR_VECTOR_MODEL_CACHE=(Resolve-Path .local/vector-deployment/model_cache).Path
python -m pytest -q tests/unit/test_hybrid_rag.py
```

## 实验报告

| 实验 | 核对内容 | 数据 |
| --- | --- | --- |
| [实验一 · 需求解译与交接](research/results/autosm18-20261124/experiment-1.pdf) | 18 个开发协议的输入表示及进入后续阶段的条件 | [表示与交接表](research/results/autosm18-20261124/representation.csv) |
| [实验二 · 直接生成与六视图方法](research/results/autosm18-20261124/experiment-2.pdf) | 生成候选的解析、载入、性质判定及其分母 | [生成结果表](research/results/autosm18-20261124/generation.csv) |

两份 PDF 保留了原合订本的页面。合订本另含第三项实验已有的返修观察和待完成的消融。不同评分单位及模型身份可在结果索引核对。[原始合订本](research/results/autosm18-20261124/Experimental_Results.pdf) · [实验数据与评分口径](research/results/autosm18-20261124/README.md)

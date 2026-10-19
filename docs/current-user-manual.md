# Sylph-TR 现阶段使用手册

2026-10-17 补充：[V7 QLoRA 实验](development/lora-v7-integration.md)已登记到当前仓库。
`GET /api/lora/v7` 查询历史结果，`POST /api/lora/v7/prepare` 准备经当前支持检查的候选输入。
本地权重位于显式导入的 `.local/lora/v7/`；生产模型提供方仍未自动切换。下文历史组件规模
和运行结果须结合各自记录版本理解。

后端统一编排、接口分层、GraphRAG/义务超图边界和失败关闭规则见
[`unified-generation-pipeline.md`](unified-generation-pipeline.md)。

> 适用版本：`0.3.0.dev0` 现阶段工作区  
> 手册日期：2026-10-17（RAG 规模、部署与入口边界更新）
> 项目目录：下文以 `$ProjectRoot` 表示本地仓库根目录

当前 canonical 生成使用宿主授权的公开子集。下文的全库 Hybrid/GraphRAG 和部分两阶段接口是兼容/诊断能力，不能直接作为 canonical 当前实际入模的说明。窗口编码、公开参考范围、部署切换和实验限制见 [RAG 改进合同](development/rag-upgrade-20261017.md)。

## 1. 这套系统现在能做什么

Sylph-TR 当前是一套协议建模与验证工程原型。规范生成入口是 `/api/generation-workflows`；canonical 的检索入口是原子提示与宿主授权公开参考，主链路是：

```mermaid
flowchart LR
    A["协议、威胁模型、安全目标"] --> B["Requirement Environment＋源语义校验"]
    B --> C["原子提示＋宿主公开参考"]
    C --> D["Semantic Action Plan"]
    D --> E["确定性 IR/源码生成与类型检查"]
    E --> F["保真审查、内核与 Tamarin 验证"]
    F --> G["授权范围内修复"]
    G --> C
    F --> H["绑定回执与严格验收"]
    H --> I{"C_sys 已认证？"}
    I -- 是 --> J["accepted"]
    I -- 否/预算耗尽 --> K["rejected / failed"]
```

系统不会把检索片段、LLM 输出或 `verified` 字样单独当成完整正确性的证明。Protocol IR、源码约束门和 Tamarin 分别解决结构一致性、生成约束与形式验证问题；协议是否忠实表达原始自然语言目标，仍需要结合语义契约或人工审计判断。

## 2. 当前组件与数据规模

| 组件 | 当前状态 | 位置 |
|---|---|---|
| Python CLI/API | 可运行 | `src/sylph_tr/` |
| Web 控制台 | 可运行 | `apps/benchmark-web/` |
| 两阶段生成 | 已接入后端和页面 | `src/sylph_tr/generation/` |
| 混合检索 | BM25、稠密向量、硬过滤、重排序 | `src/sylph_tr/rag/` |
| 结构化知识库 | 2,658 个模型、31,425 个结构块 | `knowledge_base/active/` |
| 神经向量库 | 34,093 个来源文档、384 维；新窗口库按自身 manifest 报告向量数 | `knowledge_base/vector_store/` 及显式本地部署目录 |
| 安全性质模板 | 10 个已验证模板 | `knowledge_base/security_property_templates/` |
| 当前研究 benchmark | CrypFormBench | `benchmark/` |
| 原四层 benchmark | 已归档，仍供 Web 隐藏 Oracle 使用 | `benchmarks/sylph_tr_legacy/` |
| 真实验证环境 | VirtualBox VM `linux`，Tamarin 1.12.0 | VM 内运行 |

冻结向量库的 34,093 个来源文档由 31,425 个结构块、2,658 个模型级文档和 10 个性质模板组成，其中 25,195 个属于默认可信检索层，8,898 个属于受限层。新窗口库保留这些来源文档并另存短窗口与共享向量，向量数不能等同于来源文档数。生成流程的公开目录与全库来源授权分别报告；它们均不授予严格证明资格。

## 3. 第一次准备

### 3.1 基本要求

- Windows 宿主机；
- Python 3.10 或更高版本；
- Node.js 22.13 或更高版本（仅 Web 前端需要）；
- VirtualBox VM `linux`（真实 Tamarin 验证需要）；
- DeepSeek API key（使用自动生成时需要；只做检索和验证时不需要）。

### 3.2 安装 Python 环境

在 PowerShell 中进入项目根目录：

```powershell
$ProjectRoot = 'D:\path\to\sylph-tr'
Set-Location $ProjectRoot
python -m venv .venv
.\.venv\Scripts\python.exe -m pip install --upgrade pip
.\.venv\Scripts\python.exe -m pip install -e ".[vector]"
```

若已有单独的向量环境 `.venv-vector`，日常查询和验证也可直接使用：

```powershell
Set-Location $ProjectRoot
.\.venv-vector\Scripts\python.exe -m sylph_tr --help
```

### 3.3 配置 DeepSeek

复制示例环境文件：

```powershell
Copy-Item .env.example .env
```

编辑 `.env`，至少填写：

```dotenv
DEEPSEEK_API_KEY=你的密钥
DEEPSEEK_BASE_URL=https://api.deepseek.com
DEEPSEEK_MODEL=deepseek-chat
SYLPH_TR_CONSOLE_TOKEN=请生成长随机值
SYLPH_TR_RATE_LIMIT_PER_MINUTE=120
SYLPH_TR_HEAVY_RATE_LIMIT_PER_MINUTE=20
SYLPH_TR_MAX_MODEL_CALLS_PER_WORKFLOW=24
```

`SYLPH_TR_AGENT_TOKEN` 和 `SYLPH_TR_CHECKER_TOKEN` 只用于外部受信 Agent/Checker 回调；本机直接使用 DeepSeek 时可以留空。后端监听非回环地址时 `SYLPH_TR_CONSOLE_TOKEN` 必填；前端通过同源 `/api/sylph` 代理读取它，变量不得使用 `NEXT_PUBLIC_` 前缀。不要把 `.env`、API key 或 token 提交到 Git。

## 4. 日常启动顺序

### 4.1 启动 Tamarin 虚拟机

```powershell
& 'D:\virtualbox\VBoxManage.exe' startvm 'linux' --type headless
```

查看运行状态：

```powershell
& 'D:\virtualbox\VBoxManage.exe' showvminfo 'linux' --machinereadable |
  Select-String 'VMState='
```

当前端口映射：

| 宿主机地址 | VM 服务 | 用途 |
|---|---|---|
| `127.0.0.1:2222` | SSH 22 | 登录和维护 VM |
| `127.0.0.1:8788` | API 8788 | Web/客户端调用后端 |
| `127.0.0.1:3001` | Tamarin GUI 3001 | 浏览器交互式验证 |

### 4.2 启动或检查 VM 后端

VM 中已部署用户级 systemd 服务。登录 VM 后执行：

```bash
systemctl --user status sylph-tr-benchmark-api.service
systemctl --user restart sylph-tr-benchmark-api.service
journalctl --user -u sylph-tr-benchmark-api.service -n 100 --no-pager
```

如果不使用 systemd，可在 VM 的项目目录手动运行：

```bash
cd /home/leezx/sylph-tr-runner
/home/leezx/.venvs/sylph-tr/bin/python -m sylph_tr benchmark serve \
  --host 0.0.0.0 \
  --port 8788 \
  --repository-root /home/leezx/sylph-tr-runner \
  --cases benchmarks/sylph_tr_legacy/cases \
  --artifacts-dir artifacts/benchmark-api
```

从 Windows 检查真实连接：

```powershell
Invoke-RestMethod http://127.0.0.1:8788/api/health |
  ConvertTo-Json -Depth 8
```

只有响应中的 API、Sylph-TR、Tamarin、语料和 RAG 能力正常，才算前端真正连接到后端。单独打开网页不代表验证链已经连通。

### 4.3 启动 Web 控制台

标准方式：

```powershell
Set-Location (Join-Path $ProjectRoot 'apps\benchmark-web')
corepack enable
corepack install
pnpm install --frozen-lockfile
pnpm run dev
```

开发服务器会在终端打印实际地址。打开该地址后，后端地址保持为 `http://127.0.0.1:8788`，再点击“检测后端连接”。

若 `node`、`corepack` 或 `pnpm` 不可用，请先安装满足 3.1 版本要求的 Node.js；不要依赖某台开发机上的私有运行时路径。

## 5. 推荐的生成与验证方法

### 5.1 在 Web 页面中使用

推荐按以下顺序填写：

1. 协议自然语言描述：列出参与者、每一条消息及先后顺序；
2. 威胁模型：例如 Dolev–Yao 攻击者、是否允许长期密钥泄露；
3. 安全目标：每行一个目标，明确机密性、认证、可达性或抗重放；
4. 建模备注：指定需要的 action facts、密码学 builtin 或限制；
5. 先检测后端连接，再启动生成与验证工作流。

页面会展示：

- RAG 检索和分类信息；
- 阶段一的 Protocol IR 及其 SHA-256；
- IR 确定性校验结果；
- 阶段二生成的 `.spthy`；
- 源码约束门结果；
- Tamarin 状态、lemma 结果和修复轮次；
- 最终接受、拒绝或失败原因。
- VOST-CoT 的当前证明状态、已验证搜索节点、保留分支和失败补丁黑名单。

工作流会失败关闭：IR 未通过时不会生成代码；源码不满足已确认 IR 时不会直接交给 Tamarin；修复预算耗尽后不会把候选标为成功。

### 5.2 输入描述范例

```text
协议：Alice 生成新鲜 nonce Na，并使用 Bob 的公钥加密 (Alice, Bob, Na) 后发送给 Bob。
Bob 解密并返回对 (Alice, Bob, Na) 的签名。Alice 验证签名后接受。

威胁模型：Dolev-Yao 网络攻击者；默认不泄露 Alice 和 Bob 的长期私钥。

安全目标：
1. Alice 接受时，Bob 之前确实签名了同一组 Alice、Bob、Na。
2. 至少存在一条双方诚实完成的执行轨迹。

建模备注：使用 builtins signing 和 asymmetric-encryption；为发送、签名和接受声明 action facts。
```

不要只写“做一个安全协议”。角色、消息顺序、载荷绑定、攻击者能力和目标越明确，Protocol IR 的歧义越少。

### 5.3 直接调用工作流 API

下面的 PowerShell 示例创建工作流并轮询状态：

```powershell
$Api = 'http://127.0.0.1:8788'
$Headers = @{ 'X-Sylph-TR-Client' = 'benchmark-console' }
$Body = @{
  natural_language = 'Alice creates a fresh nonce and sends it to Bob. Bob returns it. Alice then accepts.'
  threat_model = 'Dolev-Yao network attacker; no long-term key compromise.'
  security_goals = @('An honest execution reaches Alice acceptance.')
  modeling_notes = 'Use explicit Send, Return, and Accept action facts.'
  model = 'deepseek-chat'
  reasoning_mode = 'vost_cot'
  extra_instruction = 'Generate the smallest faithful model.'
  max_rounds = 3
  timeout_seconds = 120
} | ConvertTo-Json -Depth 6

$Run = Invoke-RestMethod "$Api/api/generation-workflows" `
  -Method Post -Headers $Headers -ContentType 'application/json' -Body $Body

do {
  Start-Sleep -Seconds 1
  $Run = Invoke-RestMethod "$Api/api/generation-workflows/$($Run.workflow_id)"
  "$($Run.state) / $($Run.current_node) / round $($Run.round_index)"
} while ($Run.state -notin @('succeeded', 'rejected', 'failed'))

$Run | ConvertTo-Json -Depth 20
```

HTTP `202` 表示工作流已受理，不表示代码已正确。必须继续轮询到终态，并检查 `accepted`、`verification`、`ir_validation`、`proof_state`、`search_tree`、`generation_pipeline` 和 `terminal_reason`。默认 `vost_cot` 会对静态门幸存分支逐个调用 Tamarin；完整设计见 [VOST-CoT](vost-cot.md)。

从 VOST V2–V4 开始，还应检查 `search_dag` 和 `verification_cache`。DAG 与修复轨迹持久化在后端 artifacts 目录的 `vost/vost_search.sqlite3`；修复轮只接受 schema 2.0 typed AST。轨迹检索结果会以 `context_type=repair_trajectory` 出现在 `retrieval.hits` 中。详细字段、缓存策略和验证边界见 [VOST V2–V4](vost-cot.md)。

### 5.4 兼容入口（已废弃）

旧 generation request 可以请求兼容转发，但不会同步返回生成代码：

```powershell
$Body = @{
  reasoning_mode = 'vost_cot'
  candidate_count = 3
  repair_rounds = 1
  verification_timeout_seconds = 60
  timeout_seconds = 120
  max_tokens = 12000
} | ConvertTo-Json

$Forward = Invoke-RestMethod `
  "$Api/api/generation-requests/$RequestId/deepseek-run" `
  -Method Post -Headers $Headers -ContentType 'application/json' -Body $Body
```

响应为 HTTP 202，并包含 `deprecated=true`、`forwarded=true` 和
`workflow_id`。继续查询 `/api/generation-workflows/{workflow_id}`；所有策略都会经过
ProtocolIntent、Typed DSL、确定性编译、真实 Tamarin 和同一个证书 acceptance。
前端只使用规范 workflow，不调用此兼容接口。

## 6. 检查已有 Tamarin 代码

### 6.1 通用检查

安装了 Tamarin 的 Linux/VM 中执行：

```bash
cd /home/leezx/sylph-tr-runner
/home/leezx/.venvs/sylph-tr/bin/python -m sylph_tr check path/to/model.spthy \
  --tamarin /home/leezx/.local/opt/tamarin-1.12.0/tamarin-prover \
  --timeout 60 \
  --output-dir artifacts/check
```

批量检查目录：

```bash
/home/leezx/.venvs/sylph-tr/bin/python -m sylph_tr check path/to/models \
  --all-spthy --jobs 4 --timeout 60 --output-dir artifacts/check-batch
```

Windows 宿主机目前没有本地 Tamarin，因此宿主机适合做检索、数据构建和前端开发；真实验证应在 VM 内运行，或者通过 8788 API 提交。

### 6.2 Tamarin GUI

在 VM 中执行：

```bash
cd /home/leezx/sylph-tr-runner
bash tools/environment/start_tamarin_gui.sh
```

然后在 Windows 浏览器打开 `http://127.0.0.1:3001`。GUI 适合人工查看证明状态和攻击轨迹，但正式评测应保留批处理 JSON/JSONL 证据，不能只保存截图。

## 7. 查询知识库

以下命令均从 `$ProjectRoot` 运行。

### 7.1 推荐：混合检索

```powershell
.\.venv-vector\Scripts\python.exe tools\rag\query_hybrid_rag.py `
  'signed Diffie-Hellman identity binding with agreement and executability' `
  --obligation O_proof `
  --property-family B `
  --top-k 8
```

混合检索同时使用关键词 BM25 与神经向量相似度，再按义务类型、性质类别、可信等级、完整性和多样性重排。硬过滤会隔离 benchmark、负例和不适合直接生成的片段。

### 7.2 查询完整模型目录

```powershell
.\.venv-vector\Scripts\python.exe tools\rag\query_tamarin_model_catalog.py `
  'authenticated signed Diffie-Hellman key exchange' `
  --capability generation `
  --property-family B `
  --crypto diffie_hellman `
  --protocol authenticated_key_exchange `
  --top-k 5
```

默认不会返回片段模型和负例。只有在调试修复能力时才显式增加 `--include-fragments` 或 `--include-negative`。

### 7.3 查询安全性质模板

```powershell
.\.venv-vector\Scripts\python.exe tools\rag\query_security_property_templates.py `
  'injective agreement with compromised-key exception' `
  --top-k 5
```

性质模板用于复用 action/lemma 结构，不代表把模板名称替换后就完成了证明。必须保证变量、事件时间点和妥协例外与目标协议一致。

## 8. 验证和重建知识库

### 8.1 日常完整性验证

```powershell
.\.venv-vector\Scripts\python.exe tools\rag\validate_vector_store.py `
  --root knowledge_base\vector_store
```

日常启动不重建索引。源数据、编码合同或文本投影变化后，需要在独立目录重建并创建完整发布组。
窗口库的构建时间受窗口数量、批次和内存影响，不能沿用旧单向量构建的耗时估计。
当前部署的实际规模应读取 `tools/rag/report_rag_release.py --release <release.json>`，
部署、验证及回退步骤见 [本轮 RAG 修复](development/rag-remediation-20261017.md)。

### 8.2 数据更新后的推荐构建顺序

以下是原始数据派生工具顺序，只能在新的构建工作区执行；它们会写固定路径，不能用来覆盖
已部署或冻结的历史发布。当前窗口编码应使用上文修复文档中的独立目录构建和发布命令，
不要把下面的 `build_full_vector_store.py` 产物与窗口合同混用。

```powershell
.\.venv-vector\Scripts\python.exe tools\rag\build_paper_aligned_tamarin_kb.py
.\.venv-vector\Scripts\python.exe tools\rag\build_tamarin_model_catalog.py --jobs 4
.\.venv-vector\Scripts\python.exe tools\rag\build_security_property_templates.py
.\.venv-vector\Scripts\python.exe tools\rag\build_full_vector_store.py --batch-size 64 --threads 8
.\.venv-vector\Scripts\python.exe tools\rag\build_hybrid_semantic_index.py
.\.venv-vector\Scripts\python.exe tools\rag\validate_vector_store.py --root knowledge_base\vector_store
.\.venv-vector\Scripts\python.exe tools\rag\evaluate_hybrid_retrieval.py
```

重建后至少核对：

- `knowledge_base/active/manifest.json` 的模型数、块数和排除集；
- `knowledge_base/vector_store/manifest.json` 的文档数、模型名、维度和文件哈希；
- 验证脚本没有缺失、行数错位或哈希错误；
- 检索回归测试没有明显下降；
- `benchmark/upstream`、`benchmarks/sylph_tr_legacy` 和 `knowledge_base/sources/crypformbench` 仍被排除，防止 benchmark 泄漏。

采集全网新来源属于数据维护操作，不属于日常重建。新来源必须先完成许可、来源、完整性、重复、解析能力和 benchmark 隔离审计，再进入 active 与 vector_store。

## 9. Benchmark 的正确用法

### 9.1 两套 benchmark 的关系

| 名称 | 现阶段用途 | 是否为当前论文对比基准 |
|---|---|---|
| `benchmark/upstream` CrypFormBench | 当前研究评测、论文 artifact 复现、RAG A/B | 是 |
| `benchmarks/sylph_tr_legacy` | 保留原四层隐藏 Oracle、Web 案例评测、回归测试 | 否，属于内部归档基准 |

Web 后端的 `--cases benchmarks/sylph_tr_legacy/cases` 不是“又把主 benchmark 改回去了”。它仅为 `/api/candidate-runs` 提供原四层案例契约。通用 `/api/checks`、两阶段生成工作流和当前 CrypFormBench 配对实验不依赖这些案例 ID。

### 9.2 审计和重算 CrypFormBench 公开 artifact

```powershell
.\.venv-vector\Scripts\python.exe tools\crypformbench\reproduce.py audit
.\.venv-vector\Scripts\python.exe tools\crypformbench\reproduce.py score
.\.venv-vector\Scripts\python.exe tools\crypformbench\reproduce.py extract-tamarin
```

`audit` 和 `score` 复核公开 artifact 与论文公式；它们不是重新调用论文中的七个 verifier。上游公开 adapter 含占位实现，因此不能据此宣称已完成论文端到端复现。

### 9.3 当前 RAG 配对评测

第一步，在 Windows 生成同一批任务的无 RAG/RAG 配对候选：

```powershell
.\.venv-vector\Scripts\python.exe tools\crypformbench\evaluate_current_rag.py generate `
  --workers 2 `
  --output benchmark\reproduction\evaluation\current_rag_ab
```

第二步，将候选放到带真实 Tamarin 的 VM 中验证：

```bash
python3 tools/crypformbench/run_tamarin_replay.py \
  --input benchmark/reproduction/evaluation/current_rag_ab/candidates \
  --output benchmark/reproduction/evaluation/current_rag_ab/verification \
  --tamarin /home/leezx/.local/opt/tamarin-1.12.0/tamarin-prover \
  --timeout 30 \
  --jobs 4
```

第三步，在 Windows 或 VM 汇总：

```powershell
.\.venv-vector\Scripts\python.exe tools\crypformbench\evaluate_current_rag.py summarize `
  --output benchmark\reproduction\evaluation\current_rag_ab
```

历史固定结果基于 51 条官方 Tamarin generation 任务：“通过解析并进入验证率”为 13.7% 与 49.0%，差值 35.3 个百分点；历史报告的 95% bootstrap 区间为 +17.6 至 +52.9 个百分点，McNemar `p=0.0005`。两组实际都收到服务默认的 Hybrid 上下文，后一组额外增加三个块，因此这些数字描述的是历史上下文增量实验，不能解释为严格的“无 RAG / 有 RAG”效果。两组“无 warning 完成分析率”均为 3.9%。原始数据及结果保持其历史含义，不作为当前 canonical 流程或未知协议上的生成质量证据；当前检索配置与复现步骤见[语言解译与 RAG 合同](language-rag-contracts-zh.md)。

## 10. 结果与证据在哪里

| 内容 | 路径 |
|---|---|
| 当前 RAG A/B 报告 | `benchmark/reproduction/evaluation/current_rag_ab/REPORT.md` |
| 两阶段生成真实 smoke | `benchmark/reproduction/evaluation/two_stage_smoke/` |
| API 运行产物 | VM 的 `artifacts/benchmark-api/` |
| CLI 通用检查 | 命令指定的 `--output-dir` |
| CrypFormBench 复现报告 | `benchmark/reproduction/reports/` |
| 向量库清单 | `knowledge_base/vector_store/manifest.json` |
| 结构库清单 | `knowledge_base/active/manifest.json` |

判断一次生成是否成功时，至少保存并关联：原始输入、检索来源、Protocol IR、source/IR/model 三个 SHA-256、IR 校验、源码约束报告、Tamarin 版本、逐文件状态、lemma 结果和原始日志。

## 11. 常见故障

### 11.1 `/api/health` 无法访问

依次检查：VM 是否为 running、8788 端口转发是否存在、systemd 服务是否 active、VM 防火墙、后端是否监听 `0.0.0.0:8788`。不要通过关闭上传限制或开放任意命令执行来“修复”连通性。

### 11.2 页面能打开但显示后端未连接

前端和后端是两个进程。确认页面中的 API 地址是 `http://127.0.0.1:8788`，并先在 PowerShell 直接调用 `/api/health`。若浏览器报跨域错误，启动后端时用重复的 `--allowed-origin` 精确加入前端地址。

### 11.3 DeepSeek 生成为禁用或返回空内容

确认 `.env` 位于后端实际使用的仓库根目录，VM 服务已重启，`DEEPSEEK_API_KEY` 没有多余引号或空格。通过 `/api/generation-agent` 查看 `deepseek_run.enabled`，不要在浏览器控制台粘贴 key。

### 11.4 IR 校验失败

查看缺失角色、消息序号、action/state fact 元数、状态生产/消费、变量 witness 和安全目标映射。优先补充自然语言输入中的歧义，而不是绕过 IR 校验器。

### 11.5 源码约束门失败

表示生成代码偏离了已确认 IR，例如缺少 builtin、规则、action fact、状态生命周期或目标 lemma。应让修复阶段基于同一 IR 修改代码，不能让第二阶段重新解释协议。

### 11.6 Tamarin `parse_error` / `wellformed_error`

- `parse_error`：先检查 theory/begin/end、builtin、函数声明、规则与 lemma 语法；
- `wellformed_error`：重点检查变量是否从前提可导出、fact 元数是否一致、等式理论和 action fact；
- `timeout`：不能视为 falsified 或 verified；可提高超时、简化模型或增加有证据的 proof strategy；
- `analyzed`：只说明工具完成分析，仍要查看每条 lemma 的 verdict 和是否存在空洞证明。

### 11.7 向量库报哈希或行数错误

停止使用该库进行正式实验，先运行 `validate_vector_store.py`。如果 active 源清单已经变化，按第 8.2 节完整重建；不要只替换 `vectors.faiss` 或 SQLite 中的一个文件。

## 12. 关闭环境

先停止前端开发服务器，再让 VM 正常关机：

```powershell
& 'D:\virtualbox\VBoxManage.exe' controlvm 'linux' acpipowerbutton
```

等待 `VMState="poweroff"` 后再结束。除非虚拟机无响应且已确认没有写盘任务，不要使用 `poweroff` 强制断电方式。

## 13. 最小验收清单

一次完整的现阶段验收应满足：

- `/api/health` 返回健康，且报告真实 Tamarin、RAG 与两阶段能力；
- 混合检索能返回非 benchmark 泄漏的可信来源；
- Protocol IR 校验通过并生成稳定 IR hash；
- 源码约束门通过；
- Tamarin 真实进程完成，版本和日志被记录；
- 至少一条非空洞 `exists-trace` 可执行性目标得到验证；
- 安全目标的 action facts 和 lemmas 与输入目标逐项对应；
- 产物中保存输入、检索、IR、模型、哈希、校验与验证证据；
- 报告明确区分可解析率、完成分析率、性质 verdict 和语义忠实度。

## 14. 延伸文档

- [项目总览](../README.md)
- [Benchmark Console 详细手册](benchmark-web-manual.md)
- [验证与评测说明](validation-manual.md)
- [义务闭包超图](obligation-hypergraph.md)
- [CrypFormBench 复现入口](../benchmark/README.md)
- [当前 RAG A/B 报告](../benchmark/reproduction/evaluation/current_rag_ab/REPORT.md)
- [两阶段生成真实验证证据](../benchmark/reproduction/evaluation/two_stage_smoke/README.md)

# Sylph-TR Benchmark Console

Sylph-TR benchmark 的 Web 前端，用于浏览协议语料、漏洞变体和四层验证基线，
直接上传 LLM 生成的 Tamarin 代码进行评测，以及生成本地 Tamarin 运行命令。

完整操作说明见
[Benchmark Console 使用手册](../../docs/benchmark-web-manual.md)。

## 功能

- 展示 7 个参考案例、6 个最小漏洞变体和四层验证链；
- 按安全性质筛选协议案例并查看变体缺陷；
- 检测 Benchmark API、Sylph-TR、Tamarin 和语料是否完整连通；
- 提供自然语言协议输入入口，创建稳定的 LLM-to-Tamarin 生成请求；
- 读取未来 AI Agent 的接口合约，并对 health / generation-agent /
  obligation-graph 三条前后端链路做连接性自检；
- 可视化 LangGraph-style 生成工作流，展示 generate / check /
  retry_or_repair / accept / reject 的条件边和当前共享状态；
- 上传单文件 `.spthy` 或模块化 `.zip`，先做不绑定案例的通用 Tamarin
  检查（语法、良构和候选自带 lemma）；
- 对实现指定 Action 接口的候选，运行 Benchmark 四层评测；
- 向 Oracle VM 提交完整语料自检任务并自动加载运行报告；
- 展示最终判定、四层状态、逐条 obligation 预期/实际结果和失败诊断；
- 在浏览器本地解析 `summary.json` 和 `per_case.jsonl`，作为离线备用方式；
- 根据并发数、超时和变体选项生成 CLI 命令；
- 响应式布局，支持键盘操作和移动端。

默认 API 地址是同源路径 `/api/sylph`。前端 route handler 从服务端环境变量
`SYLPH_TR_BACKEND_URL` 读取真实后端地址，并从 `SYLPH_TR_CONSOLE_TOKEN` 或
`SYLPH_TR_CONSOLE_TOKEN_FILE` 指向的仅令牌文件注入
Bearer token；token 不会打包或下发到浏览器。虚拟机和 Benchmark API
运行时，在线控制台可以通过该代理提交真实 Tamarin 任务；后端不可用时，
仍可复制 `sylph-tr benchmark run` 命令手动运行并导入结果。

代理默认只接受 Sites 平台转发的已登录用户标识；公开或匿名访问不能借代理
获得后端权限。纯本机开发且前后端都只监听回环地址时，可以在前端进程中显式
设置 `SYLPH_TR_PROXY_ALLOW_ANONYMOUS=1`。网络可见或托管环境不得启用该开关。

## Benchmark API

### 统一工作台视图

规范任务接口 `/api/generation-workflows/{id}` 现在返回
`workbench`（`sylph-tr.workbench/1.0`）。所有运行路径共用七个展示阶段、
当前活动说明和产物位置；后端从已经公开的任务记录生成只读视图。
实现位于 `runtime/storage/workbench_projection.py`，由规范任务序列化器统一加入。

前端优先使用这个视图，旧后端没有视图时兼容原有节点映射。
“可查看产物”只表示收到内容，不表示该阶段完成或验证通过。
未知节点不会自动补齐之前的阶段；排队、取消、预算耗尽与等待审核均不显示运行动效。
构建和 Tamarin 合并记录的节点明确显示“正在构建并验证协议”。

描述需求、填写协议草图、验证已有模型共用「输入 → 进度 → 结果」工作台。
运行页通过阶段导航查看模型输出、参考知识、草图和检查记录；结果页提供四个重点产物入口。
停止操作集中在运行工具栏，原任务重试放在失败结果中。
环境总览并入连接设置，独立知识检索、义务证书工具、基准实验和历史兼容路径集中在高级工具。
独立检索不再将内容写入旧生成表单；当前任务的知识使用以绑定调用记录为准。
已有模型验证继续使用 `/api/checks`，基准案例与语料自检保留不同的后端接口和结果范围。
验证任务从历史恢复时继续轮询；候选模型转入独立重验时清除旧文件及基准模式。
知识条目只有绑定成功调用且记录为实际送入提示词时才标记“已送入模型”。
候选内容标明模型、用户输入或主机生成来源；严格验收继续只读取原有
`unified_verdict`。展示视图不参与认证、不修改历史证据、不读取任意产物路径。
动效随真实活动启停，并遵循系统的减少动态效果设置。

相关验证：`test:workflow`、`test:strict-verdict` 与 Python
`tests/integration/test_workbench_projection.py`。

在仓库根目录启动。Windows 本地开发必须把当前工作树的 `src` 放在
`PYTHONPATH` 首位，避免误载另一份已安装的 Sylph-TR：

```powershell
$env:PYTHONPATH = (Resolve-Path '.\src').Path
$env:PYTHONUTF8 = '1'
python -m sylph_tr benchmark serve `
  --host 127.0.0.1 `
  --port 8788 `
  --repository-root . `
  --cases benchmarks/sylph_tr_legacy/cases `
  --artifacts-dir artifacts/benchmark-api `
  --allowed-origin http://localhost:3000 `
  --allowed-origin http://127.0.0.1:3000
```

Linux/VM 等价命令：

```bash
sylph-tr benchmark serve \
  --host 127.0.0.1 \
  --port 8788 \
  --repository-root . \
  --cases benchmarks/sylph_tr_legacy/cases
```

`POST /api/checks` 用于任意候选的通用检查，不需要案例 ID；
`POST /api/candidate-runs` 用于按案例契约进行隐藏 Oracle 评测。接口只接受
`.spthy`/`.zip` 文件、受控选项和（任务评测时）案例 ID，不接受任意命令、
文件路径或 Tamarin 参数。上传上限为 5 MiB；ZIP 仅允许 `.spthy` 文件，
会拒绝路径穿越、符号链接、加密文件和异常文件数量。每次运行使用独立目录，
评测结束后删除上传源码，报告保留在 VM 的 artifacts 目录中。

后端同时提供 `/api/obligation-graph` 与 `/api/obligation-attempts` 系列接口，
用于义务闭包、候选证据、可信检查器结果和最终证书。完整数学定义、失败关闭
不变量和请求结构见
[义务闭包超图：数学内核、证明与后端实现](../../docs/obligation-hypergraph.md)。

后端还提供自然语言生成桥接接口：

- `POST /api/generation-workflows` 与
  `GET /api/generation-workflows/{workflow_id}` 是统一 Job 接口。论文主链固定使用
  `workflow_kind=semantic_action`，页面直接消费其
  `pipeline` 只读投影、GraphRAG 路径、Tamarin 结果、义务 attempt 和最终
  `C_sys` 认证；轮询中的每个真实状态都会增量更新，而不是只在结束后刷新。
  `typed_dsl`、`semantic_v3`、`online` 和 `sketch` 只保留给历史结果与消融，
  不得为论文主端点提供独立成功真值。`/api/direct-generation-workflows` 仅保留为
  兼容别名。
- canonical Semantic Action workflow 支持 `provider=codex_app_cli`、
  `model=gpt-5.6-sol` 和
  `reasoning_effort=low|medium|high|xhigh`。该提供方使用当前 ChatGPT/Codex
  登录态，不读取 DeepSeek API key，并持久化独立调用证据。
  若本地网络阻断 Codex WebSocket、CLI 需要回退到 HTTPS，请把
  `timeout_seconds` 提高到 `600`；传输超时会失败关闭，不能记作模型或验证成功。
- `GET /api/generation-agent` 返回未来 AI Agent 需要遵守的输入/输出合约；
- `POST /api/generation-requests` 从自然语言、威胁模型、安全目标和建模备注
  创建生成请求，并返回 `prompt_bundle`、`source_sha256` 和 `input_sha256`；
- `POST /api/generation-requests/{request_id}/agent-result` 预留给受信 Agent
  回调。只有配置 `SYLPH_TR_AGENT_TOKEN` 后才会启用，且后端会重新计算
  `source_sha256`、`ir_sha256` 和 `model_sha256`，再进入后续检查/闭包认证。
- `POST /api/generation-requests/{request_id}/deepseek-run` 已废弃为兼容转发器：
  它只创建旧 typed-DSL workflow 并返回 workflow ID，不再拥有 ProtocolIR/
  RuleAST 生成、源码修复或 accepted 真值。生产页面不会调用它。
- `GET /api/history` 提供后端持久化、分页和类型/状态过滤的任务索引；
  localStorage 只缓存最近视图，刷新后会重新读取后端。

`/api/generation-requests` 保留为专家/兼容入口，不承担最终 accepted 真值；
普通用户应使用 generation workflow。RAG 图路径的权威边界固定为
`retrieval_context_only`，不能替代 Tamarin 证据或义务闭包。

正式 benchmark 必须设置 `benchmark_mode=true`、独立的
`evaluation_case_id` 和该任务全部资料的精确 `excluded_source_hashes`。后端还
必须配置独立语义保真信任库；任一条件缺失时拒绝创建任务。普通开发模式不会
冒充正式 benchmark，也不能把模型或前端自报的语义保真字段当作证明。

本地启用 DeepSeek：

```bash
DEEPSEEK_API_KEY=... \
DEEPSEEK_MODEL=deepseek-chat \
sylph-tr benchmark serve --host 127.0.0.1 --port 8788 --repository-root . --cases benchmarks/sylph_tr_legacy/cases
```

后端监听 `0.0.0.0` 时必须配置随机的 `SYLPH_TR_CONSOLE_TOKEN`，否则服务拒绝
启动。启动前端时配置相同 token，并保持变量没有 `NEXT_PUBLIC_` 前缀：

```bash
SYLPH_TR_BACKEND_URL=http://127.0.0.1:8788 \
SYLPH_TR_CONSOLE_TOKEN=... \
pnpm run dev
```

上面的本机开发命令若没有 Sites 登录上下文，还需显式设置
`SYLPH_TR_PROXY_ALLOW_ANONYMOUS=1`；该值只用于回环地址开发。

除 `/api/health` 和使用独立 checker/agent token 的受信回调外，后端接口都要求
Bearer token。`X-Sylph-TR-Client` 仅是客户端类型标识，不是认证凭据。

### 证据闭包工作台

页面末尾的“证据闭包认证”区域直接调用 `/api/obligation-graph` 和
`/api/obligation-attempts`。基本流程是：先加载固定超图，填写 source / IR /
model 三个 SHA-256 绑定，创建 attempt；随后可以为叶子义务记录 LLM 候选。
候选只会显示为 `candidate`，不会关闭义务。只有后端配置
`SYLPH_TR_CHECKER_TOKEN` 后，前端提交的受信 checker 证据才会写入账本并触发
闭包认证。

## 本地运行

需要 Node.js 22.13 或更新版本：

```bash
pnpm install --frozen-lockfile
pnpm run build
pnpm run test:rendered
```

项目以 `package.json` 的 `packageManager` 字段固定 pnpm；构建和测试脚本不再
隐式调用 npm。完整工程分层见
[工程基线说明](../../docs/engineering-baseline.md)。

开发服务器使用 `pnpm run dev`。

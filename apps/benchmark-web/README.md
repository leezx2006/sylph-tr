# Sylph-TR Benchmark Console

Sylph-TR benchmark 的 Web 前端，用于浏览协议语料、漏洞变体和四层验证基线，
直接上传 LLM 生成的 Tamarin 代码进行评测，以及生成本地 Tamarin 运行命令。

完整操作说明见
[Benchmark Console 使用手册](../../docs/benchmark-web-manual.md)。

当前结果页、需求保存与刷新恢复的操作见[结果解释与需求修改](RESULTS-AND-REVIEW.md)。
当前请求、响应、能力边界与取消／下载行为见[当前接口与页面操作](CONTRACT-ALIGNMENT.md)。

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

本机页面已取消前端登录。默认 `SYLPH_TR_PROXY_AUTH_MODE=local` 仅允许前端与
后端都使用回环地址，不需要浏览器口令或会话 Cookie。它不适用于共享或远程部署；
托管部署必须显式使用 `platform`，并由受信入口提供已验证的用户身份。
代理始终要求服务端后端密钥。旧会话 Cookie、`SYLPH_TR_LOCAL_SESSION_TOKEN`、
`SYLPH_TR_LOCAL_AUTO_LOGIN` 和 `SYLPH_TR_PROXY_ALLOW_ANONYMOUS` 均不授予访问权限。
旧 `/api/sylph/local-session` 返回 410，不再建立会话。

所有代理写请求必须使用 `application/json`，且 `Origin` 必须与当前
页面的协议、主机和端口完全一致。不同本机端口也不例外；缺少 Origin 的脚本应
使用后端有鉴权的 API，不应借本机页面代理。若提供 Fetch Metadata，
`Sec-Fetch-Site` 必须为 `same-origin`，写请求不接受导航或 `no-cors` 模式。

代理将客户端取消信号传给上游 fetch 和响应读取，并限制一次 HTTP 交换的总等待。
默认上限 180 秒，`capability-smokes` 保持 600 秒；可用
`SYLPH_TR_PROXY_TIMEOUT_MS` 显式设置 1 到 600000 毫秒的整数，非法配置拒绝请求。
客户端取消返回 499，代理截止时间返回 504。两者都只停止 HTTP 等待；异步工作流
如已持久化，仍需通过对应 `/cancel` 接口取消，代理不会自动重试或发送取消请求。

## Benchmark API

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
  `workflow_kind=semantic_action`，页面读取需求、检索投递、动作计划、修复与验证的
  公开投影，以 `unified_verdict` 展示当前后端严格判定；执行结束和旧端点字段
  不能代替验收。创建、取消及恢复运行中任务后，页面持续只读查询当前状态。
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

本机打开页面即可连接，无需登录。可使用仓库的回环地址启动器，或在开发服务的
服务端环境中配置 `SYLPH_TR_CONSOLE_TOKEN_FILE` 指向已有后端令牌文件。
开发 Worker 支持该文件配置；生产密钥仍须在运行时注入，不写入构建工件。
缺少密钥时页面显示连接配置错误，不要求用户在浏览器输入密钥。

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

修改后运行 `pnpm run typecheck`、`pnpm run lint` 和 `pnpm test`。
正式 `test:local-session` 入口包含代理的同源写入、取消和截止时间回归；这些测试
使用合成后端令牌与受控 fetch，不会向真实后端创建任务。lint 将警告也作为失败处理。

开发服务器使用 `pnpm run dev`。

## 协议审核工作台

工作台的布局参考 [TamarinAgent 的公开界面](https://github.com/laplace1002/TamarinAgent#ui-preview)，
在现有组件上独立实现。左侧是唯一的工作流导航：协议输入、六类需求审核、保存确认、
生成设置、运行产物及最终验收。输入页只展示原文与提取入口，模型设置与启动操作集中在生成设置页。
审核时每次展示一个类别、一个对象，右侧显示该对象对应的已保存引文与相关诊断；
对象、类别和页面切换不会卸载编辑器。普通查看运行历史后返回也会保留未保存的修改。
保存与确认集中展示修改依据、差异和确认动作，继续沿用原有版本绑定与后端验收规则。
窄屏将工作流收为可展开菜单，将对象依据移至字段下方。独立研究工具保留在侧栏折叠区。

`pnpm run test:browser-workbench` 对已启动的本地构建检查页面隔离、编辑保留、保存失败、键盘导航及
1440 / 1280 / 768 / 390 像素布局。设置 `SYLPH_PLAYWRIGHT_PATH` 为已安装 Playwright 的目录、
`SYLPH_CHROME_PATH` 为 Chromium 浏览器可执行文件、`SYLPH_UI_EVIDENCE` 为输出目录；
`SYLPH_UI_FIXTURE` 为含 `parent` 和 `failed` 的公开审核测试样例 JSON。
`SYLPH_UI_ORIGIN` 默认 `http://127.0.0.1:3000`。该检查拦截 API 请求，截图仅为离线界面证据。

# 需求解译自动修复

需求审核页沿用同一份六类信息与局部修改范围。选择字段并授权有限轮数、调用次数及总时间后，
“自动修复提取问题”会逐轮提交受限补丁、完整复查并展示历史差异。来源未知交给用户补充，
不支持项保留；输出仍是待确认草案。任务编号可用于只读恢复进度，中断执行需明确授权按原
剩余预算恢复。取消、返回父版本及普通人工编辑继续可用。调用数和 token 观察值均不代表金额上限。
接口、预算、恢复和审核边界见[完整合同](../../docs/development/requirement-auto-repair.md)。


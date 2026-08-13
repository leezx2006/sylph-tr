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

默认 API 地址是 `http://127.0.0.1:8788`。虚拟机和 Benchmark API
运行时，在线控制台可以通过本机端口转发提交真实 Tamarin 任务；后端不可用时，
仍可复制 `sylph-tr benchmark run` 命令手动运行并导入结果。

## Benchmark API

在仓库根目录启动：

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

- `GET /api/generation-agent` 返回未来 AI Agent 需要遵守的输入/输出合约；
- `POST /api/generation-requests` 从自然语言、威胁模型、安全目标和建模备注
  创建生成请求，并返回 `prompt_bundle`、`source_sha256` 和 `input_sha256`；
- `POST /api/generation-requests/{request_id}/agent-result` 预留给受信 Agent
  回调。只有配置 `SYLPH_TR_AGENT_TOKEN` 后才会启用，且后端会重新计算
  `source_sha256`、`ir_sha256` 和 `model_sha256`，再进入后续检查/闭包认证。
- `POST /api/generation-requests/{request_id}/deepseek-run` 由后端主动调用
  DeepSeek OpenAI-compatible Chat Completions。后端先生成并校验 Protocol
  IR，再以已验证 IR 生成 Tamarin；无效 IR 失败关闭，不会进入代码阶段。
  返回结果包含 `confirmed_ir`、`ir_validation` 和 `generation_pipeline`，页面会
  展示两个阶段及 IR hash。该接口只读取后端环境变量 `DEEPSEEK_API_KEY`，不会
  把 key 暴露给浏览器。

本地启用 DeepSeek：

```bash
DEEPSEEK_API_KEY=... \
DEEPSEEK_MODEL=deepseek-chat \
sylph-tr benchmark serve --host 127.0.0.1 --port 8788 --repository-root . --cases benchmarks/sylph_tr_legacy/cases
```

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

# Sylph-TR Benchmark Console

Sylph-TR benchmark 的 Web 前端，用于浏览协议语料、漏洞变体和四层验证基线，
直接上传 LLM 生成的 Tamarin 代码进行评测，以及生成本地 Tamarin 运行命令。

完整操作说明见
[Benchmark Console 使用手册](../../docs/benchmark-web-manual.md)。

## 功能

- 展示 7 个参考案例、6 个最小漏洞变体和四层验证链；
- 按安全性质筛选协议案例并查看变体缺陷；
- 检测 Benchmark API、Sylph-TR、Tamarin 和语料是否完整连通；
- 提供自然语言协议输入入口，创建稳定的 LLM-to-Tamarin 生成工作流；
- 读取当前生成接口合约，并对 health / generation-contract /
  obligation-graph 三条前后端链路做连接性自检；
- 可视化 LangGraph-style 生成工作流，展示 generate / check /
  retry_or_repair / accept / reject 的条件边和当前共享状态；
- 可选提交候选盲的 Paper A 独立语义合约与双盲标注证据，选择
  `detect_only` 或 `feedback`，并展示 Paper A 认证、Paper B 主链状态以及
  Tamarin parse/wellformed transcript 哈希；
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

后端还提供唯一的自然语言生成接口：

- `POST /api/generation-workflows` 与
  `GET /api/generation-workflows/{workflow_id}` 是规范生成主链。页面直接消费其
  `pipeline` 只读投影、GraphRAG 路径、Tamarin 结果、义务 attempt 和最终
  `C_sys` 认证；若请求携带 `semantic_adequacy_contract`，页面还会消费后端重算的
  `paper_a_certification` 与 `tamarin_frontend_attestation`。轮询中的每个真实
  状态都会增量更新，而不是只在结束后刷新。
- `GET /api/generation-contract` 返回规范工作流的输入、输出、阶段和确定性编译
  合约；
- 旧 generation-request、外部 Agent 回调和 DeepSeek 转发接口均已删除；
  生产页面只调用规范 Typed DSL workflow。
- `GET /api/history` 提供后端持久化、分页和类型/状态过滤的任务索引；
  localStorage 只缓存最近视图，刷新后会重新读取后端。

`/api/rag/retrieve` 是只读的专家检索入口，不承担最终 accepted 真值。
RAG 图路径的权威边界固定为
`retrieval_context_only`，不能替代 Tamarin 证据或义务闭包。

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

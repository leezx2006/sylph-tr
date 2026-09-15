# Sylph-TR 统一生成主链

> 2026-08-15 更新：规范入口已经迁移到非 Lambda 的 `ProtocolIntent + TypedProtocolStateMachine`。下文中旧 ProtocolIR/模型 RuleAST 路径只描述兼容层；当前真实链路及验收证据以 [typed-dsl-acceptance-20260815.md](typed-dsl-acceptance-20260815.md) 为准。

本文描述生产代码中自然语言到 Tamarin 的唯一规范主链。HTTP 层不决定验证或接受；`pipeline` 是从真实工作流状态即时推导的只读投影，不是第二份状态。

## 真实执行链

```mermaid
flowchart LR
    A["POST /api/generation-workflows"] --> B["输入规范化与 input SHA-256"]
    B --> C["RequirementAnalysis + 确定性校验"]
    C -->|通过| D["Hybrid RAG 种子召回"]
    D --> E["确定性 GraphRAG 1–2 跳扩展"]
    E --> F["ProtocolIntent + Typed Protocol DSL"]
    F --> G["知识流 + 状态生命周期强约束"]
    G --> H["后端确定性 Plan + RuleAST + PropertyAST"]
    H --> I["确定性 .spthy 渲染"]
    I --> J["源码/IR/Plan、变量来源、状态生命周期约束门"]
    J -->|通过| K["Tamarin 目标检查 + 完整回归"]
    J -->|失败| L["注册模板 + 动态槽位 + hash-bound typed patch"]
    K --> M["VOST AND-OR DAG 与机器诊断"]
    M -->|开放义务且有预算| L
    L --> D
    K --> N["可信 checker 证据写入 ObligationService"]
    N --> O["重新计算义务闭包 C_sys"]
    O -->|认证| P["accepted=true"]
    O -->|缺证/冲突/超时/预算耗尽| Q["rejected/failed"]
```

RequirementAnalysis 是 LangGraph 的首个显式处理节点；它先通过确定性校验，工作流才执行基础义务检索和它给出的多查询检索计划。两类结果进入同一生成上下文。任一确定性上游校验失败时，后续源码生成或 Tamarin 调用不会发生。

## 集成矩阵与唯一真值

| 模块 | 消费 | 产生 | 真值所有者 | 生产调用者 |
|---|---|---|---|---|
| `ObligationGuidedLangGraph` | 规范化输入、预算、服务回调 | 执行状态、历史、候选选择 | Workflow | `/api/generation-workflows` |
| Requirement/Intent/DSL 校验器 | LLM 候选与上游工件 | 违规代码、稳定哈希 | 确定性约束门 | 规范工作流 |
| `HybridTamarinRetriever` | 查询、义务、类别 | 融合命中、语料哈希 | RAG（候选上下文） | 工作流、`/api/rag/retrieve` |
| `DeterministicGraphRag` | Hybrid 种子、模型目录结构边 | 有界路径、graph hash、重排分数 | RAG（候选上下文） | Hybrid RAG |
| typed compiler / knowledge / lifecycle | Typed DSL | Plan、RuleAST、PropertyAST、`.spthy` 与静态报告 | 确定性约束门 | 规范工作流 |
| Tamarin verifier | 通过静态门的 `.spthy` | 五类机器结果 | Tamarin | 工作流、检查与评测入口 |
| `VostSearchStore` | 证明状态、typed patch、验证结果 | DAG、缓存、修复轨迹 | 搜索存储 | 工作流、test-time search |
| `ObligationService` | 固定图、工件绑定、可信证据 | 叶状态、闭包、`accepted` | 接受真值 | 工作流、专家证据入口 |
| HTTP handler | JSON、鉴权头 | 调度与只读投影 | 无业务真值 | 客户端 |

知识库命中、LLM 自述和搜索分数均不是证明。`accepted` 只从义务服务证书重算，并再次核对输入、绑定 IR、模型和义务图哈希。

## 接口分层

| 类型 | 接口 | 语义 |
|---|---|---|
| 规范主链 | `POST /api/generation-workflows`、`GET /api/generation-workflows/{id}` | 唯一自然语言生成、验证、修复、闭包入口 |
| 已有模型验证工具 | `POST /api/checks`、`GET /api/runs/{id}` | 对已有 `.spthy` 运行共用 Tamarin 检查器 |
| 评测入口 | `POST /api/runs`、`POST /api/candidate-runs` | benchmark/oracle 评测；holdout 与普通生成检索隔离 |
| 专家/兼容/可信边界 | `/api/rag/retrieve`、`/api/generation-requests`、`/api/obligation-attempts` | 单模块调试、外部 agent 回调或可信证据提交 |
| 持久历史 | `GET /api/history?limit=&cursor=&type=&state=` | 后端快照的安全分页索引；浏览器存储仅为缓存 |

`/api/generation-requests/{id}/deepseek-run` 仅作兼容转发：返回 `deprecated=true`、`forwarded=true` 和规范 workflow ID。它没有生成器、源码修复器或 accepted 真值；旧 RuleAST/直接源码字段不会进入生产主链。

## 工件哈希链

1. 规范化输入以 canonical JSON 计算 `input_sha256`，原始自然语言另有 `source_sha256`。
2. RequirementAnalysis、ProtocolIntent、Typed DSL、TamarinPlan、RuleAST 和 PropertyAST 都使用同一 canonical JSON 哈希实现。
3. 确定性渲染的完整源码计算 `model_sha256`；真实 Tamarin 报告另有 `verification_report_sha256` 并绑定该源码。
4. Hybrid RAG 返回 `corpus_hash`；知识库 GraphRAG 与 protocol semantic graph 分别公开独立 hash。
5. 义务尝试保留原有核心三工件绑定，同时 workflow 扩展绑定完整编译链、报告和图版本；accepted 前逐项重算。
6. typed patch 绑定父源码哈希；修复后重新执行静态门、目标验证和完整回归。
7. 重启恢复 accepted 工作流时再次核对证书与工件；漂移一律恢复为 rejected。

工作流快照使用同目录临时文件、`fsync` 和原子替换，且不保存 API key、agent token 或 checker token。

## GraphRAG 与义务超图边界

GraphRAG 使用 `knowledge_graph` 命名空间，只从模型目录的确定性解析结果扩展：`Rule-PRODUCES->Fact`、`Fact-CONSUMED_BY->Rule`、`Rule-EMITS->Action`、`Action-SUPPORTS->Lemma` 以及 `Model-CONTAINS->结构节点`。扩展最多 2 跳，每节点与总节点均有限额；结果按种子分数、距离、关系、来源可信度和义务相关性重排，并保留 `graph_paths` 与 graph hash。

义务超图属于证书内核，命名空间和权限边界不同。只有可信 checker 提交且绑定同一图和工件哈希的 evidence 才能关闭叶义务；知识图路径永远不能关闭义务。

## 失败关闭条件

以下情况均不能 accepted：上游结构校验失败；变量来源、生命周期、槽位或补丁差分失败；Tamarin 为 falsified、timeout、parse error、unknown 或工具错误；目标验证后完整回归失败；修改冻结 PropertyAST；模板未注册或父哈希不匹配；证据缺失/冲突/漂移；任一搜索预算耗尽。

`pipeline.stages[*].status` 只投影 `execution_events`（节点、起止时间、输入/输出 hash、状态和路由原因），不再根据字段存在猜测。Tamarin 结果保持为 `accepted / verified / falsified / parse_error / wellformedness_error / timeout / unknown / tool_error / dependency_unavailable / constraint_rejected`。

`/api/health` 的 `capabilities.status_matrix` 分开显示 `supported`、`configured`、`dependency_ready` 与 `functionally_verified`。后者必须来自持久化真实运行 evidence；健康检查本身不会调用付费模型。未加载本地 adapter 时固定公开 `adapter_loaded=false`。

## 验证命令

本地确定性测试不会调用 DeepSeek：

```powershell
$env:PYTHONPATH='D:\sylph-tr\src;D:\sylph-tr\.venv-vector\Lib\site-packages'
$env:SYLPH_TR_VECTOR_MODEL_CACHE='D:\sylph-tr\knowledge_base\vector_store\model_cache'
$py='C:\Users\Leezx\.cache\codex-runtimes\codex-primary-runtime\dependencies\python\python.exe'
& $py tools/testing/run_test_group.py check
& $py tools/testing/run_test_group.py core
& $py tools/testing/run_test_group.py search
& $py tools/testing/run_test_group.py vector
& $py tools/testing/run_test_group.py api
```

真实工具检查与服务启动：

```powershell
sylph-tr benchmark doctor --json
sylph-tr benchmark serve --host 127.0.0.1 --port 8788
# VM 注册与运行状态（按实际 VirtualBox 安装路径调整）
& 'D:\virtualbox\VBoxManage.exe' list vms
& 'D:\virtualbox\VBoxManage.exe' list runningvms
```

## 当前未自动完成

- 自然语言是否等于用户真实意图仍需人工确认、独立复核或形式化需求锚；系统只能证明相对于已确认 IR 的条件结论。
- timeout/unknown 不能自动转为数学否定，因此失败关闭。
- GraphRAG 只使用现有确定性结构边；未来可增加跨模型协议族、密码原语和威胁能力边，但这些仍不能成为证明边。
- 自动化验收不调用付费 DeepSeek；真实模型准确率需要用户授权后运行配对 benchmark。
- Windows 不安装第二套 Tamarin；正式证据由 `linux` VM 的 Tamarin 1.12.0 后端产生。自然语言解释仍属于显式假设边界，`O_anchor` 的 hash 一致不能被描述为语义证明。

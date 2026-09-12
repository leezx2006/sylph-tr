# Sylph-TR 强类型 DSL 升级与验收（2026-08-15）

## 总体结论

生产入口 `POST /api/generation-workflows` 已改为非 Lambda 强类型协议状态机主链。LLM 只提出 `ProtocolIntent` 和 `protocol_dsl`；后端验证 DSL 并确定性生成 Plan、RuleAST、PropertyAST 与完整 `.spthy`。四类编译器 fixture 已由虚拟机中的 Tamarin 1.12.0 真实验证。

系统尚不能判定为“普通用户可直接稳定使用”。三次真实 DeepSeek 工作流都正确 fail-closed，但没有获得 accepted：第一次在 DSL schema，第二次在 requirement analysis，第三次在 source constraint gate。第三次失败促成了三项新的前置约束；40 案例效果集已冻结但尚未运行，生产开放权重 adapter 也尚未完成 GPU 训练与独立 test/OOD 对比。

## 唯一生产主链

```mermaid
flowchart LR
    A["NaturalLanguageInput"] --> B["RequirementAnalysis"]
    B --> C["Design RAG / GraphRAG"]
    C --> D["ProtocolIntent"]
    D --> E["TypedProtocolStateMachine"]
    E --> F["DSLValidation"]
    F --> G["KnowledgeFlow"]
    G --> H["StateLifecycle"]
    H --> I["Deterministic Plan / RuleAST / PropertyAST / Renderer"]
    I --> J["StaticConstraintGate"]
    J --> K["Real Tamarin"]
    K --> L["Audit / ObligationClosure"]
    J -->|"safe finite option"| M["DSL CEGIS"]
    K -->|"failed"| M
    M --> C
    L --> N["Accept / Reject"]
```

兼容的 `two_stage`、`structured_cot`、`vost_cot` 名称仍可作为请求选项，但规范 workflow generator 全部路由到同一 typed DSL 编译器；它们不再拥有独立 accepted 真值。

## LLM 与后端边界

LLM 仍负责：需求的结构化建议、协议意图、受限 DSL 候选。LLM 不再负责：Tamarin source、RuleAST、PropertyAST、fact/rule/lemma 名、arity、变量前缀、timepoint、builtin、theory envelope、补丁正文或证书。

确定性编译器以 canonical JSON 为输入；字段重排不改变 DSL hash 和源码，语义字段变化会改变源码 SHA-256。源码在 constraint gate 中重新编译并逐字节比较，任何手改都失效。

## 核心实现

- `generation/protocol_dsl.py`：版本化 schema、typed term、知识流、生命周期、性质编译和确定性 renderer。
- `generation/dsl_repair.py`：稳定 failure taxonomy、有限选项、唯一安全修复和严格收缩检查。
- `obligations/workflow.py`：LangGraph 新工件、DSL gate、机器 repair 回环、证书闭包。
- `benchmark/server.py`：规范 DeepSeek prompt、精确 RAG 上下文 hash、统一 workflow、公开工件/hash。
- `rag/graphrag.py`：协议语义图、路径、graph hash、rerank contribution。
- `training/pipeline.py`：五类任务 schema、provenance/license、family split、泄漏门、SFT/preference 导出与真实低秩 CPU smoke。

## 真实 Tamarin 证据

环境：Tamarin 1.12.0，Maude 3.5.1。命令形状：

```bash
/home/leezx/.local/opt/tamarin-1.12.0/tamarin-prover FILE.spthy --quit-on-warning --prove
```

| Fixture | Source SHA-256 | return code | exists-trace | all-traces |
|---|---|---:|---|---|
| challenge response | `543f6dd6329d8acabbce520bfe90c55600990af8aa58020d55717c0646a72073` | 0 | verified, 5 steps | verified, 3 steps |
| symmetric encryption | `9fdc3c3551568014bbfe39012d40fcd6bfdb9e708eefea4153b4604ad9092df3` | 0 | verified, 5 steps | verified, 5 steps |
| public-key encryption | `00efc6cd0c49f94d548fd551d9d1b8fd176dd2061fda17fd387adbb1d1684f2b` | 0 | verified, 5 steps | secrecy verified, 4 steps |
| signature authentication | `6c1664939c6e160d874fd1e56cf52a1b100cc7ccf018f81ff01f5ecf12e2e956` | 0 | verified, 6 steps | verified, 5 steps |

原始源码、日志和 manifest 位于 `artifacts/real-tamarin-typed-dsl-20260815/`。第一次真实运行曾全部 well-formedness 失败，随后修正自由角色变量、公钥/私钥关联和签名内建 `true`；表中仅列修复后的真实结果。

## DeepSeek 真实实验

共执行 3 个 workflow、10 次可确定的模型调用。已记录的两次 DSL 调用为 26,965 tokens；旧失败快照未保存 usage，因此总 tokens 只能报告为大于等于 26,965，不能伪造精确值。

| Workflow | 结果 | 最远阶段 | 真实发现 |
|---|---|---|---|
| `b8a4550ec40c440b86df343c` | failed | protocol_dsl | 非法连字符 identifier、虚构 `event_order` kind；prompt schema 后续收紧 |
| `23f113d7a516464684f99f5d` | failed | requirement_analysis | 本地 Delivered 事件 receiver=null；新增仅在显式 local/no-receiver 证据下的唯一规范化 |
| `81a9c02929624185a034df95` | rejected | constraint_gate | RAG 已注入、DSL/编译器通过，但 witness 漏 `SendM`；并发现 receive destructor、两个死状态，现均前移到 DSL gate |

第三个任务的 RAG context SHA-256 为 `f6af0feed7fa69f6e5f6780305f503df0a4a70f27d91879aa2c3b2a23a18cb2e`，协议语义图 hash 为 `0c7a5d99aacbaed02d0989378db37046265df0503ac3dbba56a7e986963d5afb`，后端编译 source hash 为 `5abaa7be384c1032ab964c804002834517fef227264c44f3104bbb6c0bbe753e`。该候选没有进入 Tamarin，也没有 accepted。

## 训练与效果评测

训练任务覆盖 `IntentParse`、`DSLFill`、`DiagnosticClassify`、`RepairSelect`、`CandidateRank`。Qwen2.5-Coder-1.5B-Instruct 固定到 revision `2e1fd397ee46e1388853d2af2c993145b0f1098a`。CPU 低秩 smoke 实际执行 100 steps，loss 从 1.608780 降到 0.076195，checkpoint SHA-256 为 `9907e4a40bf855660243c6141cbb875f3b4289926624c4f5babf8ffa72a97f73`，保存、重载和推理均成功；这是训练管线 smoke，不是生产 adapter 效果结论。

40 案例快速效果集位于 `benchmarks/effectiveness/typed-dsl-evaluation-v1.json`，dataset SHA-256 为 `e33f647887f58069f16ca0a46c49ce5cda328f4408066758f256eb1e06ce6a53`，包含 8 个家族、dev/test/OOD = 10/20/10，明确禁止进入训练、RAG 和 benchmark oracle。它尚未执行，不能报告新系统 strict success 或 adapter 优于 base。

## 模块作用验收矩阵

| 模块 | 正向证据 | 负向/消融证据 | 结论 |
|---|---|---|---|
| Typed DSL | 四类 fixture 编译并过真实 Tamarin | unknown term、key owner/type、fresh owner、私钥泄漏、destructor receive 被拒 | 通过 |
| Knowledge flow | exact def-use 与角色 known-before/after | 删除 receive binding、缺显式 key requirement 失败 | 通过 |
| State lifecycle | challenge state producer→consumer | 删除 payload、无 producer、死线性状态失败且早于 Tamarin | 通过 |
| Compiler | 重复/字段重排字节一致 | 改语义 hash 变化、手改 source 被 gate 拒绝 | 通过 |
| Property compiler | 后端生成 timepoints/order/lemma | 删除 action、漏 honest action、旧 source/hash 失败 | 通过 |
| RAG | 真实 workflow 8 hits 进入模型上下文并留 content hashes | 同模型 paired disabled/enabled 尚未付费执行 | 部分通过 |
| GraphRAG | 固定 seed counterfactual 改变排序并给出路径/贡献；真实 DSL 有图 hash | 禁用 rerank 排序不同，且图无证书写权限 | 通过 |
| CEGIS | dropped state payload 有唯一机器修复、0 模型调用、约束严格收缩 | key-owner 歧义无安全 option 并返回 upstream ambiguity | 通过（真实 Tamarin 修复闭环尚未单独跑） |
| Obligation closure | fake 工作流正向证书和恢复绑定测试 | 删除规则/action/lemma、源码漂移、旧证书、RAG 伪证据均 fail-closed | 通过（正向 workflow 使用 fake generator；证书内核为真实代码） |
| Adapter | 实际 optimization/save/reload/inference smoke | 仅 5 条训练 smoke；无独立 test/OOD 严格成功比较 | 部分通过 |
| Proof search | 代码与 fake verifier 回归通过，入口位于静态 gate 之后 | 未做四 fixture 的 standard/enhanced 真实 paired timing | 部分通过 |
| API/LangGraph | 规范入口真实执行 requirement→retrieve→DSL→gate | 三个付费任务在各自错误处 fail-closed | 通过（可用性效果失败） |
| 前端 | 浏览器显示 VM Tamarin/RAG/DeepSeek readiness；九区可访问；console 0 error | 外部 API workflow 不能导入本地历史；异常 UI 已由渲染/API 测试覆盖，未逐一浏览器注入 | 部分通过 |

## 部署

虚拟机当前 release：`/home/leezx/sylph-tr-releases/20260815-032803`；`/home/leezx/sylph-tr-runner` 原子指向该 release，systemd user service `sylph-tr-benchmark-api.service` 为 active。旧 release `20260815-010311` 保留作回滚。首次硬链接部署尝试未切流并保留为 `20260815-032803.failed`，随后使用独立副本成功部署。

最终发布后在该 release 内执行 DSL、需求分析、GraphRAG 与真实 Tamarin 集成测试，共 20 项，20/20 通过，耗时 72.972 秒。宿主机端口转发 `http://127.0.0.1:8788/api/health` 与虚拟机本地健康接口均返回 `status=ok`；Tamarin 1.12.0、RAG 和 DeepSeek readiness 为 true，健康能力表已公开 typed DSL、确定性 DSL 编译器、知识流门、生命周期门、有限 DSL CEGIS 与协议语义 GraphRAG。

## 当前瓶颈与下一步

1. 用冻结 40 案例集运行 randomized paired evaluation，优先比较 typed DSL、+design RAG、+CEGIS；完整保留失败分母与 usage。
2. 收集 DSL 失败分布，扩充机器安全 repair，但禁止把语义歧义自动“修好”。
3. 在 GPU 上训练固定 revision 的真实 QLoRA adapter，并只用 test/OOD strict end-to-end 指标判断是否优于 base。
4. 对已经 wellformed 的同一模型做 standard/enhanced Tamarin proof-search 配对，避免与模型生成混算。
5. 增加后端 workflow 全局历史/按 ID 导入，使外部 API 创建的真实任务可在前端刷新恢复。

因此：DSL 已真实替代 LLM RuleAST；知识流和生命周期会阻止非法候选；编译器字节确定；PropertyAST 由后端生成；RAG 确实进入 DSL 上下文；GraphRAG 能改变排序；CEGIS 能修固定静态失败；四类最终代码经过真实 Tamarin。adapter 是否优于 base、完整系统 strict success 是否提升仍没有证据。当前不存在已知能绕过证书闭包而 accepted 的非法路径，但自然语言端到端成功率仍不足以面向普通用户。

## 2026-08-15 统一主链增量验收

本节是后续增量证据；若与上文旧快照冲突，以本节为当前实现状态。

- 生产自然语言入口已统一为 `/api/generation-workflows`。兼容 `/api/generation-requests/{id}/deepseek-run` 只创建规范 workflow，返回 `deprecated=true`、`forwarded=true`，源码中的不可达旧生成器已删除。前端只有一个“运行规范 Typed DSL 工作流”动作。
- RequirementAnalysis 只允许被非空且重新验证、hash 一致的替代工件覆盖；空值和字段缺省均保留原状态。pipeline 只使用 `execution_events`，不再按字段存在性猜测执行情况。
- workflow acceptance 会重新绑定 input、RequirementAnalysis、ProtocolIntent、DSL、TamarinPlan、RuleAST、PropertyAST、源码、Tamarin 报告、RAG corpus、知识图、协议语义图和义务图 hash。
- 每个 DeepSeek HTTP attempt 都进入统一 ledger。付费 workflow `6d7b1702a28e44a6a985d17b` 有 4 次调用、4 条 usage，prompt/completion/total/cached tokens 分别为 36,618 / 7,855 / 44,473 / 14,208。该 workflow 在 typed DSL gate fail-closed，`accepted=false`。
- 对该 workflow 最后候选的免费确定性重放发现并修复两个 schema 接线问题：公开 role constant 可作为显式知识；无歧义 `agent.name` alias 会规范化为 `agent.role`，未知 role 仍被拒绝。重放的 DSL hash 为 `75c376310f307879c712a52a7b8572c603d6df5caaabcaf1cd32bc8f56f4ea10`，源码 hash 为 `6192b7d3e252b6c9c6cb617824e85d579db70514ad948fe6213ed7b6befe014c`。
- 重放 Tamarin job `b2bd570edb1d415e` 的语法和 exists-trace 通过，但 `auth_complete` 被 falsified；原因是模型将 correspondence 事件方向写反。系统没有改写安全目标、没有颁发证书。这是一次真实的端到端负向证据。
- 最终 release 的正向 Tamarin smoke 为 job `3a2718d25e3e460e`，源码 hash `543f6dd6329d8acabbce520bfe90c55600990af8aa58020d55717c0646a72073`；syntax、exists-trace `executable` 和 all-traces `alice_authenticates_challenge` 均通过，return code 0。
- 真实 Tamarin 负向证据还包括 parse error job `84f09caf868e4e0c`、falsified job `3ad1e9ed005d4bbe`，以及语义忠实度反事实 jobs `d1efee1dcdde41f9` / `85795510013f44b1`。后二者都能通过 Tamarin，但篡改源码被 DSL/source binding gate 拒绝，说明 Tamarin proof 不能替代语义锚定。
- 有限 CEGIS 的真实闭环使用修复 `state_payload.append_unique_v1:f899ad36e68a7aa8`，修复后 Tamarin job `3b0c32cc22ba411c` 通过，并由义务 attempt `7ee8ddd3e7334fa0aad4e683` 接受。线上 readiness 仍保持 `functionally_verified=false`，因为该实验不是持久化的 API generation workflow，系统不把离线实验自动冒充线上证据。
- capability status matrix 现在区分 supported、configured、dependency_ready 和 functionally_verified。普通 workflow 即使包含 search DAG 字段，也不能成为 verifier-guided search 的功能证据。adapter 仍为 `adapter_loaded=false`。
- `/api/history` 提供持久化、分页、类型和状态过滤；浏览器刷新后可恢复后端 workflow、request、Tamarin job 和 obligation attempt，并可按 ID 导入。
- 浏览器验收确认：唯一生产入口、付费 workflow 详情、真实事件 timeline、完整模型 usage、能力证据矩阵和后端历史均可见；浏览器 console error 数为 0。

最终部署为 `/home/leezx/sylph-tr-releases/20260815-205000`，`/home/leezx/sylph-tr-runner` 原子指向该目录，systemd user service 为 `active`，宿主机 `/api/health` 返回 `ok`。旧 release `20260815-032803`、`20260815-203300`、`20260815-203900` 均保留。最终本地测试为 Python 282/282 通过（另 1 项预期跳过），前端 build、lint 和 2/2 渲染测试通过。

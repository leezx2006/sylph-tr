# Executable Protocol Operator 重构审计与验证记录（2026-09-02）

## 结论摘要

本轮没有把 12 个算子目录项全部宣称为端到端能力。当前已完成并由真实 Tamarin 验证的是一个纵向切片：

`fresh_challenge + signed_transcript_authentication + linear_state_transition + commit_after_peer_evidence`

该切片由主机确定性生成 Message/State/Semantic Action IR，每个动作绑定算子来源；随后经过现有唯一 Semantic Action kernel、逐规则 Rule Seal、静态 Tamarin 检查、可执行性证明和注入一致性证明。没有自动签发独立语义保真证据，因此正确终态是 `semantic_fidelity_required`，不是严格成功。

其余 8 个首批算子当前具有版本化合同、typed composition ports 和确定性片段构造器，但尚未各自形成完整 Requirement AST → Tamarin 端到端 composer。它们只能计为“可执行算子基础设施”，不能计为“已认证协议生成能力”。

## 修改前现状审计

| 检查项 | 源码证据 | 审计结论 |
|---|---|---|
| 正式草图库 | `knowledge_base/semantic_sketches-v3`；`semantic_protocol_sketch.py::semantic_rag_catalog` | v3 单元主要是检索提示和固定族模板，不直接构造通用 Action IR。 |
| RAG 进入点 | `semantic_action_rag.py::build_semantic_action_retrieval`；`server.py::_execute_semantic_action_workflow` | 检索结果原先作为 Requirement/Action prompt 文本进入模型，只有 recommendation 权限。 |
| 确定性边界 | `semantic_action_plan.py::compile_semantic_action_plan` | 负责作用域、来源、状态生命周期、事件守卫及 DSL 投影。 |
| Rule Seal/Tamarin 边界 | `semantic_action_pipeline.py::run_semantic_action_pipeline` | 编译后逐规则 Seal，再静态检查，再分别运行全部 Tamarin 引理。 |
| 修复循环 | `server.py::_execute_semantic_action_workflow` | 旧路径会在 Requirement repair、全局 Action regeneration 和局部 step patch 间消耗模型调用；高难样本可在到达 Rule Seal 前耗尽预算。 |
| Web/benchmark 主入口 | Web `startSemanticActionWorkflow` 与盲测工具都提交 `workflow_kind=semantic_action` | 主链统一；`typed_dsl`、`online`、`sketch`、`semantic_v3` 仍为兼容/消融入口，不应拥有论文成功真值。 |
| 成功端点 | `SemanticActionWorkflowPayload.public_dict` | 仍为 `semantic_fidelity_passed AND executability_proved AND security_goal_proved`。 |

## 本轮实现

1. `executable_protocol_operator.py` 定义 12 个版本化算子、closed selection schema、组合诊断、算子来源和回滚判定。
2. `schemas/executable-protocol-operator.schema.json` 冻结 public schema；构建器验证并导出 hash-bound public catalog。
3. `semantic_action_rag.py` 同时检索提示型 v3 单元和 executable operators；两者均无 proof authority。
4. 签名挑战纵向 composer 确定性完成：
   - 唯一 challenge/message producer；
   - transcript 全字段运输；
   - verifier-owned continuation state；
   - 网络 transcript 与本地重建 transcript 使用不同值引用；
   - registered verification key；
   - `Commit` 严格位于 verification 后；
   - fresh challenge pending state 规范化为 non-initial linear state。
5. pipeline 对 supported composition 强制逐动作 provenance 完整、唯一且 operation-kind 一致；不完整时在 Tamarin 前失败关闭。
6. canonical server 新作业默认启用 executable operator mode；旧作业可显式关闭以重放兼容实验。算子不覆盖需求时返回 `operator_composition_rejected`，不退回自由生成低层动作。
7. 修复边界分为：closed deterministic repair；若仍失败则 `sketch_rollback`。算子生成计划禁止用自由 step patch 破坏来源映射。
8. 盲测工具增加不可变三组：`no_sketch`、`text_rag`、`executable_operator`；public split 在冻结前不读取 private 文件。
9. Web 显示算子推荐、主机组合、回滚决定及 Host-Generated Action Plan，不再统一标成 LLM Action Plan。

## 真实 Tamarin 纵向验证

产物目录：`artifacts/executable-operator-vertical-slice-20260902/signed-challenge-production-smoke`

| 门 | 结果 |
|---|---|
| executable operators | 4 个 |
| host-generated Semantic Action operations | 15 个 |
| per-action operator provenance | 15/15 |
| Rule Seal | passed |
| Tamarin static check | passed |
| `HostDerivedExecutability` | verified |
| injective agreement | verified |
| independent semantic fidelity | missing（按设计失败关闭） |
| strict three-part endpoint | false |

模型 SHA-256：`af79d7b27a568705283eed66f45c4bd9a1b4687373e871f310739db873864a18`（较丰富的登录切片）以及 production smoke 产物中绑定的模型哈希。Tamarin 版本 1.12.0，Maude 版本 3.2.1。

## 5 样本 executable-operator 工程冒烟

修复前冻结目录：`artifacts/semantic-action-stratified-small5-20260902/executable-operator`

- 样本：L1=2，L2=2，L3=1；
- 严格成功：0/5；
- executability proved：0/5；
- security-goal proved：0/5；
- 模型调用：6；
- Action 层局部/全局修复：0/0；
- timeout：0；
- 1 个 L1 签名样本进入四算子 composer，但因 LLM 将 fresh pending state 标为 initial 而在 Action kernel 失败；
- 其余 4 个任务因当前 composer 覆盖不足，在算子选择层失败关闭。

该结果只能说明新边界阻止了低层反复重生成，不能说明生成成功率提高。上述 initial-state 问题已经修复；第二轮保留在独立目录，不覆盖修复前记录。

### 失败驱动迭代与冻结候选重组合

后续两个独立 L1 运行依次暴露并保留了：

1. 最终确认消息重复携带 challenge，旧 composer 将其误判为第二条 challenge edge；修复为只选择签名响应之前的唯一 challenge edge。
2. pending state 预先包含尚未收到的 signer-owned `requested_account`；修复为仅保留 state 创建时本地可推导的字段。若 challenge 前存在唯一请求消息覆盖这些字段，则先生成诚实发送 transition，再接收并携带；否则由后续签名响应运输。

使用冻结文件 `artifacts/executable-operator-l1-postfix2-20260902/job.json` 中的真实 LLM Requirement Environment，在不再次调用模型的情况下重组合并运行真实 Tamarin：

| 门 | postfix3 重组合结果 |
|---|---|
| deterministic Action compilation | passed |
| Rule Seal | passed |
| static Tamarin | passed |
| executability | verified |
| injective agreement | verified |
| semantic fidelity | missing / fail-closed |
| final status | `semantic_fidelity_required` |

证据目录：`artifacts/executable-operator-l1-recomposition-postfix3-20260902/novel-signed-login-confirmation-08`；模型 SHA-256：`095f4fcdc8ff8f0b835efe2424bf527ec710863283855df0369ce83d4ce415cc`。

因此可以把这次改进归因于 host operator elaborator 对来源、消息顺序和 state transport 的闭合，而不能归因于重新提示或更多模型 token。它仍只是单个 L1 签名协议的机制证据，不是 5 样本成功率结论。

## 可以声称

- 草图已不再只有文字作用：首个签名挑战切片真正决定消息字段、状态参数、transcript 别名、事件顺序和最终 Action IR。
- 该切片的实际 Tamarin 模型通过 Rule Seal、静态检查、可执行性和注入一致性证明。
- RAG 不能修改算子语义，也不能绕过 provenance、Online kernel、Rule Seal、Tamarin 或 fidelity gate。
- 不支持的组合会在算子层失败关闭，避免把模型调用预算浪费在自由低层动作修复。

## 不能声称

- 不能声称 12 个算子均已端到端实现；目前只有 4 算子组合的一个纵向切片完成。
- 不能声称对任意陌生协议提高成功率；5 样本三臂实验尚未形成完整对照结果。
- 不能把结构化 hidden-contract 检查称为完整自然语言 refinement 证明。
- 不能把 Tamarin 符号证明称为计算安全、标准合规或实现安全认证。
- 不能把 `semantic_fidelity_required` 计为严格成功。

## 可复现命令

```powershell
python tools/knowledge_base/build_executable_operator_catalog.py --output knowledge_base/executable-protocol-operators/catalog.json
python -m pytest tests/test_executable_protocol_operator.py tests/test_semantic_action_rag.py tests/test_semantic_action_pipeline.py tests/test_semantic_action_server_adapter.py tests/test_semantic_action_novel_blind.py -q
python tools/evaluation/run_semantic_action_real_smoke.py --executable-operator --artifact-dir artifacts/executable-operator-vertical-slice-20260902 --run-id signed-challenge-production-smoke --rule-seal-timeout 180 --static-timeout 180 --proof-timeout 180
python tools/evaluation/run_semantic_action_novel_blind.py --execute --confirm-model-calls --arm executable_operator --public benchmarks/paper-b/semantic-action-stratified-small5-public.json --oracle benchmarks/paper-b/semantic-action-stratified-small5-private.json --output artifacts/semantic-action-stratified-small5-20260902/executable-operator --model-timeout 1800 --proof-timeout 180
```

## 最终工程状态

- 定向 Python 回归：59 passed；
- Web production build：passed；
- 8788 backend：运行中并加载当前工作区 `server.py`；loaded/repository SHA-256 均为 `76cbac3a9eb363237fe2a9069c65fbb935dff566ba6ef14104808e3ca1986a8c`；
- executable operator 源码 SHA-256：`09b62d71c68e5c742f8590be2854b3bf0fa6eccbc9511d64a59689fef9b3bec9`；
- public catalog 文件 SHA-256：`4a635c16335826925e9616a8dd46abf53c8c8bba4d919e0072caef60b448001a`；内部 canonical catalog hash：`a8dad46c2326bad128660ad2f014aaa2b0de413495c042de7a2ef228b61284fb`；
- Git branch：`codex/paper-b-semantic-core`；基线 HEAD：`79b2fdb792b11d649642a1c3cc0212a37147d977`；
- 工作区不是干净 release：已有大量本轮之前的路径迁移与实验改动，未在本轮重置或覆盖；
- `/api/health` 为 `degraded`，唯一直接相关外部 blocker 是旧 hybrid vector RAG 的 `rag.runtime.index_invalid`。Tamarin、Codex App provider、Lean kernel 和当前源码身份检查均 ready。Executable operator catalog 检索不依赖该失效向量索引。

尚未完成：同一代码快照下的 `no_sketch`、`text_rag`、`executable_operator` 三臂 5 样本完整对照。已经完成的 executable-operator 两轮只能作为失败驱动工程证据；不得与未来对照组拼接为统计结论。

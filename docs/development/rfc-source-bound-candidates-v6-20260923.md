# RFC 来源候选 v6：DPoP 客户端 `jti` 生成义务

v6 仅修订 DPoP 的分析者候选；TOTP 的四份文件逐字保留 v5。旧候选和模型原始失败记录不覆盖。构建入口为 `tools/evaluation/prepare_rfc_source_candidates_v6.py`，输出为 `artifacts/layer1-handoff-20260923/real-source-review-v6/`。脚本先复核 v5 的 request、proposal、draft、audit 哈希以及完整 RFC 父文本与选段的准确字符位置，已有 v6 文件若不等于重建结果则拒绝覆盖。

[RFC 9449 §4.2](https://www.rfc-editor.org/rfc/rfc9449.html#section-4.2)要求 `jti` 的分配在相同上下文和有效窗口内具有可忽略的重复概率。v5 的 §4.3 第 3 项只保留了必需 claim **存在性**；它不能证明客户端如何生成 `jti`。v6 新增 `client_jti_generation_uniqueness` 功能事实及 `client_jti_generation_requirement` 来源陈述，引用 §4.2 的客户端生成上下文与 `jti` 要求两段准确文本。原有 `server_jti_tracking` 仍表示服务器**可选**的重复检测，两者分属不同主体和规范强度。

| 来源义务 | 拟议模型合同 | 尚未获得的能力 |
|---|---|---|
| 客户端给每个新 proof 分配 `jti`，相同上下文/有效窗口内重复概率可忽略 | `GenerateProof(client, context, window, jti, proof)` 产出带 `jti` 的 proof；诚实生成轨迹应满足所选随机性/唯一性抽象。 | 现有符号编译器无概率语义。直接用全局 `Fr(jti)` 会比 RFC 的作用域和概率要求更强，必须显式标记为理想化假设，不得称为逐字实现。 |
| 服务器在目标 URI 上可跟踪 `jti` 并拒绝重复 | 仅 D1/D2 的共享原子账本执行 `CheckAndRecord(server_context, target_uri, jti)`；D0/D3 不执行，用以观察重放。 | 条件账本与集群共享状态仍未接入完整 DPoP 模型；不能把客户端生成义务当作服务器已经去重。 |

验收要同时观察：诚实连续新请求产生不同的 `jti`（在理想化模型中）；攻击者重放一份**既有** proof 不等于诚实客户端重新生成；D0 可以重复接受尚在窗口内的同一 proof，D1/D2 在同一共享账本下至多接受一次；D4 独立节点的跨节点重放应有反例。概率性质本身需要独立的实现/随机性检验，符号模型只证明其明确写出的理想化范围。完整 DPoP 接受仍须满足[来源到模型合同](rfc-source-to-model-contract-20260923.md)中的 13 个适用检查、令牌有效性及同请求绑定。

v6 的 `accepted=false`、`human_confirmation=false`、`independent_semantic_review=false`、`runtime_admission_granted=false`；新增陈述为 `unsupported`，任务充分性仍为 `incomplete`。它供逐字段独立来源审核及后续算子设计，不能转成 `reviewed_correct` 标签或正常 A/B/C 生成输入。重建、v5/v6 与门槛矩阵相关回归为 **12 passed**；没有模型或证明器调用。

后续 [门槛矩阵 v2](../../artifacts/layer1-handoff-20260923/rfc-model-gate-matrix-v2.json)把客户端生成义务作为独立于 13 项接收检查的来源到模型映射；[来源核对与建模方案 v2](rfc-source-review-and-model-plan-v2-20260923.md)列出 T1/T2、D0–D4 的实施与验收边界。[A/B/C 离线预览 v5](../../artifacts/layer1-handoff-20260923/rfc-rag-abc-preview-v5.json)使用查询投影 1.4，保留该义务及全部来源事实，但仍不授予生成准入或质量结论。

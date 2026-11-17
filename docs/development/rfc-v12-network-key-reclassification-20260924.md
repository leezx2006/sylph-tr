# RFC 来源候选 v12：把 DPoP proof JWK 归入交互输入

本次修改解决一个明确的结构归类问题。DPoP proof 的 JWK 公钥随请求进入资源服务器，供它验证 proof 签名；访问令牌绑定的公钥仍须从已验证的令牌得到并与 proof 公钥比较。把收到的 JWK 放在“初始信任”栏，容易使后续模型误以为该公钥在协议开始前已可信。依据见 [RFC 9449 §4.3](https://datatracker.ietf.org/doc/html/rfc9449#section-4.3)。这里仍是分析者候选解释，未获独立语义审核。

`layer1-structure/1.1` 在 `interaction.facts` 接受 `key`，并拒绝 `acquisition=network` 的密钥位于 `initial_trust`。旧结构 1.0 和提取 2.0 继续读取；运行时显式选择 `outline_format=structured_v2_1` 才使用提取 2.1。新版本只确定事实所在模块，不从所在模块推导真实性或公钥信任。

候选构造器从冻结 v11 重建两份 RFC 材料。TOTP 提案不变；DPoP 仅移动 `proof_public_key` 事实、升级结构版本，并重算因此变化的 `cross_module` 标记。原文选段、引文、陈述、对象、关系及其他事实不变。v12 的 request/proposal/draft/audit 存在 [`real-source-review-v12`](../../artifacts/layer1-handoff-20260923/real-source-review-v12/)；脚本是 [`prepare_rfc_source_candidates_v12.py`](../../tools/evaluation/prepare_rfc_source_candidates_v12.py)。v11 文件保持冻结。

[`rfc-v12-source-verification-v1.json`](../../artifacts/layer1-handoff-20260923/rfc-v12-source-verification-v1.json) 将 v12 候选绑定到 v11 的来源核对报告，复核两案共 116 处事实/陈述/关系引文位置保持相同。本次报告继承父文档的既有核对，没有重新从网络获取 RFC；它不判断这些引文是否蕴涵所标事实。9 条解释性关系仍待独立审核。

[`rfc-model-gate-matrix-v8.json`](../../artifacts/layer1-handoff-20260923/rfc-model-gate-matrix-v8.json) 明确记录 proof 公钥的 `module=interaction`、`acquisition=network` 和无初始信任依据。它保留 RFC 检查条件、TOTP 义务和所有未实施的门槛。[`rfc-task-readiness-v7.json`](../../artifacts/layer1-handoff-20260923/rfc-task-readiness-v7.json) 绑定该矩阵、v12 来源报告和历史 v6 清单；TOTP 的宽时间步长、DPoP 的公钥来源和其余来源/建模义务仍是阻断项。两个任务仍为 `incomplete`，`runtime_admission_granted=false`，`normal_generation_eligible=false`。这不是正式的 model_existing 生成或 A/B/C 质量实验。

[`rfc-v12-review-packet-v6.json`](../../artifacts/layer1-handoff-20260923/rfc-v12-review-packet-v6.json) 是当前候选的空白独立审核队列：两案 36 条陈述、9 条解释关系、19 个共享对象及 224 个事实字段均带来源和快照；DPoP proof 公钥及关联陈述显示新的交互模块位置。解释、关系语义和任务范围的裁决仍为空。审核者应针对 v12 的来源/提案/任务报告哈希填写并记录异议，不能沿用 v11 审核包给变更后的候选签署。

[`rfc-rag-abc-preview-v11.json`](../../artifacts/layer1-handoff-20260923/rfc-rag-abc-preview-v11.json) 使用同一待审开发目录、查询投影 1.6、每案三路的共同检索预算，重建当前 v12 的离线 A/B/C 检索。DPoP 的 `proof_public_key` 已由 B/C 的初始信任查询移至交互查询；B/C 均无事实或关系遗漏，最终选中的知识条目集合相同。A 的整体查询保留所有事实，但因 24,000 字符预算省略四条关系。TOTP 三路与 v11 的查询字数及知识选择相同。该预览绑定 v12 来源验证、任务清单和门槛矩阵；没有模型或证明器调用，因此不提供第二层质量、成本优势或 C 稳定收益结论。

为修正 A 路的预算遗漏，新增可选查询投影 1.7：A 在整体查询中只列一次共享对象详情，事实引用稳定对象 ID。新 [`rfc-rag-abc-preview-v12.json`](../../artifacts/layer1-handoff-20260923/rfc-rag-abc-preview-v12.json) 绑定上版预览哈希并沿用相同候选、目录及预算。DPoP A 从 23,891 字符降至 16,937 字符，四条关系全部保留；TOTP A 从 18,924 降至 12,600 字符，也无事实或关系遗漏。B/C 的查询与 1.6 相同，仅版本标签改变；两份案例的三路最终选中的知识条目与上版完全相同。1.7 不改变默认查询版本或正式生成准入，仍没有模型或证明器调用。

后续的[查询分析 1.1 与离线预览 v13](layer1-query-clean-analysis-20260924.md)保持 v12 候选及 1.7 查询文本，仅改变排序输入的词法投影。DPoP B/C 的两张入选卡片顺序改变，集合不变；这个待审开发结果不能替代独立相关性标签或真实 A/B/C 生成评测。

本轮没有调用模型或证明器，没有将候选标注为 `reviewed_correct`。后续须逐项审核解释性关系、条件检查、时间范围及外部信任边界；只有完成任务充分性判断后，才可讨论既有协议的固定模型验收。

# RFC 来源候选 v9：跨模块关系进入检索输入

日期：2026-09-23。[v9 候选](../../artifacts/layer1-handoff-20260923/real-source-review-v9/)从[v8 候选](../../artifacts/layer1-handoff-20260923/real-source-review-v8/)复制原文、共享对象、六模块事实、陈述和六段说明，只新增 8 条 `depends_on` 关系（两份案例各 4 条）。[构造器](../../tools/evaluation/prepare_rfc_source_candidates_v9.py)验证 v8 原文件、父 RFC 字符范围和各关系的陈述→事实端点→原文片段，再重建草稿及提案/草稿哈希。v5–v8 原件不覆写。关系属于**分析者解释**，引用位置只能证明原文出处，不能自动证明解释成立；v9 的 `independent_semantic_review=false`、`accepted=false`、`runtime_admission_granted=false`。

| 案例 | 关系 ID | 分析者提出的依赖 | 原文陈述依据 |
|---|---|---|---|
| TOTP | `rel_totp_requires_time_step` | `totp_computation → time_step_computation` | `totp_equation`＋`integer_time_step_count` |
| TOTP | `rel_totp_requires_provisioned_parameters` | `totp_computation → parameters_Prover`，跨密码技术/初始信任 | 上述公式＋`provisioned_parameters` |
| TOTP | `rel_validation_window_uses_time_step` | `validation_delay_window_policy → time_step_computation`，跨功能目标/密码技术 | `validation_delay_window_recommendation`＋整数步公式 |
| TOTP | `rel_repeat_acceptance_follows_submission` | `reject_second_acceptance → otp_submission` | 重复提交许可＋成功后重复接受禁止 |
| DPoP | `rel_signature_check_uses_proof_jwk` | `jwt_signature_check → proof_public_key`，跨交互/初始信任 | `jwt_signature_key` |
| DPoP | `rel_token_binding_uses_proof_jwk` | `dpop_check_12b → proof_public_key`，跨交互/初始信任 | 第 12b 项＋签名公钥陈述 |
| DPoP | `rel_ath_uses_submitted_token` | `dpop_check_12a → client_dpop_authorization_scheme`，跨交互/功能目标 | 第 12a 项＋资源令牌提交陈述 |
| DPoP | `rel_nonce_replay_claim_requires_jti_tracking` | `nonce_replay_condition → server_jti_tracking` | §11.1 的条件安全陈述＋可选服务器去重 |

关系只记录已出现的对象与候选依赖，不添加服务器状态、可信令牌来源、窗口配置或新消息。特别是最后一条不能把可选去重改成 D0 必需条件。[门槛矩阵 v5](../../artifacts/layer1-handoff-20260923/rfc-model-gate-matrix-v5.json)和[限定任务清单 v2](../../artifacts/layer1-handoff-20260923/rfc-task-readiness-v2.json)均重新绑定 v9 哈希；两份案例各有 4 条关系，其中 TOTP 2 条、DPoP 3 条跨模块，**8 条全部仍待独立语义审核，且均未被主机强制实现**。原有 TOTP 7 项、DPoP 6 项共同来源映射缺口及 DPoP 2 项变体缺口没有因新增关系而消失。

[A/B/C 离线预览 v8](../../artifacts/layer1-handoff-20260923/rfc-rag-abc-preview-v8.json)使用可显式选择的查询投影 1.6，在相同 24,000 字符总预算及同一未审核开发目录下运行。1.6 先放本模块事实，再放紧凑关系 ID/端点，之后才放摘要与重复的一跳事实；新增 `omitted_relation_ids`。两份案例三路均无遗漏事实，B/C 均无遗漏关系；DPoP 的 A 整体查询因预算遗漏 3 条关系并逐项记账。B/C 的最终知识卡片集合相同，仅顺序变化；没有模型或证明器调用，不能据此宣称 RAG 质量提升。生成时第二层仍接收完整六模块；查询投影仅影响检索。旧查询 1.5 和 v8 预览仍按原版本重建。

后续已补[基于 RFC Editor 原文的 v9 来源字节复核及具体建模方案](rfc-v9-source-review-and-model-blueprint-20260923.md)，其中逐项列出语义处置、T1/T2 与 D0–D4 的输入、状态、接受门槛及正反例。仍须审阅 v9 关系的语义及字段范围，并实现主机门槛；不能只因引用片段或跨模块关系数量正确就签发 `audit.task_scope`。此前的[逐项建模合同 v6](rfc-task-source-verification-and-model-contract-v6-20260923.md)保留为 v8 绑定记录。

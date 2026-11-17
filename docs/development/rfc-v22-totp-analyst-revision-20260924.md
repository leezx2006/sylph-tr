# RFC 6238 提取 2.2：分析者局部修订候选

本候选从[冻结的真实模型响应](../../tests/fixtures/rfc_v22_totp_observed/README.md)出发，由[只读来源位置桥接](../../tests/fixtures/rfc_v22_totp_observed/source-bridge-v1.json)核对请求、原文、目录、模型响应及草稿绑定，再由[确定性修订脚本](../../tools/evaluation/prepare_rfc_v22_totp_analyst_candidate.py)生成。原始响应未覆盖、模型未再次调用。可版本化的[候选提案、草稿与报告 v2](../../tests/fixtures/rfc_v22_totp_analyst_candidate_v2/README.md)供逐字段审核；v1 是早一轮更窄的探索性修订，保留在实验目录中，不作为当前候选。

| 冻结来源 | 原始提案的问题 | v2 分析者改动 | 仍需判断 |
| --- | --- | --- | --- |
| `source_0007`：prover 可多次提交同一 OTP | `fact_message_otp.message="OTP"` 引用不存在的消息 ID | 新增 `message_otp_submission` 对象并改用其 ID | 消息作用范围及其他发送条件仍需审查 |
| `source_0008`：首次成功验证后，verifier 必须拒绝同一 OTP 的第二次尝试 | `fact_state_otp_validation` 把未规定的存储机制标成原文明示，且引用不存在的状态对象 | 删除该状态事实及陈述链接，保留拒绝行为、检查和目标 | 第二层若采用账本或线性状态，须单独标为建模解释并审查作用范围 |
| `source_0008` 的同一条件 | `fact_local_check_otp_reuse` 的谓词是“成功后第二次尝试”，但 `on_success` 写成接受、`on_failure` 写成拒绝 | 谓词成立时改为 `MUST NOT accept`；谓词不成立时的结果保留未知 | 本地检查与完整 OTP 验证流程的组合仍需审核；不能从“不重复”推断首试必然接受 |
| `source_0001` 的 R2 析取 | 共享密钥事实选定双方已知、穷尽知晓者及 OTP 用途 | 把拥有者、知晓者、穷尽性和用途降为 `not_stated`，保留“共享**或**通过秘密变换生成”的文字 | 现有字段仍未类型化表示两种替代分支；不能靠文字证明第二层没有压平 |
| `source_0002` 的 R5 唯一性 | `fact_key_unique_secret` 由“每个 prover 有唯一秘密”推断双方均已知、拥有者及用途 | 保留 `unique secret per prover`，其余未由该句确定的字段降为未知 | 需结合 R2、密钥配置上下文审核实际持有与作用范围 |

当前修订提案哈希为 `f29fa4590d77c867cc63eab7f3f0ac6a4565bbb1af00a6dc1061280f750b7b00`，重建草稿哈希为 `f0f748537cf180c0126d752a04f2f2d102631a5fd6dbc1e2e2ba94dff8877a05`。宿主检查从两处确定冲突变成 `needs_review`，仍有 64 条未知诊断（42 条未知字段、12 条未映射陈述、7 条待审关系、2 条缺少明确生产来源的输入、1 条密钥可用性未知）。特别是 `stmt_021` 的 SHOULD 设置延迟窗口策略、`stmt_024` 的 RECOMMEND 至多一个时间步仍未映射；不能把这两句升级为绝对要求，也不能无审核地忽略。

这是一份**分析者修订候选**，不是模型自动修复、用户确认或独立来源解释审核。`human_confirmation=false`、`semantic_fidelity_passed=false`、`correct_layer1_label_issued=false`，第二层和证明器调用均为 0。下一步应逐字段裁决来源与 R2/R5 分支，决定延迟建议和时间机制在本任务中的范围，再评估是否足以支撑 TOTP 模型；此前不得进入 `reviewed_correct`、正式 A/B/C 或真实 LoRA 训练。

[逐项待审包 1.0](../contracts/rfc-v22-totp-review-packet-1.0.md)已把当前候选的 10 个对象、137 个事实字段、26 条陈述、7 条关系、12 项任务义务和六条风险问题排成空白审核清单。它同时区分原始草稿与当前候选的事实链接，避免把已删除的 OTP 存储状态算入当前模型；所有来源解释与任务充分性裁决仍为空白，不能据此更新上述准入状态。

后续[提取 2.3／结构 1.2 的单独分析者候选](../../tests/fixtures/rfc_v23_totp_logic_candidate_v1/README.md)把 R2 两个原文备选项列成未选定的 `at_least_one` 逻辑组，并把 `stmt_001` 标为 `unresolved`。这保留了 v2 的原文、模型响应和修订文件，且不新增模型或证明器调用。新候选仍有 66 条未知诊断，其中新增逻辑组未选与 R2 陈述未解决各 1 条；没有独立审核或正确第一层标签。当前编译器不支持这个原文析取，正式第二层生成前会给出定位到 R2 的不支持结果；详见[合同与迁移边界](../contracts/layer1-source-logic-1.2.md)。

# RFC 6238 TOTP 2.3 候选：高风险来源语义核对

核对对象是 [`rfc_v23_totp_logic_candidate_v1`](../../tests/fixtures/rfc_v23_totp_logic_candidate_v1/README.md)；其 `proposal_sha256` 为 `27f6499b5ec5872027c52e8a7a6702bb9d0557726e3b75c5ea3cc6fc6a723b8f`，来源摘要为 `fe86330a1ae9eff387756321604baae9eb17a1a177dabf5cc8692dbfe2e4b26b`。以下是对照 [RFC 6238](https://www.rfc-editor.org/rfc/rfc6238.html) 的**部分语义核对**，不是全量逐字段审核，也不签发正确第一层输入标签。

| 原文位置 | 候选位置 | 核对结论 | 后续处理 |
| --- | --- | --- | --- |
| [§3 R2](https://www.rfc-editor.org/rfc/rfc6238.html#section-3) | `logic_r2_secret_acquisition` | `at_least_one` 保留了“共享同一秘密，或掌握生成共享秘密的秘密变换”这两种备选；原文没有说二者互斥，也没有选择部署分支。 | 继续保持未选择；第二层暂不得生成单一既有协议模型。 |
| [§3 R2](https://www.rfc-editor.org/rfc/rfc6238.html#section-3) | `objects/key_shared_secret/aliases` | **语义错误**：`secret transformation` 被列为 `shared secret` 的别名。变换知识是获得共享秘密的另一种方式，并非该秘密的别称。结构检查没有识别这个错误。 | 新版本候选应删除该别名，并把变换知识保留为独立备选前提；冻结的 2.3 候选保持原样供回归。 |
| [§3 R5](https://www.rfc-editor.org/rfc/rfc6238.html#section-3) | `key_unique_secret` 与 `key_shared_secret` | R5 要求**每个 prover 的秘密唯一**，并未要求每次会话另换密钥。候选有两个不同的 key ID；当前没有证据说明它们是同一有效密钥、不同密钥，还是一个泛指约束和一个实例。 | 不得据两个 ID 生成“协议有两把独立密钥”的结论；须审核对象同一性及作用域。 |
| [§4.2](https://www.rfc-editor.org/rfc/rfc6238.html#section-4.2) | `fact_operation_totp` | 原文定义 `TOTP = HOTP(K,T)`，其中 `T` 是按 `(Current Unix time - T0) / X` 向下取整的时间步数。`fact_operation_totp` 只表达 HOTP 的两个输入；完整时间计算和大于 32 位的要求仍须由关联事实及受支持的表示承载。 | 完整 TOTP 任务的时间算术与参数供给尚未通过建模充分性检查。 |
| [§5.2](https://www.rfc-editor.org/rfc/rfc6238.html#section-5.2) | `fact_message_otp`、`fact_local_check_otp_reuse` | 原文允许 prover 在同一时间步多次发送同一 OTP，但 verifier 在首次成功验证之后不得接受该 OTP 的第二次尝试。候选的文字保留了这个顺序；它没有证明用于区分已成功验证 OTP 的状态键、时间范围与接受事件已经可编译。 | 反重放模型需显式绑定 prover、OTP、接受历史和时间窗口；不能实现成“成功一次后拒绝所有后续 OTP”或无界数字黑名单。 |
| [§5.2](https://www.rfc-editor.org/rfc/rfc6238.html#section-5.2) | `fact_local_check_delay_window` | 可接受传输延迟窗口是 SHOULD；“至多一个时间步”是 RECOMMEND。候选不能把建议值升格为无条件协议要求。 | 若测试这一行为，须把具体窗口作为已审核的建模参数，而非原文强制常量。 |

**准入裁决：阻断。** 至少 `key_shared_secret.aliases` 是已确认的语义错误；对象同一性、R2 部署分支、时间计算与成功验证后的状态范围仍未解决。即使机械一致性无 `conflict`，也不得把这份候选标为来源解释通过、正确第一层输入、LoRA 正样本或正式 A/B/C 生成输入。原始模型输出和分析者修订需要继续分账。其余对象、事实字段、陈述、关系和 12 项义务尚待逐项审核；本核对不报告整体提取召回率或安全性结论。

[分析者修订 v4](../../tests/fixtures/rfc_v24_totp_semantic_candidate_v1/README.md)已另存新版本，删除错误别名，并把秘密变换知识作为 R2 第二个备选的独立对象。它只消除了上表的一处确定错误，**不改变其他待审项或准入裁决**。原 v3 文件和原始模型响应保留供错误分析与复现。

[分析者修订 v5](../../tests/fixtures/rfc_v25_totp_key_identity_candidate_v1/README.md)进一步把 R5 的每 prover 唯一性事实关联到用于 `TOTP = HOTP(K,T)` 的有效共享密钥对象，移除候选中没有独立来源依据的第二个密钥 ID。这是对 R2、R5 与 §4.2 的**跨句分析者解释**，不是规范逐字写出的对象同一性声明；仍需独立裁决，并在后续模型中证明按 prover 实例分配，而非按会话强制轮换。v5 不改变本核对的总体阻断结论。

针对 v5 已另存[部分来源解释审核记录](../../tests/fixtures/rfc_v25_totp_partial_source_review_v1/README.md)：逐项记录 6 个已核对目标及其 RFC 依据，其他 168 项保留 `revision_required`。该记录由格式校验器接受，但正确输入准入会明确拒绝；它不是独立审阅者对全量 174 项的签署，也不能使 v5 进入正式第二层或训练。

[后续 v2 来源审核](../../tests/fixtures/rfc_v25_totp_partial_source_review_v2/README.md)再逐项核对 12 条原先未映射的 RFC 陈述，累计 18 个来源解释目标接受、156 个尚未通过。12 条仍是 `unmapped`，没有事实映射；审核通过其文字解释不等于满足建模义务。正确输入准入仍拒绝，后续须继续审核剩余目标并检验任务相关的建模充分性。

[v5 任务范围探针](../../tests/fixtures/rfc_v25_totp_scope_probe_v1/README.md)把较早清单的 12 项义务锚定到当前候选，另指出原清单未单列的“同一时间步 OTP 相同”陈述。机械检查发现 7 个待解决的任务目标，并列出验证方时间计算、成功后拒重状态等具体建模问题。该任务范围仍是分析者提案，不是独立审核或准入。

继续逐字段核对时还发现来源主体归属错误：[v6 分析者修订](../../tests/fixtures/rfc_v26_totp_source_attribution_candidate_v1/README.md)把 7 个未被对应引文直接指定的执行者、对端或攻击能力改为字段级未知，保留公式与规范用词。v5 的部分来源审核和任务探针因提案哈希不同只作历史证据，不能移用为 v6 的审核结论；新候选仍需独立语义审核与任务充分性裁决。

[v6 部分来源审核](../../tests/fixtures/rfc_v26_totp_partial_source_review_v1/README.md)只在旧目标快照未变时继承 18 个分析者裁决，另逐项接受 4 条直接可核陈述和 7 个字段级未知，总计 29 个目标接受、145 个未通过。新交接与审核哈希已重建；它仍不是独立审核、正确输入或可运行的 TOTP 模型。

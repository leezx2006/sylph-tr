# RFC 6238 第一层提取 2.1：真实草稿与来源风险

同一冻结的 RFC 6238 选段（`source_sha256=fe86330a1ae9eff387756321604baae9eb17a1a177dabf5cc8692dbfe2e4b26b`）经过两次各一调用的 `deepseek-chat` 提取。任务模式均为 `model_existing`；模型输出只作为未确认的来源解释，不进入第二层。

| 运行 | 原始结果 | 宿主结果 | 提供方报告用量 |
| --- | --- | --- | --- |
| [原 2.1 提示](../../artifacts/layer1-handoff-20260924/rfc-v21-observed-totp/report.json) | 正常 `stop`，完整 JSON | `state_facts[0].fields.state.value` 为自然语言 `time-step window`，不是声明的状态对象 ID；`extraction.schema` 拒绝 | 输入 8,586、输出 8,987、合计 17,573 token |
| [增加来源模态与状态界线提示](../../artifacts/layer1-handoff-20260924/rfc-v21-observed-totp-modality1/report.json) | 正常 `stop`，完整 JSON | 生成未确认草稿，但 `consistency.status=conflict`；不是正确第一层输入 | 输入 8,681、输出 8,070、合计 16,751 token |

第二次的原始响应文件 SHA-256 为 `911ebab538b2a27015d5a51dff19494de5fe4a9735f988a7d4d9056dcc692d6b`，解码后的提案哈希为 `448e4250c8b0a7785f45c502ce0ba2ce5ecf177534cc98eaab34b3b057118a13`，保存的草稿哈希为 `e2dc163889f9b98deafbfd327bc180242e0b5a180507e82a07d9bd03cd6620d7`。两个运行目录均保留请求、schema、来源目录、调用台账和原始响应；没有人工确认、第二层或证明器调用。提示改动与结果相关，但两次独立生成不足以证明因果或稳定收益。

## 对第二次原始提案的字段级复核

| 原文片段 | 原始提案 | 结论与下一步 |
| --- | --- | --- |
| `source_0001`：R2 是“共享秘密**或**掌握生成共享秘密的秘密变换” | 六栏文字和 `fact_function_shared_secret.behavior` 保留了“或”；但 `fact_key_shared_secret` 同时把 prover/verifier 列为既定知晓者，且 `knowers_complete=true`、`source.kind=original_explicit` | 结构化事实选择了第一种方案，并把未明确的知晓者穷尽性当作原文明示。逐字段来源解释应拒绝或拆成条件分支；不能仅凭摘要正确放行。 |
| `source_0004`、`source_0006`：`X`/`T0` 是预配置参数；双方使用相同的 `X` | 交互模块额外生成 `fact_key_time_step`，把 `data_time_step` 填进 `key` 字段 | 主机报 `reference.kind`；时间步参数不是密钥。移除错误的密钥事实后仍须检查参数关系是否由正确事实覆盖。 |
| `source_0005`：成功验证过的同一 OTP 再次尝试必须拒绝 | `fact_local_check_otp_validation` 保留了拒绝条件；`fact_state_otp_validation` 提出存储已接受 OTP | 拒绝条件有原文依据；具体存储机制并非原文指定。模型把状态事实标为 `model_interpretation` 是必要区分，但尚未获得建模选择审核。 |
| `source_0005`：prover 可发送同一 OTP 多次 | `fact_message_otp.fields.message.value="OTP"`，没有相应消息对象 | 主机报 `reference.missing`。这是一处明确的共享对象 ID 错误，不可用引文替代对象引用。 |
| `source_0010`、`source_0011`：延迟窗口建议与默认 30 秒时间步 | 六栏文字保留 SHOULD/RECOMMEND；`stmt_default_time_step` 标为 `unmapped` | 来源措辞未被改成强制值，但 30 秒建议没有结构化事实映射。第二层若只消费事实会遗漏；应在任务充分性审核中显式处理。 |

这个复核是基于冻结选段和模型原始提案的分析记录，**不是独立语义签署**。当前仅证明：原始提案可被宿主保存为待审草稿、两处引用/类型冲突被定位、部分来源逻辑仍需人工裁决。`correct_layer1_label_issued=false`；真实正确第一层输入组仍为 0，不能运行正式第二层 A/B/C 质量比较或宣称 TOTP 已正确建模。

## 单独的分析者修订候选

[修订脚本](../../tools/evaluation/prepare_rfc_v21_totp_analyst_candidate.py)只接受上述原始响应和提案的固定哈希；最新[候选报告 v2](../../artifacts/layer1-handoff-20260924/rfc-v21-totp-analyst-candidate2/report.json)逐项记录四类修改：补充由 `source_0005` 支持的 OTP 消息对象并改用其 ID；删除把 `X` 误判为密钥的事实；将直接共享秘密方案中未经原文选定的拥有者、知晓者、穷尽性、取得方式和信任依据降为 `not_stated`。原始模型响应与草稿未改动，分析者改动不计模型修复成功。v1 候选保留为历史；v2 另保存请求，便于从原文、提案确定性重建草稿。

实测的最小原始证据另存于[可版本化测试夹具](../../tests/fixtures/rfc_v21_totp_observed/README.md)，供干净检出后的回归使用；其中的模型响应仍按不可信提案处理。修订脚本可显式指定这份夹具和来源核对报告，任何内容哈希不匹配都会拒绝。

修订提案哈希为 `dd86126d89a415fe7fc59a631657eb62826107f090a57310e673a47f3a8339c5`，新草稿哈希为 `1322815b8a89f445c3e79a44394b7457ce044c214a9d4cdf9a1955018b2868ff`。宿主结构状态变为 `needs_review`，冲突数为 0；同时仍有 23 个未知字段、5 条待审关系、2 个缺少明确生产来源的输入和 1 条未映射陈述。R2 的二选一要求仍主要在自由文本中，接受状态存储仅是模型解释，时间算术与推荐参数的可表达性未获正式验收。候选标记 `semantic_fidelity_passed=false`、`human_confirmation=false`、`correct_layer1_label_issued=false`，不能进入第二层正确输入组。

## 与既有 TOTP 任务清单的只读来源位置对照

[对照脚本](../../tools/evaluation/compare_observed_totp_source_obligations.py)把分析者修订候选与冻结的 v7 TOTP 任务清单按同一来源哈希绑定；最新[v3 报告](../../artifacts/layer1-handoff-20260924/rfc-v21-totp-obligation-bridge-v3.json)逐条保留旧义务、新陈述 ID、事实 ID 和匹配权限，并在对照前从冻结请求和修订提案重建草稿，拒绝只改草稿及其哈希的伪绑定。旧清单的 12 项来源义务都能找到至少一条引用了包含其原文位置的新陈述，但其中“预配置参数”和“2038 年后的宽时间值”各对应两条新陈述，因为新提取把两句合成了一个较大来源段。**12/12 是来源位置匹配，不是义务覆盖率或语义正确率。** v1/v2 报告保留为历史。

另一个可见例子是 `otp_submission`：其位置落在 `stmt_one_time_use` 的引文里，而该陈述只连接一次性安全目标、检查和解释性状态，未连接已存在的 `fact_message_otp`。这提示需要复核陈述→事实覆盖；单靠同一引文无法判断遗漏还是合理拆分。`stmt_default_time_step` 仍为未映射。报告保留 v7 的原始阻断义务、33 条候选结构诊断和 `normal_generation_eligible=false`，不构造已审交接，也不调用第二层或证明器。

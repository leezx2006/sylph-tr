# 六模块到第二层的三类接口样例

这三条记录是人工构造的开发样例，不是真实协议数据集、独立保真审核结果或 LoRA 训练成果。它们使用仓库已有的 `bounded-signature-v1/normal` 动作与环境，配以明确写出的示例需求；所有未说明字段继续保留。来源、标签和检索证据没有经过领域专家的独立审核。

| 文件 | 用途 |
|---|---|
| `samples.jsonl` | 三种原始记录；审核环境、输入来源组及标注状态在模型输入外 |
| `sft.jsonl` | 同三条记录的 messages 导出；user 内容就是运行时的 Layer 2 输入对象 |
| `manifest.json` | 本地格式、哈希与宿主动作检查结果；不证明自然语言保真 |
| `registered-requirement-plan.json` | 同一合成来源的高层语义计划：显式保留 `alice_sk`、`alice_pk`、`AliceRunning`、`BobCommit`，用于第一层事实→高层计划→动作计划的机械 ID 对齐回归；不属于三条 SFT 记录 |

1. `SemanticPlanGenerate`：完整六模块、原文、动作合同和空检索结果 → 完整动作计划。
2. `SemanticPlanRepair`：签名操作错误地选了公钥；输入包含完整候选、公开诊断及 `AliceResponse` 修改边界 → 替换这个步骤的 operations。
3. `SemanticPlanClarify`：来源改为没有说明 Bob 如何认证公钥；不附带已完成环境 → 定位 `verification_key/trust_basis` 的澄清问题。

六模块均有事实，状态/威胁及功能/安全分别存放。澄清样例有独立的源文本哈希；三个派生样例仍属于同一来源组和结构组，应留在同一个数据分区。

三条模型输入都附有公开的 `task_context`，包含与审核交接绑定的协议 ID 和相应阶段指令；该字段由共同的交接构造器检查，不从样本外层的 `instruction` 或审核标签复制。它展示运行时消息的字段形状，具体阶段措辞仍以实际宿主调用为准。

`layer1_input_kind=synthetic_fixture` 和 `annotation_status=test_fixture_only` 明确区分接口演示与 `reviewed_correct` / `observed_layer1` 的真实评测组。导出中的 `semantic_fidelity_verified=false` 不因编译成功而改变。

从仓库根目录运行 `python examples/layer1-structured-handoff/build_examples.py` 可以重新生成文件。程序只调用本地合同和编译检查，不调用模型、证明器或训练程序。

当前生成器不是通用数据标注工具。真实数据仍需明确许可、独立来源对齐、第一层审核和按协议族/结构/来源及派生关系划分；不要直接把这三条样例算入研究结果。

高层计划中的签名关系现在可同时提供 `signing_key_id` 和 `verification_key_id`，安全一致性目标可同时提供 `running_event_id` 和 `commit_event_id`。这些字段应引用第一层已审核的稳定 ID；只给一半、重名或与其他对象冲突会被拒绝。未提供时保留旧的主机派生 ID 行为。新样例验证机械对齐及可编译性，但不为人工写出的解释签发独立语义保真结论。

# 已审核公共 RAG 发布快照 2.0：逐条主张审核

`sylph-tr.reviewed-public-release/2.0` 在 [1.0 发布合同](reviewed-public-rag-release-1.0.md)的逐卡审核、宿主 SHA-256 pin、来源/目录绑定与任务隔离之外，新增顶层 `claim_reviews`。读取器仍接受明确标注为 1.0 的历史发布；新建需要逐条来源裁决的发布应使用 2.0，不得把 1.0 的逐卡审核记录解释成已经完成逐条审核。

每张卡恰有一条 `claim_reviews`，包含 `document_id`、`reviewable_content_sha256`、`reviewer_id` 和 `claims`。内容摘要覆盖整张卡，只排除 `knowledge.provenance.interpretation_status`；这样开发卡在审核后仅把该标记从待审改为 `independently_reviewed`，逐条审核仍能绑定同一内容。任何来源 URL、语义文字、适用条件或其他卡片字段改变，都需要重新逐条审核。发布的逐卡 `reviews.content_sha256` 与目录摘要仍绑定含有新标记的完整最终卡片。

`claims` 按卡片字段顺序逐项枚举 `semantic_intent`，`knowledge` 中的输入、输出、前提、状态效果、负面条件、抽象、参考片段、用途说明、假设、IR 操作及机器可读要求。每项记录当前 JSON 指针 `field_path`、原文 `text` 和由两者计算的 `claim_id`；审核条目必须与当前卡片逐项一致，不能漏项、插入或复用旧卡片的裁决。检索锚点、用途枚举、操作 ID、证明范围等目录元数据仍由逐卡适用性审核和完整卡片哈希覆盖；它们不是自然语言的逐句出处裁决。

每条主张的 `decision` 必须为 `accepted`，`evidence_type` 从 `source_direct`、`modeling_inference`、`application_condition` 三类中选择，并填写非空 `review_notes`。`support_source_ids` 只能引用本卡 `source_ids`；`source_direct` 至少需要一个具体来源。建模推论与应用侧条件允许来源列表为空，但说明中应写清来源边界和使用前提。单条审核人的 `reviewer_id` 必须与该卡逐卡审核一致，逐卡审核人仍须不同于作者。机器只能检查这些字段的完整性、一致性与新鲜度，不能认证真实身份、判断 RFC 是否真的蕴含主张或验证模型安全。

[v3 开发卡的空白审核包](../../artifacts/layer1-handoff-20260923/rfc-rag-claim-review-packet-v1.json)由 `tools/evaluation/build_rfc_rag_claim_review_packet.py` 生成，绑定冻结的开发目录哈希。它包含 3 张卡、34 条待审主张，所有 `reviewer_id`、证据类别和结论都留空或 `unassessed`。这份包**不能直接发布**，不能更改发布标记或自行填写虚构审阅者。审阅者须逐项核对原始来源、判定直接陈述与分析者推论、核实适用性，必要时修订卡片并生成新版本；修订后旧包摘要失效。通过后再组装 2.0 发布、由宿主独立固定发布摘要，并运行 A/B/C。现有合成测试记录只验证校验器行为，不表示三张 RFC 开发卡已被审阅。

[分析者逐条来源建议](../development/rfc-rag-claim-evidence-dossier-v1-20260924.md)与空白审核包分开保存，不能自动复制为 `decision=accepted`。一个字段若同时包含直接来源和建模推论，不能把整字段归为 `source_direct`；应拆分卡片文字并重新绑定审核，或保守标为推论且解释每部分来源。校验器只能检查条目和来源 URL 是否一致，不能自动识别这种混合语义。

上述五处混合字段现已在[开发卡 v4](../development/rfc-rag-source-claim-separation-v4-20260924.md)中拆分，对应新的空白审核包和来源建议仍为待审。v3 包是历史输入，不能直接签发 v4 卡片；当前仍无真实 2.0 已审发布。

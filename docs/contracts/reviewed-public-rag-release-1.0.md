# 已审核公共 RAG 发布快照 1.0

新发布若需要逐条区分原文依据、建模推论和应用侧条件，使用[发布合同 2.0](reviewed-public-rag-release-2.0.md)。本页保留为历史逐卡审核合同；1.0 审核不包含逐条主张裁决。

`sylph-tr.reviewed-public-release/1.0` 是宿主为 A/B/C 和后续检索运行冻结公共知识的文件合同。它不改变六模块需求，也不提供协议证明。完整校验代码在 `src/sylph_tr/rag/knowledge_release.py`；发布前仍须由人逐卡核对来源解释和适用性。

顶层恰有 `schema_version`、`release_id`、`status`、`documents`、`reviews`、`manifest`、`release_sha256`。`status` 只能是 `active`；`release_sha256` 是其他六个字段的规范 JSON SHA-256。宿主必须从独立于检索请求的发布注册表传入 `expected_release_sha256`；撤回摘要须传入 `revoked_release_sha256`。读取器拒绝哈希不符、撤回、目录缺项、重复项、旧审核、同人自审和未审的开发卡片。

每张 `documents` 卡片使用现有公共检索格式，必须有 HTTPS 来源、协议族、用途与操作引用、适用前提和 `knowledge.provenance.interpretation_status=independently_reviewed`。每张卡片恰有一条 `reviews` 记录，其 `document_id`、`content_sha256`、`source_ids` 与当前卡片相同；`author_id` 和 `reviewer_id` 不同，`source_fidelity` 与 `modeling_applicability` 均为 `accepted`，并有非空 `review_notes`。这些字段记录审核结论，但读取器无法验证审核人的现实身份或判断结论是否正确。

`manifest` 使用现有 `sylph-tr.benchmark-rag-policy/1.0` 宿主策略；其文档注册表必须与发布卡片逐项一致。发布 ID、卡片、审核和隔离策略一起进入发布摘要。修改任何一处需产生新发布摘要及新的宿主 pin；旧 A/B/C 运行继续绑定旧摘要。不能把 `artifacts/layer1-handoff-20260923/rfc-rag-development-catalog-v2.json` 改名或改 `reviewed_public_snapshot` 标志后直接发布：其中三张卡片仍待独立语义审核。

`tools/evaluation/prepare_layer1_rag_comparison.py` 接受两种本地宿主规格。旧规格保留 `trusted_catalog`、`host_manifest`、`task_id`，对非空目录只报告 `host_configured_public_snapshot_and_atomic`，**不声称已审核**。新规格改用 `public_release: {path, expected_release_sha256}` 和 `task_id`；入口先加载并验证发布，再用同一 `documents` 与 `manifest` 准备 A/B/C。运行目录额外保存 `release-binding.json`，绑定发布、目录、策略、比较产物的哈希及审核条数。可选 `revoked_release_sha256` 列表由宿主规格提供。规格是本地宿主配置文件，不是面向外部请求的自我认证字段。

实际模型调用入口 `tools/evaluation/run_layer1_rag_comparison.py` 对非空目录要求 `--public-release`、`--expected-release-sha256` 和 `--task-id`。它从比较文件旁读取 `release-binding.json`，重新加载宿主 pin 指向的完整发布，并核对发布摘要、清单、全部卡片摘要、审核数量、任务 ID 和比较产物摘要；任一项不符就不创建运行目录或调用模型。可用重复的 `--revoked-release-sha256` 传入宿主撤回列表。可选的 `--host-manifest` 必须与发布中的清单一致。运行记录会复制绑定文件；使用 `--verify-output` 复核非空目录时也要提供相同的宿主发布参数。旧规格仍可用于离线准备和检索分析，但不能直接启动带非空目录的模型 A/B/C 调用。空目录的纯原子操作对照保持原有入口。

本轮只有合成测试发布，没有真实审核发布。`release-binding.json` 证明本次请求使用了哪个宿主 pin 及其内容，不证明卡片语义正确、检索有效或生成结果安全。真正发布需先完成逐卡独立审阅、固定协议族/派生隔离和来源可用性，再把摘要写入宿主配置；运行时若采用该发布，也必须由宿主加载，不能信任客户端提供的对象。

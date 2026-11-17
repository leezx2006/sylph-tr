# 六模块结构化交接迁移

本文描述当前工作树中的接口，不代表真实协议效果或安全认证已经通过。

## 旧记录与新请求

已有六段摘要记录可继续读取。新提取默认 `outline_format=structured_v1`；显式 `structured_v2_1` 启用结构 1.1 和来源锚点传输 2.1，允许网络获得的密钥事实位于交互模块；显式 `structured_v2_2` 保持结构 1.1，但改用来源目录 1.1 的较细文本片段和提取传输 2.2；显式 `legacy_v1` 保留旧输出。旧摘要不会自动获得结构事实或来源覆盖认证。新摘要编辑与字段回答分离：字段回答使用 `structure_review.decisions` 和独立补充文档，原来未说明的信息保持可见。

共享对象的 `scope` 现在也可以逐项确认、保留或回答。沿用现有决策格式，`fact_id` 填对象 ID、`field` 填 `scope`；回答仍须附精确定位的用户补充来源，并进入 `field_sources["对象ID/scope"]`。旧审核响应不含对象决策时仍可读取，未知范围继续留在 `unresolved_items`；回答范围会改变审核及交接哈希，不会仅因修改六段摘要而自动消除未知。

交接读取现在核对所有 `field_sources` 的目标字段、已回答状态、用户补充类别和引文字符位置。合法旧记录不需要改版；离线导出若曾把无效或不对应的来源写入该映射，即使自行重算内容哈希，也会被拒绝，须从原始审核记录重新导出。

调用方保存服务端返回的 `clarification_id`，运行时凭此加载不可变审核。不能把导出的 `layer1_output` 当作客户端授权凭据。原文、协议 ID 或审核改变时重新提取和确认；未修改记录的重放幂等。

一个 `clarification_id` 的确认记录写入后不可修改；同一草案的不同答复会被拒，修改答复需准备新草案。当前 `review_revision=1` 表示该不可变草案内唯一的一次确认，跨草案身份由新 `clarification_id`、草案哈希和审核哈希区分；它不是全项目递增计数。

结构化模型传输默认 `layer1-extraction/2.0`：主机提供编号原文，模型返回 citation_ids，主机填入准确来源位置。显式 `structured_v2_1` 返回 `layer1-extraction/2.1` 和 `layer1-structure/1.1`；主机按当前原文生成准确来源 ID 枚举，并拒绝把 `acquisition=network` 的密钥事实放在 `initial_trust`。显式 `structured_v2_2` 返回 `layer1-extraction/2.2`，为同一原文重新生成目录 1.1；旧目录 ID 不得跨版本复用。这项归类和切分检查都不是公钥信任或语义保真审核。外部 structured_v1 请求及 canonical 草稿/审核接口不变。自定义提供方和测试替身须遵守所选 response_schema，不能继续提交旧数值位置对象；系统不会静默回退为旧模型输出。原始响应和编译收据保留，来源 ID 不赋予语义审核权威。详见 [提取合同](../architecture/layer1-extraction-source-anchors-v2.md)、[目录 1.1](../contracts/layer1-source-catalog-1.1.md)及 [1.1 结构合同](../contracts/layer1-structure-1.1.schema.json)。

网页的六类需求审核现提供显式“来源片段与备选逻辑（实验）”选项，请求使用 `outline_format="structured_v2_3"`、[提取 2.3／结构 1.2](../contracts/layer1-source-logic-1.2.md)；默认兼容选项仍使用旧 `structured_v1`。切换格式会清空当前草稿，恢复记录时按存储的格式显示。若草稿含尚未选择的原文逻辑组，确认仅保存需求版本，网页的直接生成按钮保持禁用，宿主也会返回 `unsupported`；既有协议的固定模型验证沿用原有入口。来源解释及任务范围分别使用[1.1 审核合同](../contracts/source-interpretation-review-1.1.md)和[1.1 范围合同](../contracts/task-scope-review-1.1.md)，确认勾选框不代替这两份审核。

交接 sections 新增可选配对字段 proposed_text/proposed_source_spans，保留审核前摘要的来源。当前构建器提供这对字段，旧记录缺省仍兼容；消费者不得将其解释为用户修改后文字的来源。第二层收到完整信息，检索查询仍只投影当前 text、retain_unknown 和 origin。

新构建的交接在上述来源字段旁还保存 `proposed_question`，表示审核前该栏目原有的澄清问题；它不是原文事实。若该栏目选择保留未知，`unresolved_items` 中的 `section/<栏目>` 问题必须与 `proposed_question` 一致。历史交接仅有 proposed_text/proposed_source_spans 时仍按旧格式读取，但无法从该旧格式反证原始问题的文字。更新校验器还会重算字段未知项及机械一致性；旧包若报 `layer1.derived`，需由主机重新运行原始审核流程，不能只重算内容哈希。

未解决字段及对象作用域的 cell 现在可附带 `cause`。旧三字段 cell 仍有效；消费者应更新 schema，以接受带原因的闭合分支。已确定字段不携带缺口原因。`not_stated` 只表示当前提取未确定，不能推断完整来源没有规定；未标原因时按 `unassessed_missing_information` 处理。其余原因包括 `source_context_missing`、`source_unspecified`、`representation_unsupported`、`extraction_error`、`source_ambiguous` 和 `source_conflict`。原因随提案、审核和完整交接保留，本身仍需来源解释审核。

## 新协议与既有协议

- 新协议使用真实枚举 `synthesize_new`。主机将结构审核哈希纳入原有文本缓存身份，模型输入单独携带完整六模块。
- 既有协议使用 `model_existing`。先准备原有固定模型文件：原文、requirement_environment、fixed_semantic_action_plan、document_contract。来源合同仍需冻结环境和计划的完整根，并通过原有未知/歧义准入。
- 给固定模型附加六模块审核时，在提取请求中同时提交上述三份结构输入，另附 protocol_id 与提取提供方配置。提取只把原文交给模型，不把固定计划或来源合同根当作提取答案发送。
- 确认后固定模型的原文不附加审核摘要，避免破坏来源合同。审核版本通过独立交接哈希绑定。主机比较环境时沿用已有规范化规则；不因补齐主机默认字段而误判需求改变。
- 界面导入固定模型后可选择附加六模块审核，启动验证时只额外发送审核 ID。后端重新核对来源和固定产物，不启用生成、检索、搜索或自动修复。
- 本次没有开放“既有协议裸原文直接生成新模型”，也没有允许已注册的冻结任务追认新需求。未注册任务的候选保真签名不能替代严格接受所需的主机注册、冻结性质和执行证据。

## 第二层及训练导出

新生成与修复调用使用 `sylph-tr.layer2-input/1.1`。字段为 layer1_output、source_context、operation_contract、retrieval_context、retrieval_context_sha256、candidate_context，可附带 environment_public 和受限 task_context。`layer1_output.host_consistency` 提供宿主从六模块重算的公开检查状态、跨模块诊断及输入可用性；逐字段未知和来源陈述状态已在结构、未解决项与覆盖账本中出现，不在此重复。它不是原文事实、审核结论或安全证明，笼统 `consistent` 及私有标志不进入模型。首次调用 candidate_context 为 null，尚未构造环境时省略 environment_public。历史 1.0 输入仍可读取；A/B/C 准备器会将其统一升级为 1.1 再配对，不将两种输入混为同一请求哈希。

宿主一致性算法升级为 `layer1-consistency/1.1`：同一作用范围内的本地生产与显式消息传递共同构成有根输入可用性路径；显式未来来源和无根循环不算可用。旧审核交接若保存的是 1.0 计算结果，当前校验会要求从原草稿与审核记录重建交接，不能只替换诊断或内容哈希。

冻结的 RFC 开发预览草稿另有只读兼容比较：仅当现行草稿与旧草稿除一致性版本标签外完全相同，且重算的旧草稿哈希也一致时，允许复现旧 A/B/C 预览。此例外不适用于第二层正式交接或生成准入。

计划和单步骤补丁继续使用原生对象；信息结果采用 status/items。移除早期设计稿中的统一 kind/payload 包装。模型不得提交审核签名或自称需求已经验证。

信息结果的[当前合同 1.1](../contracts/layer2-information-result-1.1.schema.json)允许 `target.kind="relation"`、`target.id=<关系 ID>`、`target.field=null`，用于定位跨模块关系本身的缺口或冲突。主机核对 ID 并附上该关系的独立来源；不存在的关系或给关系填写字段名仍拒绝。旧 [1.0 合同](../contracts/layer2-information-result-1.0.schema.json)保留供历史记录读取，但按旧枚举实现的客户端须升级后才能接受关系目标。此能力只提供准确定位，不表示该关系的语义已经审核通过。

当前系统指令明确允许关系目标，并将 `layer1_output` 称为“提供的结构化需求上下文”，不再把尚未审核的实际提取或合成样例描述成“已审核需求”。新生成的 A/B/C 请求使用 `sylph-tr.layer1-rag-comparison/1.2` 和 `prompt_revision="1.2"`；运行时请求与新导出的三类结构化 SFT 样本使用同一新指令。需要复核历史对照时，在实验规格中显式设 `prompt_revision="1.1"`（关系目标，但保留旧“已审核”措辞）或 `"1.0"`（旧目标枚举与旧措辞）；各版请求哈希、模型输出和成本必须分账。历史 SFT 行不会被原地改写，新导出不能与旧提示版本混为一组训练数据。

高层 `RequirementSemanticPlan` 的签名认证关系与收到公钥的 `signature_checks` 可成对提供 `signing_key_id`、`verification_key_id`，以保留第一层对象表中已有的密钥 ID。身份一致性目标可成对提供 `running_event_id`、`commit_event_id`，以保留来源中明示的事件 ID。主机只接受完整成对引用并继续派生类型、密钥用途和事件守卫；省略这些可选字段的旧计划沿用原有派生命名。若第一层没有确定相应 ID，不应为通过对齐而猜测或伪造。合成往返示例见 [`registered-requirement-plan.json`](../../examples/layer1-structured-handoff/registered-requirement-plan.json)。

三类可运行合成样例及导出位于 `examples/layer1-structured-handoff/`。从仓库根目录运行 `python examples/layer1-structured-handoff/build_examples.py` 重建。样例是 synthetic_fixture/test_fixture_only，不能计入精审真实协议或模型效果结果。input 与实际运行时同形；audit、来源分组和参考输出不拼入 user message。

`export_preference_rows` 现在和 SFT 导出一样先校验整批数据，包括来源绑定及跨分组隔离。新结构化三类任务的偏好提示直接使用同一份公开 `layer2-input/1.1`，不再拼入训练记录自带的 `instruction`；审核类别和来源分组仅保存在导出元数据。含私有审核/参考答案字段的负例、与正例完全相同的负例均被拒绝。旧版已导出的结构化偏好样本应从原始训练记录重新导出，不能沿用旧的 `{"instruction", "input"}` 提示格式；非结构化旧任务维持原格式。

已知基准集与 RAG 语料的哈希必须传给 `export_sft_rows(..., benchmark_hashes=..., rag_hashes=...)` 或 `export_preference_rows(...)`；导出器会再次执行与 `validate_dataset` 相同的排除检查。省略哈希参数只表示没有提供外部排除表，**不能据此报告已经排除与基准或语料的重叠**。结构化样本仍会独立检查协议族、来源、结构家族与派生关系的跨分组泄漏。

结构化样本若实际携带公共检索卡，导出前还会逐卡检查 `source_ids`：卡片的 `family_id` 不得等于样本协议族，任一来源 URI 去掉片段后不得等于样本来源 URI。即使重算公开输入哈希，这两种直接重叠仍拒绝。该规则只覆盖显式身份和 URI；别名、翻译、改写及间接派生仍需由宿主知识清单和人工谱系审核识别。没有来源 ID 的卡片无法用于该训练导出。

训练记录现在与比较准备器执行相同的分组约束：`reviewed_correct` 只能配 `annotation_status=reviewed`，`synthetic_fixture` 只能配 `test_fixture_only`。此前混用这些标签的记录会被拒绝导出；应按真实审核情况修订来源分组或补充实际审核，不能仅修改标志以取得“正确输入”资格。`observed_layer1/pending_review` 仍可保留用于开发检查，导出不会自动改变其审核状态或签发保真结论。

用于真实 LoRA 训练前还需执行[三类结构化样本预检 1.0](../contracts/semantic-lora-preflight-1.0.md)：固定底座和 tokenizer 提交、检查完整样本 token 长度及助理 loss mask。`observed_layer1/pending_review` 不可直接进入该训练入口；合成样本仅可用显式烟测标志检查数据链路。预检不加载模型或生成 adapter，历史玩具低秩烟测不能替代真实 SFT/LoRA 结果。

`reviewed_correct` 的生成／修复训练和 A/B/C 比较还要求外部 `audit.task_scope`：包含 `task_id`、非空且去重的 `required_targets`、当前 `layer1_output_sha256`。目标引用使用 `fact_id/field`、`object_id/scope`、`statement/statement_id` 或 `relation/relation_id`，必须真实存在且已解决。关系目标默认待审；仅经[版本化关系语义审核记录](../contracts/relation-semantic-review-1.0.md)明确接受并绑定当前交接、关系和支持陈述后，才解除该关系缺口。绑定过期、范围缺失或必需项未解决时拒绝准入；旧记录需补充实际范围审核，不能只补一个无关字段来通过。澄清训练可保留任务必需的未知项。这个检查仅验证声明范围内的机械完整性与审核记录绑定，不证明范围完备、解释忠实或获得运行权限。

后续正确输入组还必须提供 [`audit.task_scope_review`](../contracts/task-scope-review-1.0.md)：逐条给当前交接中的所有来源陈述和关系填写纳入、支持或排除决定及理由，并绑定原文、交接和 `required_targets`。只提供原来的 `task_scope` 的历史正确输入记录现在会被拒绝，须根据原始来源重新完成范围审阅；不能自行重算一个空白记录。记录只在审核元数据中保存，模型输入不含审阅者身份或审阅哈希。主机验证的是完整枚举和一致性，审阅者独立性与排除理由的语义正确性仍由数据治理核实。

## 输出检查与保真证据

读取运行结果中的 `layer1_output_alignment`。逐项区分 matched、pending、unmapped、mismatch；完整报告含原文、事实 ID 和输出指针。unknown、unmapped 或引用匹配都不代表自然语言解释正确。

交互模块的 `local_check` 现在有一个[有限的机械对齐子集](../contracts/layer1-local-equality-alignment-1.1.md)：当 `predicate` 恰为规范形式 `equal inputs`、`inputs` 恰有两个已知对象 ID、执行者和范围已知时，对齐器寻找同一执行者的 `compare_bound_field(left_ref,right_ref)`；缺失的动作标为冲突，多处候选保留待审。若 `on_success` 使用 `emit EventId`，只有比较与唯一的事件发出位于同一已展开步骤且比较在前，才把成功条件定位为匹配；跨步骤、未展开或多处发出仍待审，前后倒置则报冲突。失败分支仍保持待审，`matched` 仅表示可比动作和顺序存在，不证明原文解释、轨迹可达或所有拒绝路径。普通自然语言谓词不被猜成等值检查。旧输入不必改写；若要使用此规范形式，必须经来源解释审核确认其确实表达原文条件。

对于本版本新运行、携带六模块交接且通过确定性编译和模型文本表面核对的候选，还可读取 `layer1_compiler_lineage`（`sylph-tr.layer1-compiler-lineage/1.1`）。按 `statement_id → fact_ids/relation_ids → compiled_rule_ids → emitted_event_ids/property_ids` 检查实际编译产物，再由 `compiled_locations` 定位最终 `.spthy` 中的规则、事件事实和引理；报告的 `binding` 保存当前交接、对齐、环境、计划、DSL、AST、表面核对和模型哈希。旧运行结果没有该字段或仍是 1.0 时不能从旧报告推断模型文本位置，应重新运行候选。空的规则或性质 ID 保留为无直接机械定位，不能解释为需求已经满足；该报告始终不是语义或安全证明。

若第一层明确引用一个作用范围已知、可与第二层环境集合直接比较的稳定对象 ID（角色、密钥、数据、消息或状态），而第二层完全没有该 ID，报告仍将对象标为 `unmapped`，同时给出 `layer1.output_object_unmapped` 确定性诊断并在证明器之前拒绝候选。别名不会被猜成同一对象。会话对象目前没有同构的环境集合，仍保持未映射待审；未被明确事实引用或作用范围仍未知的对象也继续待审。这项检查只证明可比对象的 ID 保留，不证明原文解释正确。

对于新生成的高层 `RequirementSemanticPlan`，可比 ID 与确定的环境字段会在环境刚展开时先行检查。直接比较消息的发送方、接收方和字段，密钥的种类、拥有者、获得方式及配对，状态的拥有者、初始值、字段和生命周期，以及已声明的安全目标种类与可比参数。明确冲突触发现有高层计划修复回合，诊断携带事实 ID、字段、期望/实际值与原文位置；两轮内仍不一致则停止，不继续生成动作。直接导入的环境或恢复的高层检查点没有自动改写通道，明确冲突将停止后续动作生成。没有审核交接的旧调用仍走原路径。早期报告使用 `sylph-tr.layer1-environment-facts/1.0`；仅依赖动作的操作、接收检查、顺序和关系保持待审，由最终的 `layer1_output_alignment` 检查。旧 `sylph-tr.layer1-environment-identity/1.0` 读取接口继续可用，只报告共享身份，不作为运行时的完整早期门槛。

明确输出冲突在证明之前停止。环境冲突返回 layer1_output_rejected；可定位的动作冲突可沿用现有局部修复，补丁仍重新检查整个候选。

接收方未说明、存在歧义、不支持或无法完成身份映射时，检查执行者的对照保持 pending；不再用未知接收方与已知执行者比较而错误产生 mismatch。原文明示的不同接收方/执行者，以及明确缺失的操作，仍按对应的确定性检查报告。

签发带六模块候选的独立保真证据时，把当前服务端审核交接传入 `semantic_action_fidelity_binding_for_candidate(..., layer1_output=bundle)`。证据同时绑定原文、来源合同（若有）以及审核版本。审核变化后，旧签名不能复用。

## 检索切换及验证边界

`SYLPH_TR_LAYER1_QUERY_STRATEGY=A|B|C|D` 选择整体、关联、派生问题或当前缺口查询；默认 A。D 是新增的可选机制，不改变既有 A/B/C 实验的定义。缺口绑定交接、候选及阶段；旧检索上下文如果绑定另一份审核或策略，将被拒绝复用。查询共享返回上限和公共可见候选，生成仍接收完整六模块。缺口视图超出预算时按整项省略并记录 ID，不能把省略理解成问题已解决。

上一版 A/B/C 查询投影 `sylph-tr.layer1-query-plan/1.4`：B/C 先用未花完的总字符预算补齐各自模块来源事实，再加入关联内容和 C 的派生问题。历史 1.3 查询仍可读取，旧 RFC 离线预览继续按 1.3 重建；用 v6 来源的预览单独记录为 v5 证据文件，不与旧质量结果混算。[来源核对与建模方案 v2](rfc-source-review-and-model-plan-v2-20260923.md)保留其任务范围和阻断项。

当前默认查询投影升级为 `sylph-tr.layer1-query-plan/1.5`，B/C 的事实以对象 ID 引用、对象信息按查询去重，并先装来源事实。历史 1.3/1.4 显式指定 `query_revision` 时仍按原算法重建；v7 来源及投影 1.5 的新预览见[建模方案 v3](rfc-source-review-and-model-plan-v3-20260923.md)。旧预览、模型成本和质量账本不与新版本混算。

新增显式 `query_revision="1.6"` 时，B/C 在自身事实之后优先携带紧凑的显式关系，预算不足的关系由 `omitted_relation_ids` 记录；A 也记录该账本。底层查询构造器默认仍为 1.5，旧查询/检索缓存必须按其原版本重放，不得重解释成 1.6。[RFC v9 来源候选与离线预览](rfc-source-bound-candidates-v9-20260923.md)演示关系进入检索而不改变完整六模块生成输入；该待审候选不能进入正式生成。

正式检索上下文、A/B/C 请求准备器及 `prepare_layer1_rag_comparison.py` 的宿主实验规格现也接受显式 `layer1_query_revision="1.6"`：三路共用该版本，检索绑定记录版本并拒绝重哈希后的跨版本混用。新 A/B/C 请求准备器缺省使用 1.6；显式 `layer1_query_revision="1.5"` 可重放历史对照。底层检索与查询构造器的缺省仍为 1.5，既有缓存按原格式验证。交接构造时，关系只有在**事实端点相交且引用了该陈述的同一原文片段**时才写入该陈述的覆盖记录；仅共享事实 ID 不再足以把关系归给另一句原文。交接验证从结构重新计算整条陈述覆盖记录和未分类原文，拒绝被改写的事实 ID、来源状态、关系归属、遗漏文本或伪造的语义覆盖认证。这个匹配只保证引用对应，不代替关系语义审核。历史交接若按旧端点规则多归属了关系，须由已存储草案和审核重新构造交接，并使其旧检索缓存失效；不能只改内容哈希继续使用。

可显式指定 `layer1_query_revision="1.7"` 进行新的 A/B/C 对照：A 把对象详情去重后保留一个完整查询，B/C 的来源装载顺序与 1.6 相同。正式检索、请求准备器和版本绑定均识别 1.7；三路必须使用同版，旧缓存不能改哈希后混用。1.7 尚未成为默认。v12 的[离线预览](rfc-v12-network-key-reclassification-20260924.md)只证明相同预算下来源关系的投影覆盖，未运行模型或证明器。

结构 1.2 的 `logic_groups` 必须显式使用 `layer1_query_revision="1.8"`，A/B/C 才会携带备选文字和对象引用，并记录预算造成的遗漏；1.7 或更早版本拒绝此类输入。1.8 不选择分支，也不改变正式生成准入。旧结构与旧查询版本保持原哈希和重放路径。

另可显式增加 `query_analysis_revision="1.1"`，但须同时使用查询投影 1.7。排序先解析该查询的语义内容，丢弃 JSON 格式词；旧分析 1.0 的排名和哈希仍可重建。正式检索绑定和 A/B/C 对照对象记录分析版本，拒绝跨路或重哈希的版本混用。当前 [v13 离线预览及复现说明](layer1-query-clean-analysis-20260924.md)仍使用待审目录，无模型质量结论。

公共卡正文分析可显式选择 `document_analysis_revision="1.1"`；若要避免“不适用条件中的词单独产生正向命中”，可选择 `"1.2"`。两版均仅在文本 RAG 的 BM25/RRF 模式下使用，默认仍为 1.0。1.2 保留完整卡片及负面条件供适用性判断，只从正向词法排序中排除该字段。排序、检索上下文和 A/B/C 三路绑定版本，不能混用；独立标签和已审知识发布尚未完成，不能据此报告检索质量提升。详见[公共卡正文投影说明](public-card-document-projection-20260924.md)。

公共知识可增加 `knowledge.requirements`，目前只支持已绑定对象的 value、key、state 谓词。实际入选条目的四态结果通过 `knowledge_applicability` 进入模型输入；缺少已编码前提的旧知识保持 unknown。显式冲突在排序前排除；needs_dependency 目前只支持主机已声明的有序 transcript 构造，且仅在新协议首次生成中分析补齐。不得把未知信任、未来输出或其他角色知识当成当前可用。所有状态均不授权执行，通用依赖规划和自动角色实例化尚未实现。

新公共提示与历史 A/B/C 请求不同。重新准备实验时固定当前代码、知识、模型和预算，按提示版本分账，不覆盖历史请求或直接合并其质量结果。细节见 [缺口检索与来源审核 v2](../architecture/gap-aware-rag-and-review-v2.md)。

当前证据覆盖接口、隔离、输出保留及固定模型衔接；另有 9 次合成 A/B/C 实际开发调用和两个 RFC 来源片段。真实案例的独立语义审核、正确第一层/真实第一层的真实质量对比仍待完成，不能据此声称 C 有稳定收益。逐项证据和待验收项见 [验收核对](layer1-structured-handoff-acceptance.md)。

来源覆盖的确定性检查现拒绝 `status="mapped"` 却没有事实 ID 或逻辑组 ID 的陈述（`coverage.mapped_without_fact`）。旧草稿若存在这种状态，不能仅重算哈希后继续使用；须从保留的原始响应另存修订版本，补充真实事实映射，或将陈述标为 `unmapped`／`unresolved` 并重新审核。DPoP 的[冻结真实响应与分析者候选](../development/rfc-v21-observed-extraction-20260924.md)展示了这一迁移路径；修订不计原始模型成功。

六模块一致性检查还会对“陈述已标映射，但其所指事实引用了不相交的来源位置”给出 `coverage.fact_source_unaligned`。这是一项待审核提示，不自动判定语义冲突：同一事实可能由多个句子共同支持，仍需逐项核对。历史交接如果因此与重新计算的诊断不同，应保留原始版本并重建审核记录；不能仅修改诊断或哈希消除提示。原始提取响应中的引用 ID 须先由宿主解析为来源位置，才进行这项检查。

公共 RAG 发布 2.0 增加了逐条主张审核，详见[新合同](../contracts/reviewed-public-rag-release-2.0.md)。旧 `sylph-tr.reviewed-public-release/1.0` 的读取与历史实验绑定保持原样；若要把旧卡迁入 2.0，先用当前卡片生成空白 `claim_reviews`，逐条核对来源和适用性，再将卡片 `interpretation_status` 改成 `independently_reviewed`、完成逐卡 `reviews`、重算目录和最终发布摘要，最后由宿主固定新 pin。仅更改版本号或把 1.0 审核记录复制进去不能通过 2.0 校验，也不能构成独立语义审核。

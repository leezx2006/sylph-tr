# 六模块结构化交接合同 v1

状态：首批实现，完整工程目标仍在实施。运行证据和缺口见 `../development/layer1-structured-handoff-progress.md`。

## 数据分工

`sylph-tr.layer1-structure/1.0` 记录原文解释，不是可执行 IR。兼容的 1.1 版本允许在 `interaction.facts` 记录从网络消息获得的 `key` 事实；`initial_trust` 继续用于初始已知或预置的密钥。它不凭所在模块授予公钥可信性。静态合同见 [结构 1.0](../contracts/layer1-structure-1.0.schema.json) 与 [结构 1.1](../contracts/layer1-structure-1.1.schema.json)。

- `objects`：角色、密钥、数据、消息、会话、状态；对象 ID 在该审核版本中稳定。名称、别名不参与自动合并；作用范围引用会话 ID 或 `protocol`。
- `modules`：六类事实。`state_and_threat` 分为 `state_facts` / `threat_facts`；`goals` 分为 `functional_facts` / `security_facts`。
- `relations`：显式顺序、验证对象、依赖、同一性声明和冲突。数组中的排列不隐含协议时间顺序。
- `statements`：原文陈述与事实的对应，允许 unmapped / omitted / unresolved / unsupported。
- 每个事实、对象、关系和陈述有独立 ID 与 `source`；`source_versions` 由主机按每份文档的实际内容计算，不采信模型给出的版本。

每个事实字段都是 `{status, value, question}`。`specified` 时值必须符合字段类型；其余状态值必须为 null。状态分别为 `not_stated`、`ambiguous`、`conflict`、`not_applicable`、`unsupported`，不以默认空数组补齐。`knowers_complete` 只有原文明示名单完整时才能为 true。

`source` 指定文档、来源类别和精确的 start/end/quote。位置按 Unicode 码点计数；end 不包含末尾字符。来源类别是 original_explicit、user_supplement、model_interpretation；引文一致只证明位置，不证明解释蕴涵原文。

## 审核和交接

模型提取默认使用 [主机原文片段引用 v2](layer1-extraction-source-anchors-v2.md)：主机先编号原文，模型选择来源 ID，主机恢复精确位置。默认请求仍使用 extraction/2.0 和结构 1.0；显式 `outline_format=structured_v2_1` 使用 [extraction/2.1](../contracts/layer1-extraction-2.1.schema.json) 与结构 1.1。主机审核及交接合同仍保持各自 1.0，已有记录可读取。准确引文不表示解释已经通过审核。

新提取默认结构化；六段摘要用于阅读。结构字段回答通过 `structure_review.decisions` 和 `supplements` 提交。支持 confirm、retain、answer，answer 必须指向独立用户补充的原文位置。省略的字段不改变。修改摘要不会解除原问题。若需要增删对象/事实或解释原文遗漏，应重新提取新的审核版本；当前字段回答接口不接受整份结构替换。

主机从已保存的草案和明确回答构造 `sylph-tr.layer1-requirement-bundle/1.0`，绑定原文、协议 ID、实际任务模式、草案哈希、回答哈希、审核哈希和版本。不可变确认记录只允许相同响应重放。客户端不能脱离 `clarification_id` 自带一个“已确认”结构输入。

交接校验同时要求绑定字段齐全且无额外字段：协议 ID 使用现有 ASCII 格式，任务模式沿用 `synthesize_new` / `model_existing`，四个来源/审核摘要为规范 64 位小写十六进制，审核修订号为正整数。即使重算内容哈希，缺字段、错误模式或伪造的保真权限文字仍被拒绝。该格式检查不认证审核者；运行时仍从已存储的审核记录核对权限。

交接包括完整六模块、共享对象、来源文档、字段补充来源、未解决项、机械一致性报告和覆盖记录。输入覆盖的 `output_locations` 初始为空、状态为 `not_aligned`。第二层实际候选通过 `requirements/layer1_alignment.py` 生成独立输出对照报告，不回写输入审核结果。未出现在陈述覆盖区间的文本保留为 unclassified；即使全部区间被引用，也不证明语义覆盖完整。

六段摘要同时保留审核前的 `proposed_text` 和 `proposed_source_spans`，仅说明原提案的来源。用户修改后的 text 不自动继承该来源。完整第二层输入保留这对字段，公共查询不重复加入旧摘要。历史交接没有这对字段时仍可读取，不补造来源；提供时须通过配对、类型及精确位置校验。

新交接另带 `proposed_question`，仅记录审核前的栏目疑问，不能充当来源事实。栏目保留未知时，交接校验要求 `section/<栏目>` 的未解决问题与它一致；旧包缺少这一新增字段仍可读取。校验器同时从结构事实重算字段未解决项及一致性诊断，拒绝已过期或被改写的派生记录。

审核日志与模型输入分开存储。用户确认不设置 semantic_fidelity_passed 或 security_verified。

## 输出保留检查

`sylph-tr.layer1-output-alignment/1.1` 绑定当前交接、实际环境及完整动作计划哈希，记录对象、事实字段、关系、原文陈述的输出位置与诊断。状态分别为 conflict、needs_review、explicit_fields_match。最后一种只表示已定义机械比较的显式字段相符。历史 1.0 报告仍保留原样；1.1 新增有限的规范等值局部检查对齐，不能把旧哈希改写成新版本。

检查只使用明确共享 ID 和已表示的协议范围；别名、会话范围或自由文本不能靠名称猜测。当前覆盖消息发送/接收/内容、密钥拥有者及明确种类、操作输入/输出/密钥、显式元组绑定、部分状态生命周期及访问、验证后接受、明确事件及安全目标。认证目标同时检查事件参数及对应关系，不因字段仅出现在 commit 中就宣称双方 agreement 已保留。不同本地观测的来源对应无法确定时保留待审核。

顺序检查使用主机实际展开后的操作位置与步骤依赖可达性，不依赖输入数组顺序，也不声称证明所有协议轨迹。未支持的谓词、分支、完整状态生命周期和自然语言语义仍待审核。

明确冲突在证明器之前停止；可定位到动作步骤的冲突沿用受限修复通道，环境冲突不交给单步骤补丁擅自修订。原编译器仍负责拒绝不良构计划。运行结果持久化完整 `layer1_output_alignment`，界面展示冲突、待审核、未映射和原文定位并支持下载。训练生成与修复标签也必须通过该机械保留检查。

候选成功通过确定性编译、模型文本表面核对且无明确来源冲突时，运行结果还保存 `sylph-tr.layer1-compiler-lineage/1.1` 的 `layer1_compiler_lineage`。它从已核对的陈述、事实和关系的动作位置追踪到实际生成的 Tamarin 规则 ID、显式发出的事件 ID 及可唯一定位的性质 ID，并在 `compiled_locations` 记录这些规则、事件事实和引理于最终 `.spthy` 中的字符与行位置。绑定包括交接、对齐报告、环境、动作计划、DSL、规则 AST、性质 AST、模型表面核对结果和模型哈希；表面核对失败时不发布追踪。宿主拆分 `send; receive` 步骤时，追踪使用编译器的拆分记录；环境事实没有直接动作时保留空规则列表。该报告的固定状态为 `needs_review`，不签署来源解释、形式语义保真或性质证明；它也不代表现有 RFC 开发投影已接入这条通用候选编译路径。

独立候选保真签名新增绑定 `layer1_output_sha256` 和 `layer1_source_sha256`。带六模块的候选不接受旧的未绑定审核版本证据；同时有来源合同时，两组绑定一起验证。该签名合同不改变主机注册任务、冻结性质及严格验收规则。

## 第二层

新模型调用统一接收 `sylph-tr.layer2-input/1.1`；历史 1.0 包仍可校验读取：

| 字段 | 内容 |
|---|---|
| layer1_output | 完整六模块、结构关系、字段来源和未知项；1.1 增加 `host_consistency`，只含宿主机械检查的公开状态、定位诊断和输入可用性，不包含审核决定历史，也不构成来源解释证明 |
| source_context | 原文/补充原文、精确来源及覆盖情况 |
| operation_contract | 当前主机动作/需求/补丁输出合同及信息不足分支 |
| retrieval_context | 当前调用可见的公共证据；不得覆盖已确认需求 |
| candidate_context | 修复候选、公开诊断代码/位置、依赖、原有主机修改范围；首次生成可为 null |
| environment_public | 若已存在则附带；首次输入不要求完整环境 |

现有阶段指令放在 task_context。运行时、训练样本和 A/B/C 对照共用交接构造入口，在创建完整 packet 时一并检查 task_context 的公开字段及协议 ID 绑定，避免阶段字段绕过私有目标和审核字段隔离；历史上未携带 task_context 或 `host_consistency` 的 1.0 packet 仍可读取。额外的 `retrieval_context_sha256` 绑定实际送入模型的 retrieval_context；这不是模型声称的消费证明。调用证据会核对完整公共文档以及由当前代码生成的原子算子投影，修改同 ID 的内容也不能通过。已有 Requirement Semantic Plan、RequirementEnvironment、Semantic Action Plan 及其验证职责不变。结构化提示不复制原始私有证明失败记录、审核历史或参考模型。

Requirement Semantic Plan 的主机修复调用把前一候选置于 `candidate_context`，公开诊断只保留代码和位置，`task_context.repair_instruction` 保留本轮完整替换的范围。缺少候选或定位诊断时传输边界拒绝调用；此范围与动作计划的按步骤局部补丁不同。

模型可输出原有计划/补丁，或者 `{status: needs_clarification | unsupported, items: [...]}`。items 必须定位到已存在的事实字段、原文陈述或对象。主机附加来源并结束本轮生成，不把问题当作计划运行。明确结构冲突也产生该类定位结果。未知字段不自动成为不合法协议；是否能继续取决于后续动作所需条件和独立保真审核。

经审核的六模块工作流不能在启动时另带 `signature_goal` 或启用 `signature_goal_mode`；这两个旧路径属于独立的需求输入模式，不能覆盖本轮已确认的结构化需求。

## 公共检索 A/B/C 接入

`requirements/layer1_queries.py` 只从已绑定的六模块事实构造查询；当前版本为 `sylph-tr.layer1-query-plan/1.5`，历史 1.0/1.1/1.2/1.3/1.4 查询计划仍可读取：

- A：一个整体查询，按共同预算包含六类事实、章节及关系。
- B：最多六个模块查询，追加通过明确关系或共享对象引用关联的一跳事实；对象名称和别名不用于合并身份。
- C：在 B 的相同查询槽位和字符预算中加入带事实 ID 的固定建模问题。问题的 authority 为 `retrieval_question_not_source_fact`，不会变成原文事实或审核结论。

统一上限是 6 个查询、24000 个查询字符，以及原有的 3 个公共知识条目/8 个复合算子/8 个原子算子返回上限。字符数不是模型 token 数；A 实际使用一个查询，B/C 最多六个，正式实验仍需记录实际计算与模型成本。1.4 先按各模块显式事实量分配 B/C 的基础额度；若某模块有自身事实尚未放入，而其他模块留下总额度，则优先把总额度用于补齐自身来源事实，再放关联事实与关系，最后用剩余额度加入 C 的建模问题。查询只保留字段状态、已知值和未知原因；完整问句与来源仍在生成交接中。B/C 冻结相同的事实、关系和章节，C 的问题不能挤占来源事实；`function` 事实也可得到问题。超预算按完整事实或问题省略，并分别记录 `omitted_fact_ids` / `omitted_question_fact_ids`，不会修改完整生成输入。历史 1.3 分配算法保留用于旧预览的逐字重建。

1.5 进一步把每份 B/C 查询中的对象细节集中列一次，事实只引用稳定对象 ID；用共同预算按模块轮流装载自身事实，再装摘要、关联事实/关系及 C 的问题。此举避免规范检查清单反复引用同一 HTTP 请求、令牌和密钥时耗尽预算。事实与对象完整结构仍在第二层输入中；查询只改变检索投影。1.3/1.4 的旧算法保留给历史证据逐字重建。

1.6 是可显式选择的关系优先投影，当前运行时默认仍为 1.5。B/C 先装本模块事实，再装与这些事实相连的紧凑关系 ID 和端点，之后才装摘要与重复的关联事实；总预算和返回上限不变。查询计划新增 `omitted_relation_ids`，关系因预算未出现时不再静默。C 在 B 的同一事实和关系上增加派生问题。1.6 的 [RFC v9 离线预览](../development/rfc-source-bound-candidates-v9-20260923.md)只检验投影覆盖与检索结果，不是语义审核或默认策略变更。

1.7 也是显式选择：A 的整体查询将共享对象细节集中列一次，事实只引用对象 ID，然后在同一字符预算内装入事实、关系与六模块摘要；B/C 延续 1.6 的关系优先顺序。三路均记录遗漏账本，1.7 不适用于缺口策略 D。[RFC v12 的 1.7 离线预览](../development/rfc-v12-network-key-reclassification-20260924.md)显示 DPoP 的 A 路不再遗漏四条关系，但这是查询覆盖改进，不是生成质量结论。运行时默认仍为 1.5，历史投影与预览按各自版本重放。

排序可另显式选择 `query_analysis_revision="1.1"`，要求查询投影 1.7：它解析查询 JSON，只从明确的文本值、事实/关系类型、摘要和派生问题抽取检索词，忽略结构 ID、状态和来源元数据。[当前离线对照](../development/layer1-query-clean-analysis-20260924.md)记录相同查询与知识目录下的排序变化。默认分析版本 1.0 不变，不能把格式词清洗当作 λ-DSL 结构匹配或语义审核。

多个查询在同一已过滤公共候选子集上做 BM25/RRF，再按等权查询 RRF 合并，最后统一应用返回条数和证据字符预算。无匹配条目保持零相关度。目标族隔离发生在统计与排序之前；未创建新向量索引，也未接入神经重排器。

主机环境变量 `SYLPH_TR_LAYER1_QUERY_STRATEGY` 可选择 A/B/C，默认 A。运行时重新校验存储审核，并将交接哈希与策略写入检索上下文；审核改变后旧检索上下文拒绝重用。C 尚无真实效果证据，不能据此推荐为默认。

## 三类训练合同

现有 `training.validate_dataset` / `export_sft_rows` 新增 `SemanticPlanGenerate`、`SemanticPlanRepair`、`SemanticPlanClarify`，旧五类任务及其小型低秩冒烟保持兼容。

新记录使用完整运行时 packet 作为 `input`；user message 直接序列化它，不再另包 instruction/input 外壳。模型输出须符合 packet 中的 operation_contract。生成标签通过现有动作展开器，补丁通过原有单步骤替换及完整候选检查；澄清/不支持结果只能指向实际存在的字段、陈述或对象。输出检查不证明源文保真。

`audit.validation_environment` 仅供标签机械检查，不进入 messages。首次生成输入可以不带环境；澄清样本也可以没有审核环境。若输入附带 environment_public，它必须等于审核环境的公共投影。`audit.layer1_input_kind` 区分 reviewed_correct、observed_layer1 和 synthetic_fixture；annotation_status 独立记录 reviewed、pending_review 或 test_fixture_only。这些标注不是自动签发的正确性证书。

训练校验与 A/B/C 请求准备均拒绝自相矛盾的分组：reviewed_correct 必须配 reviewed，synthetic_fixture 必须配 test_fixture_only。observed_layer1 可保留 pending_review；来源类型和审核状态继续在模型消息外记录。公共输入递归拒绝 `audit`、`layer1_input_kind`、`annotation_status` 和已知放行/保真标志，即使检索上下文哈希已重新计算也不能携带这些元数据。该字段检查仍不能识别藏在自然语言中的答案泄漏，需要数据来源治理。符合标签约束不证明自然语言保真。

来源哈希须匹配绑定原文。协议族、来源哈希、source_group、structure_group 和 parent_ids 的连通分组不得跨 train/dev/test/ood；共享但未导出的父记录也参与派生分组。调用者提供的 benchmark_hashes/rag_hashes 同时检查内容哈希与声明源哈希。输入递归拒绝审核记录、隐藏评测字段和参考答案的保留键；这不能识别所有藏在自然语言中的答案泄漏，仍需数据来源治理。

三类可运行开发样例见 `../../examples/layer1-structured-handoff/README.md`。它们是合成接口材料，尚无精审真实训练集或生产 LoRA 运行。

## 兼容和边界

- 新提取：省略 outline_format 或指定 structured_v1 时沿用提取 2.0；需要把网络收到的密钥放入交互模块时显式指定 structured_v2_1。前端已支持字段回答。
- 旧调用：显式指定 legacy_v1；只接受六段结果，记录不被伪装成结构化事实。原有保存的六段草案/确认仍可读取。
- 新协议路径中，原文或摘要更改影响原有源文本哈希；仅结构/回答更改也会把新交接哈希加入源文本身份，令旧缓存/检查点不再匹配。固定模型路径保持原文不变，使用独立交接哈希绑定审核与保真证据，且不启用生成检索缓存。
- `synthesize_new` 是当前新协议枚举，不是 design_new。
- `model_existing` 可在提取请求中同时提交 requirement_environment、fixed_semantic_action_plan、document_contract；三者必须齐全且先通过原有全根冻结与精确原文准入。审核保存这三份输入，确认不重写原文。运行、重启和重试重新核对存储审核及固定产物。界面导入固定模型后可选择六模块审核，后续验证不调用生成、RAG 或自动修复。裸原文的既有协议新生成仍不受支持。已注册任务仍不得直接继承新的解释；未注册固定任务不能凭六模块确认或旧签名获得严格接受。
- 目前的来源位置、JSON 形状和部分显式关系可机械核对；自然语言语义保真、完整生命周期和协议安全没有因此自动得到证明。
- 当前已接入 A/B/C 查询与三类 SFT 合同及合成样例，并完成 9 次合成开发调用；没有重建 RAG 索引、启用神经重排器或生成精审真实训练集，真实协议效果仍未验证。两份 RFC 修订草稿及 15 条来源陈述见 [真实来源审核材料](../development/layer1-real-source-review-20260922.md)，它们仍未确认，不能计入 reviewed_correct 组。

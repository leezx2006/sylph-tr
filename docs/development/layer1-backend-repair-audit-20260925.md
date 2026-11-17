# 第一层后端修复流程审查（2026-09-25）

本轮范围：`structured_v2_3` 的对象注册、首次提取、候选诊断、自动补丁、来源筛查与复核、人工修订、存储、恢复和调用预算。未审查 RAG、第二层生成或证明器。本轮为审查，不修改产品实现。

结论：确认 **18 项实现或流程缺口**，另记录 **2 项能力边界**。这些不是 18 个独立安全漏洞，也不构成形式化穷尽性证明；P1 表示优先修正的语义保留、运行阻断、预算或持久化问题，P2 表示后续流程、诊断和合同问题。

## 证据与方法

- 实际模型运行：`artifacts/layer1-repair-live-20260925/{totp,dpop,totp-no-registry,dpop-no-registry}/`，历史运行共 7 次提供方调用；本轮只读这些记录，未新增真实调用。
- 可重复离线探针：`artifacts/layer1-backend-audit-20260925/reproduce.py`。
- 最终探针证据：`artifacts/layer1-backend-audit-20260925/run-20260925T055711836467Z/report.json`。对应子目录保留主机签名的测试运行记录。
- 回归对照：`artifacts/layer1-backend-audit-20260925/baseline-regression.xml`，334 项通过，耗时 201.49 秒。
- 探针中的模型回答、人工审核决定及内容变化均为明确的测试夹具；它们不是实际模型修复成功，也不是实际来源审核。
- 正常对照候选先确认 schema 通过、结构冲突为 0，再引入单项变异；涉及恢复的问题通过限定位置的写入失败注入复现。

现有回归全部通过，与以下反例同时成立，说明测试覆盖还不够。原始响应保存、版本哈希和不覆盖父候选等已修机制仍然有效。

## 优先级清单

| ID | 优先级 | 缺口 | 证据方式 |
|---|---|---|---|
| F01 | P1 | 错误引用可被改成“不适用／未知”，掩盖原有明确内容 | 最小补丁，完整草稿验收 |
| F02 | P1 | 无有效草稿的失败候选不能查询、复核或提交人工修订 | 生产运行入口的模拟调用 |
| F03 | P1 | 字段单元为 null 等值时，修复上下文构造仍会抛程序异常 | 8 类单元变异及运行入口 |
| F04 | P1 | 人工修订漏继承父版本失败的自动修复次数 | 两次失败后经人工子版本触发第三次 |
| F05 | P1 | 父子版本跨文件保存不具备可恢复的提交过程 | 两种保存位置的故障注入 |
| F06 | P2 | 对象注册为单次提议，没有受限修复入口 | 两份真实对象表响应 |
| F07 | P2 | 列表元素的 schema 错误不能归到所属字段 | 路径映射对照及 DPoP 真实输出 |
| F08 | P2 | 模块引用超限没有修正通路 | DPoP 真实输出，19/22 条有效引用 |
| F09 | P2 | 来源疑点只能定位事实字段，不能定位对象或关系等 | 对象类型疑点响应被拒绝 |
| F10 | P2 | 补丁失败反馈不够具体，重复失败补丁不做进展判定 | TOTP 两轮编辑内容完全相同 |
| F11 | P2 | 筛查失败与内容修复未分开恢复，重试重新生成补丁 | 有效补丁后注入筛查异常 |
| F12 | P2 | 人工修订失败没有独立的候选、证据和失败尝试记录 | 连续两次人工修订筛查异常 |
| F13 | P2 | 自动修复父记录不返回子版本，重复请求不能取回结果 | 成功修复后查询父记录与重试 |
| F14 | P2 | 补建对象后的草稿仍携带旧对象注册表 | 对象表开启，缺失消息修复成功 |
| F15 | P2 | 本地 schema 校验没有执行已声明的 maxLength | 3001 字符字段完整入口通过 |
| F16 | P2 | 编译／来源位置阶段的错误未转为可操作诊断 | 网络密钥错置初始信任模块 |
| F17 | P2 | 已确认的疑点没有任何可用修改权限时仍调用修复模型 | confirmed insufficient 字段反例 |
| F18 | P2 | 全量复验未完整检查关系两端的类型 | before 的左端改为角色仍建成草稿 |

## F01：引用修正仍可通过状态降级丢掉内容

代码：`requirements/layer1_source_repair.py:475`；`requirements/layer1_checks.py:45`、`:195`。

复现：只把有效候选的一条密码操作密钥 ID 改为不存在的 ID，正确密钥仍在对象表中。随后在获授权的 key 字段提交 `status=not_applicable,value=null`，补丁、编译和草稿检查均通过。改成 `not_stated` 也通过。

证据：`pure_probes.erase_key_not_applicable`、`erase_key_not_stated`。结果包含 `draft_created=true`、`consistent=true`，但 `semantic_fidelity_passed=false`。

影响：删除整条事实的权限已收紧，但仍能通过字段状态变化绕过引用校验。这里证明的是结构门允许信息退化，并未证明通过了独立保真或安全验证。

修正：把“替换引用”与“改变适用性／撤销明确内容”分成不同授权。结构引用错误默认保留 `specified`，只能选择合法对象。确需转为未知时保留原值和行为陈述并记录理由；转为不适用或否定原文内容需要专门来源判定。对受支持密码操作增加必要输入约束。

## F02：失败候选的人工恢复入口缺失

代码：`runtime/api/runtime_clarification.py:730`、`:769`；`runtime/api/server.py:3112`、`:3761`。

复现：保存首次输出及 `information_needed` 尝试后没有生成草稿。即使已知内部 clarification ID，GET 和 `submit_revision` 都先找 draft，随后抛 KeyError。HTTP 提取失败一般只返回错误文本，不携带该候选 ID。

证据：`runtime_probes.failed_candidate_api`。`first_record_exists=true`，两个入口都失败。

修正：引入独立于“结构有效草稿”的候选状态记录；失败响应返回 ID、阶段和诊断地址。来源复核、证据补充与人工修订可以绑定失败候选；全量检查通过前仍不能交接为有效输入。

## F03：畸形字段仍会使修复上下文构造异常

代码：`requirements/layer1_source_repair.py:107`、`:287`；`requirements/layer1_dependencies.py:19`；`runtime/api/runtime_clarification.py:219`、`:494`。

复现：`fields.key=null`、空列表、字符串、数字均能被 inspect_candidate 诊断为可修字段，但 build_dependency_graph 随后直接读取 `cell['status']`，发生 TypeError。完整提取入口确认 `extraction-0` 已保存，`extraction-1` 未生成，TypeError 向外传播。HTTP 错误处理没有统一处理这一类异常。

证据：`pure_probes.malformed_cells`、`runtime_probes.malformed_cell_runtime`。

修正：区分可安全建立引用图的候选与单元形状损坏的候选；形状修正不能依赖已经完好的图。上下文、补丁解析、来源筛查都需要阶段级异常记录。保留首次记录的既有改进，并补齐后续阶段的统一失败响应。

## F04：人工子版本可重置已消耗的自动修复额度

代码：`runtime/api/runtime_clarification.py:560`、`:697`。

复现：同一来源首次提取后的两次来源修复均失败，父版本第三次请求被拒绝。提交有证据的人工修订后，子版本的 `automatic_repair_count=0`，在子版本再次确认疑点便能触发第三次自动修复调用。

证据：`runtime_probes.budget_after_manual_revision`，`third_repair_made_model_call=true`。

原因：人工子版本只继承 draft 中的次数，未计入父记录的 `source-repair-N` 失败尝试。

修正：按原始 extraction ID 管理统一额度账本，在每次调用前原子预占；子版本继承该账本而不是复制可遗漏的局部计数。来源改变并明确启动新提取时才建立新的预算域。

## F05：父子记录保存不具备完整事务恢复

代码：`runtime/api/runtime_clarification.py:626`、`:629`、`:641`、`:703`、`:713`、`:725`。

两个已复现方向：

1. 自动来源修复先保存带 child ID 的父记录，再保存子记录。子记录写入失败后，父记录已声称修复成功；再次请求却被“已有子版本”挡住，而子草稿不存在。
2. 人工修订先保存子记录，再写父关联。最后一步失败会留下孤立子版本；重试又创建一个新子版本并再次筛查。

证据：`source_child_interrupted_commit`、`manual_interrupted_parent_link`。均为故障注入，不是机器真实发生过磁盘故障。

修正：持久化操作 ID、确定性子 ID 和准备／提交状态；只在所有结果可读后发布成功关联。中断后根据准备记录恢复，重复请求返回同一结果。单文件也应采用临时文件完成写入后再发布的方式，配合跨文件提交记录。

## F06：对象注册失败不能进入修复

代码：`runtime/api/runtime_clarification.py:144`；`requirements/object_registry.py:16`。

真实输出分别把 `totp` 和 `dpop` 写成作用域引用，主机要求 `protocol` 或声明的 session ID。对象注册失败后直接退出，六模块局部修复尚未开始。对象提议提示也未明确解释该作用域规则；DPoP 还将若干报文字段误分类为密钥。

修正：为对象表建立独立的诊断和受限修正阶段，记录每轮提议。把结构引用规则与对象类型语义疑点分开；前者可按明确合同修正，后者需要来源证据，不能按字段名自动改类型。

## F07：列表错误路径误判为非局部错误

代码：`requirements/layer1_source_repair.py:27`、`:107`。

真实 DPoP 错误位于 `fields.contents.value[0]`。现有正则能识别 `.value`，不能识别 `.value[0]`；因此放弃整个局部修复入口。部分 `.status` 等子字段错误同样不能映射到所属单元。

修正：按 schema 路径结构定位所属字段，保留元素下标作为诊断细节；授权仍是受限字段修正，不升级为整条事实删除。外层容器损坏继续独立处理。

## F08：模块引用超限没有受限修正通路

代码：`requirements/layer1_extraction.py:24`、`:45`；`requirements/layer1_source_repair.py:107`。

真实 DPoP 的 cryptography 和 interaction 模块分别引用 19、22 个来源片段，上限为 12。复查这些 ID 均存在且没有重复。生成提示已经说明上限，因此不能把原因全部归于缺少提示。

修正：确定适合长输入的有界引用合同，并同步生成 schema、编译和审核；或提供“模块摘要＋引用”原子修正操作。不能机械截掉引用，否则摘要可能失去依据。仅调大上限也不等于摘要语义通过。

## F09：来源疑点合同只覆盖事实字段

代码：`requirements/source_agreement.py:46`、`:130`；`requirements/source_review.py:70`。

对象类型、别名、作用域、关系端点及逻辑组不具备独立的 finding target；返回 `/structure/objects/0/kind` 被拒绝为非受检字段。完整原文输入和覆盖疑点不能弥补缺少精确目标合同的问题。

证据：`pure_probes.object_kind_source_finding`。已有覆盖疑点和人工修订可以补回部分遗漏，此问题不意味着这些改进失效。

修正：定义 field/object/relation/statement/logic_group/section 等目标类型，每类使用单独的证据要求和修改权限。人工也应能先登记新疑点，而不是只能在模型已有疑点中选择或直接提交整份修订。

## F10：反馈粒度不足且没有重复失败检测

代码：`requirements/layer1_source_repair.py:482`；`runtime/api/runtime_clarification.py:323`。

真实 TOTP 的两轮 edits 完全相同。系统确实传了 previous_repair，但执行错误仅为“cell violates its field schema”，没有失败编辑编号、具体 schema 规则、合法候选集合和推荐分流动作。

修正：返回结构化 patch diagnostics；区分单项校验失败、整体验收失败、缺少来源审核和外部服务异常。检测去除上下文哈希后的重复 edits 及未减少的同类诊断；明确无可行修法时转复核／信息不足，不继续相同重试。

## F11：筛查服务失败不能单独恢复

代码：`runtime/api/runtime_clarification.py:607`、`:614`、`:626`。

有效局部补丁已经生成新候选，随后来源筛查发生临时异常。该候选保存在失败记录里，但没有可恢复的筛查阶段；重试从父候选重新调用补丁模型，随后再次筛查，并消耗另一个自动修复额度。

证据：`runtime_probes.failed_screen_after_valid_patch`，`stored_candidate_changed=true`，重试两次模拟调用的第一步仍是 patch。

修正：内容修复和外部筛查分别建状态、预算与重试策略。保存已验过结构的新候选为待筛查状态，重试同一候选的筛查；不能把网络／服务错误作为重新改协议的理由。

## F12：失败人工修订缺少独立记录

代码：`runtime/api/runtime_clarification.py:667`、`:683`、`:689`、`:725`。

人工提交候选和逐项证据后，来源筛查失败直接抛异常，`manual-revision-1` 不存在；再次提交会再调用筛查。提供方底层调用日志可能存在，但不能代替绑定人工候选、change_evidence、父版本和失败原因的修订记录。

证据：`runtime_probes.manual_failed_screen`。两次失败后仅见原有 draft、extraction 和 source-review 记录。

修正：接收请求时先保存带操作 ID 的人工修订尝试；校验、筛查、提交分别记录结果。成功与失败使用同一可恢复操作，避免重复调用和失去人工证据。

## F13：自动修复成功后无法从父记录恢复结果

代码：`runtime/api/runtime_clarification.py:562`、`:747`。

成功的自动来源修复建立了子草稿，但 GET 父记录只暴露人工修订的子 ID，不暴露自动修复的子 ID。再次提交相同自动修复请求报“继续审核子版本”，却不返回其 ID。

证据：`runtime_probes.source_child_recovery`。这里子草稿存在；与 F05 的半提交问题不同。

修正：统一返回版本关系、当前后继状态及操作结果；重复请求按父版本、审核哈希和操作 ID 幂等返回既有子版本。

## F14：新增对象后注册表元数据滞后

代码：`runtime/api/runtime_clarification.py:506`；`requirements/layer1_source_repair.py:343`。

在对象表开关启用的运行中，自动补丁成功补建消息对象并生成草稿。但草稿 extraction.object_registry 仍是首次对象表，其中缺少新 ID。

证据：`runtime_probes.registry_after_patch`。修复记录和最终候选哈希仍可追踪新增对象，因此不是整个溯源链丢失；缺口是当前对象表元数据与当前结构不一致。

修正：区分 initial_registry 和 current_registry；授权新增对象后派生新注册表版本，绑定父表与补丁。后续约束和展示必须消费当前版本。

## F15：声明的字符串长度约束没有实际执行

代码：`requirements/layer1_schema.py:60`；`generation/json_schema.py:203`。

`text_schema` 声明 maxLength=3000，本地字符串检查只处理 pattern 和 minLength。3001 字符的 composition 字段通过 schema、编译和草稿检查。

证据：`pure_probes.max_length_3001`。

修正：补齐当前 schema 真正使用的关键字，建立 schema 关键字清单与本地执行对照测试。严格输出提示无法替代本地执行合同。

## F16：编译阶段的结构错误没有转为可修诊断

代码：`requirements/layer1_bundle.py:61`；`runtime/api/runtime_clarification.py:89`、`:213`；`requirements/layer1_source_repair.py:521`。

把 key 事实的 acquisition 设为 network，却放在 initial_trust。编译器能准确指出它应在 interaction；inspect 层 schema 通过、没有授权字段，错误只存为 source_or_outline_error，自动修复无法得到 move_fact 权限。现有 move_fact 又共用 remove_fact_ids 授权集合。

证据：`pure_probes.network_key_in_initial_trust`，完整检查拒绝，allowed 三个列表均为空。

修正：把可定位的编译与来源检查错误提升为机器诊断；移动与删除采用独立授权。依赖图应提供需要随移动复查的引用，不能因为能移动就允许删除。

## F17：没有可用编辑权限时仍调用修复模型

代码：`runtime/api/runtime_clarification.py:555`、`:586`；`requirements/layer1_source_repair.py:235`。

已确认的来源不足疑点如果位于一般事实字段，既不能更改值，也没有删除权限。来源修复入口只检查“有 confirmed_error”，仍发起一次调用，返回的字段补丁必然被主机拒绝。

证据：`runtime_probes.confirmed_but_no_edit_authority`，allowed 为空，仍有 1 次模拟修复调用。

修正：调用前计算是否至少有一个合法操作；无可行操作时直接进入信息不足或人工修订状态，并给出原因。权限判断和模型调用预算应使用同一份主机计划。

## F18：关系端点类型缺少完整校验

代码：`requirements/layer1_checks.py:51`。

将 before 的 from_id 改为已声明角色 ID，两端都存在，但检查器只在两端都是 fact 时处理顺序；其他情况静默跳过。编译与草稿构造通过。

证据：`pure_probes.before_relation_with_role_endpoint`，schema_passed=true、structural_conflicts=[]、draft_created=true。

修正：明确每种关系允许的起点和终点类型；类型非法给确定性错误，合同未定义则给显式未支持诊断。不能声称这一反例通过了来源审核或安全验证。

## 两项已验证或代码确认的能力边界

### L01：八项补丁上限与“每轮必须全局通过”限制可修规模

最小反例构造 9 个独立引用错误：改 8 个被“仍有结构错误”拒绝；改 9 个违反补丁大小合同。两轮限制无法缓解，因为第一轮没有可接受的中间候选。证据：`pure_probes.nine_independent_reference_errors`。

这是当前事务策略的能力边界。改进需要明确“未通过的工作候选”和“可交接草稿”两个状态，按依赖分组累计受授权修订，最终仍全量验收；不能简单跳过全局检查或解除大小上限。

### L02：信息不足后的新增来源没有原工作流内的版本化恢复动作

`information_needed` 当前终止尝试；人工修订绑定原来源，提取候选只允许 original_explicit/model_interpretation 来源类别。旧确认接口虽支持 user_supplement，但启用来源审核后结构变化会要求新候选。可以重新发起完整提取，但缺少“补充来源 → 派生来源版本 → 绑定旧失败候选 → 重新审核”的明确接口。

这一点属于代码确认的流程缺口，未作真实用户补充材料的端到端试验。应保留旧来源与旧候选，建立新来源版本和新的预算域，并显式说明增加的是用户要求或补充依据。

## 建议的修复顺序与验收

1. 先收紧 F01 的状态变化权限，补齐 F03 的形状防护；把 F02 失败候选查询和复核通路打通。
2. 按同一原始提取建立预算账本及操作记录，统一处理 F04/F05/F11/F12/F13，避免分散补丁继续制造版本分叉和丢失记录。
3. 统一诊断目标与阶段分类，解决 F07/F08/F09/F10/F16/F17；对象表接入同一状态机，处理 F06/F14。
4. 补齐 F15/F18 的验收合同，并根据业务需要明确 L01/L02 的支持边界。

每项修复先把这里的反例转成正式回归，再检查正常路径。之后对同一冻结原文执行有上限的真实调用，对首次结构结果、修复后结构结果、来源覆盖、人工介入和调用次数分别统计。任何结构通过都不能改记为语义保真或安全验证通过。

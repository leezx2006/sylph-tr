# 第一层修复流程接口与历史兼容说明

本说明覆盖第一层六模块解译的增量接口和历史兼容合同。旧记录继续由原合同读取；新增字段不能被解释为来源语义审核或安全证明。F01—F18、L01—L02 的实现及对应离线验收已完成，当前源码回归为 1,085 passed、0 failed、0 skipped；具体证据性质、真实运行结果及剩余能力边界见 [收口验收报告](layer1-backend-repair-closure-20260927.md)。下列内容保留增量合同的演进过程，较新的同类说明优先适用；旧保存记录不会按新格式倒填或重新签发。

失败候选的 GET 现在可附带可选的
`reinspection_preview`（`sylph-tr.layer1-reinspection-preview/1.0`）。
当有受哈希绑定的 2.3 提取尝试，并且当前检查器的确定性诊断与已保存
检查结果不同时，预览给出来源、候选、保存尝试、新旧检查结果的哈希，
以及当前诊断和路径。原 `inspection`、原始响应、`extraction-0` 和
任何历史补丁均不改写。预览不含 `allowed`，固定
`repair_authorized=false`；不能把预览哈希当作旧补丁的新授权，也不能
因此把工作候选交接为草稿。若当前检查器无法安全重检，GET 保留旧记录，
预览显式显示 `status=unavailable`。缺少新合同所需字段的旧记录仍按
原读取方式返回，不强制迁移。需要修订时继续走绑定原候选的
`submit_revision` 和独立来源审核。

针对该预览中的 `coverage.mapped_without_fact`，失败候选现在接受
`review_working_statement` 意见，2.3 请求须增加
`reinspection_preview_sha256`（GET 同名字段）。意见记录使用
`sylph-tr.layer1-working-review/1.2`，保存完整预览快照、目标诊断哈希、
来源与候选哈希及前一版意见哈希。旧 1.0／1.1 意见继续按原合同读取。
预览检查结果改变时，旧 1.2 意见仍可查询，但 GET 会显示
`working_statement_review_stale=true`；对旧预览重复提交不再视作当前
意见，可针对新预览提交下一版意见。意见不改候选、不授予自动补丁权限；
缺少已保存快照的 1.2 记录，即使重新计算记录哈希也拒绝读取。

2.3 检查器对非法的陈述 `status` 新增定位诊断：从 schema 路径
`$.structure.statements[N].status` 归一到候选路径
`/structure/statements/N/status`，保留 `original_path`、陈述 ID、
非法值、合法枚举和所引原文位置。该诊断的 `repairable=false`、
`resolution=information_needed` 表示必须依据原文判断覆盖分类；
它不能通过 `replace_entity_field` 自动更改状态。没有其他冲突时，
首次失败返回 `layer1.repair.information_needed`，保留可查询工作候选；
人工可按原有 `submit_revision` 合同提交引证子版本，后续仍需来源审核。
旧 `extraction-0` 的检查结果和哈希保持不变；改变检查器后重新检查
同一候选会产生新诊断哈希，旧修正上下文不得复用。已有失败候选的
GET 仍读取原记录，离线回放应另存新文件，不重算旧记录以伪造通过。

2.3 内容补丁的边界诊断仍使用
`sylph-tr.layer1-patch-boundary-diagnostic/1.0`。多编辑补丁若在主编辑
循环内失败，`edit_index` 现在指向实际失败的原始补丁编辑；不存在
的事实 ID 使用 `/edits/N/fact_id` 指向补丁字段。原响应、补丁、
诊断和两轮预算的保存格式未改变。原来依赖 `edit_index=null` 判断
“无法定位”的客户端应改为按该字段是否为整数分流。

父修正操作的 `ready` 检查点已保存而提交标记尚未落盘时，子草稿的
GET 会返回 `working_candidate` 和 `commit_pending=true`，并把
`ready_to_resolve` 设为 false。该子版本暂不能接受复核、修订或最终
确认；客户端应重试原父操作，完成幂等提交后再查询子版本。
这一读写门只作用于能从父操作 `ready` 检查点识别的子版本。

修订子草稿若由父候选的 `repair-op-*-ready` 检查点提交，GET 现在
比对该检查点中的完整子草稿、首次提取尝试、父链接及提交哈希。
自动来源修正、人工修订和来源筛查恢复适用同一协议无关的绑定。
旧记录没有 `ready` 检查点时保持可读取；绑定失败不修改旧记录。

GET 读取有 `draft-prepared` 的草稿时，现将完整草稿与准备快照及
完整草稿哈希比对；不一致返回 `clarification.binding` 错误。旧版
没有准备快照的记录仍按原存储认证读取。`draft_sha256` 绑定的是
草稿形成阶段，不能对最终附加元数据的草稿直接重算并当作判定依据。

`submit_source_revision` 的来源替换和追加文档，以及
`submit_registry_revision` 的人工对象表子版本，在重试读取已保存
子草稿时会重新从提取尝试构造并核对它。草稿或准备记录与尝试不符
时返回绑定错误；有效旧记录仍可无模型调用恢复，接口和存储格式
不变。

2.3 与 2.4 提取编译器的 schema 失败现在抛带机器 `diagnostic` 的
`ValueError` 子类，合同为
`sylph-tr.layer1-extraction-schema-diagnostic/1.0`。旧
`extraction.schema` 文本前缀及编译函数签名保留；新字段定位错误和
可用来源片段，但 `repairable=false`，不自动授权补丁。旧尝试记录
原样读取，不补写诊断。

直接调用 `validate_structure` 时，错误顶层 JSON、未知结构版本和
结构 schema 违例现在返回带 `diagnostic` 的 `ValueError` 子类。
诊断沿用 `sylph-tr.layer1-structure-diagnostic/1.0`，可读取路径、
实际值、预期约束及可用来源跨度；旧 `layer1.schema` 文本前缀保持。
这只改善失败定位，不授权自动补丁，也不改变旧保存记录。

人工 `submit_revision` 现在在候选锁内重读当前草稿和最新来源复核。
若另一运行实例在锁取得前提交了新复核，绑定旧复核哈希的请求会在
模型调用前被拒绝；调用方应读取当前候选并重新提交。旧子版本和
历史记录不回写，提交字段合同不变。

2.3 单文档补丁的顶层绑定失败新增
`sylph-tr.layer1-repair-patch-binding-diagnostic/1.0`。旧
`layer1.repair.binding` 错误前缀、1.0／1.1 补丁版本和受限授权
保持不变；诊断补充顶层路径、当前及尝试值、约束、来源与父候选
哈希、当前上下文及允许范围哈希。新失败尝试会保存诊断并在下一轮
受限输入中展示；旧记录原样读取，不补写诊断，也不把错误补丁
或工作候选当成已审核输入。

2.4 引用修正补丁的顶层格式或绑定失败，现在也返回现有
`sylph-tr.layer1-multidocument-patch-diagnostic/1.0` 机器诊断，
`edit_index=null`、`path` 指向顶层字段，并记录当前值、尝试值、
schema／决策约束和原有允许的引用路径。旧异常文字前缀及补丁版本
保持不变；过期上下文仍是拒绝结果，诊断不授权新编辑，也不改写
旧尝试或历史候选。新失败尝试可在查询历史中展示诊断，并把它交给
下一轮受限修正。

GET 的 `repair_operations[].child_clarification_id` 现在从操作意图、
准备记录和提交记录中读取同一个子 ID。对象表人工子版本的旧意图
只存对象表哈希时，按创建时的稳定公式只读还原子 ID。来源补充操作即使在父链接
写入前中断，只要操作意图已保存，也会在 `status=pending` 时显示
目标子 ID；这不表示子候选已经完成或可以交接。已提交的来源子版本
不再因提交记录使用 `child_clarification_id` 而在操作摘要中显示空值。
各阶段若记录了不同的子 ID，GET 返回绑定错误。旧操作如果没有
任何子 ID 字段，仍显示 `null`；不修改、补写或重算历史记录。

GET 的 `provider_call_accounting` 从 1.0 升到
`sylph-tr.layer1-provider-call-accounting/1.1`。保留原计数及
`unverified_workflow_ids`，新增 `unverified_request_stages`：只有
某个已保存请求的 workflow 与调用阶段完全没有持久提供方证据时，
才列出其候选 ID、请求阶段和调用阶段。`stage_request_deficits` 则在
同一 workflow／阶段的预约数大于已观察提供方尝试数时，给出至少
缺少的次数。对象表局部修正现归于其实际使用的 `outline-{id}`
workflow。两个字段都不能逐次匹配请求与调用，不能把空列表理解为
“所有调用都已持久化”。这是读取时重新计算的报告；不迁移旧证据，
也不改旧草稿、审核、修正预算或交接哈希。

`retry_screen`、`retry_finalize` 和 `retry_registry_proposal` 现在与
其他候选修改入口共用跨进程候选锁。锁争用时筛查重试返回
`layer1.screen.uncertain`，对象提议续接返回
`object_registry.proposal.uncertain`；首次提取最终发布返回既有候选锁
的 `layer1.working_review.concurrent`。调用方待当前操作结束后可
用原请求重试；旧来源筛查、对象提议和提取记录保持原样读取，锁本身
不更改已有哈希、预算或模型调用预约合同。

最终确认写入 `resolution` 前现在也取得候选跨进程锁，并在锁内
读取最新草稿及来源复核。锁被占用时返回
`layer1.working_review.concurrent`，不写部分确认；调用方可在
当前操作结束后用原请求重试。已保存的旧确认和来源审核记录保持
原样读取，不补写或重算历史哈希。

草稿的 `review_source` 与 `repair_source` 现在使用已有的跨进程候选锁，
并在锁内重新读取当前草稿和最新复核。锁被占用时，前者返回
`layer1.working_review.concurrent`，后者继续返回既有的
`layer1.repair.uncertain` 类错误；调用方可在操作结束后按原请求
重试，不能把争用解释为复核已提交或修正模型已成功。旧复核和修正
记录不迁移、不重算哈希。

2.4 内容补丁若单个引用合法、但组合后引入新的跨事实冲突，仍原子
拒绝补丁。失败记录的 `repair_diagnostic` 现在沿用
`sylph-tr.layer1-multidocument-patch-diagnostic/1.0`，提供
`code=layer1.multidocument_repair.transaction`、全部修改路径、
新增冲突与相关事实来源、复验剩余诊断，以及父候选、拟议候选和
复验报告的哈希。`edit_index=null` 表示整体结果错误；旧失败记录
保持原样读取，不倒填诊断或提交拟议候选。下一轮模型只能在重新
绑定的原候选和原授权范围内修正，不能利用全局错误扩展权限。

2.4 内容修正的**编辑级**越界和 JSON schema 错误新增
`sylph-tr.layer1-multidocument-patch-diagnostic/1.0`，包含编辑序号、
字段路径、当前值、尝试值、字段类型、文档、允许路径及违反的约束。
`repair_diagnostic` 按旧字段保存在失败尝试和查询历史中，并可进入
下一轮修正输入；候选不因失败编辑而提交。顶层补丁版本、上下文
哈希或整体形状不符继续作为绑定错误拒绝，不能借诊断扩展权限。
旧失败记录原样读取，不倒填新诊断，也不重算旧补丁哈希。
`edits[i]` 自身不是对象时也按该编辑级合同返回 `/edits/i` 与
`$.edits[i]` 的 schema 约束；路径或字段缺失不会使检查器抛底层异常。
整个 `edits` 容器或顶层合同损坏仍按绑定错误处理。

2.4 多文档来源子版本在首次响应已保存但 `extraction-0` 写入中断后，
重复相同、已授权的 `submit_source_revision` 会先按旧响应和当前检查器
恢复首次尝试，再在没有首次来源筛查预约且确有受限修正动作时继续
自动内容修正；不再要求为这一步额外提交一次相同请求。父提取预约、
来源版本和候选不匹配时拒绝续接；筛查预约已存在时不重发可能已发生
的调用。旧原始响应与历史尝试不改写，自动修正仍占用原共享两轮预算。
客户端应允许一次幂等重试返回后续子草稿或带新修正记录的工作候选，
并继续区分结构通过、来源审核与安全验证。
若保存中出现筛查结果却没有对应的筛查预约，原始响应恢复现在返回
`layer1.source_revision.binding`；它不会把孤立结果当作未筛查而发起
新的修正或筛查调用。历史文件不回写，需核查缺失的预约记录。

2.4 多文档关系端点诊断现在保留检查器已有的 `actual` 端点 ID、
`actual_kind` 和 `expected_kinds`，仍绑定关系的文档内来源位置，并继续
标记为不可自动修正。旧失败记录不回写；对当前候选重新检查所得诊断
可能改变诊断哈希，旧修正上下文不得跨此变化复用。

`repair_operations` 查询按筛查结果合同核对请求哈希：
`sylph-tr.layer1-auto-screen-result/1.0` 的 `request_sha256` 指向结果内
完整来源审核请求；其他操作结果继续指向 `screen-{n}-request` 调用
预约记录。自动筛查仍需核对预约记录与完整请求共有的候选／来源版本，
以及预约中的上下文哈希与操作意向。历史文件不迁移或重算哈希；原有
两种记录都保持可读，篡改绑定字段仍拒绝。

2.3 列表引用的 `reference.missing`／`reference.kind` 诊断在原有列表
`actual` 外新增 `invalid_reference_id`，同一字段多个错误 ID 各保留
一条诊断。自动 `replace_cell` 现在要求保留旧列表中已声明且类型正确
的引用及相对顺序；无效占位仍可在原补丁范围内附原文引证补足。旧失败候选和
修正记录不回写；新诊断改变上下文哈希，旧补丁不得跨版本复用。
这是现有 2.3 诊断及补丁合同的收紧，不增加模型的编辑权限，也不把
新补入的引用当作来源语义已审核。
单值引用继续只用原有字符串 `actual`，不增加冗余字段；其来源、候选、
schema 和诊断均未变化时，旧真实修正响应仍可按原绑定回放。

六模块一致性报告沿用 `sylph-tr.layer1-consistency/1.1`；诊断列表新增
`identity.duplicate`，用于直接检查器在对象、事实、关系、陈述、
逻辑组或备选分支 ID 冲突时给出第二处路径、首次路径和重复 ID。
有效结构的报告不变；正式来源编译器本来就拒绝这些重复身份。
历史报告只读保留，不倒填新诊断，也不能把旧“consistent=true”的
**无编译依据的失败候选**视为有效草稿。新诊断参与修正上下文哈希，
旧上下文补丁须重新诊断后才能使用；该错误不授予自动改名或合并权。

有界验收脚本 `run_rfc_v21_observed_extraction.py` 仍接受原有
`--case` 两份冻结 RFC 输入；新增互斥的 `--request-file` 入口供其他
英文协议使用，且必须同时给出 `--expected-source-sha256`。
外部请求须为 `model_existing`、DeepSeek 提供方，文件内不得预设
来源或对象表闸门；这些闸门由命令行开关确定并如实写入报告。
脚本只读取请求文件一次，记录文件字节哈希与原文文本哈希，旧 RFC
来源报告字段保留。外部报告标为
`caller_pinned_hash_not_independent_review`，哈希核对只证明输入未变，
不等于独立来源审核。旧 CLI 和历史报告读取方式不变。

操作历史 GET 现在逐轮核对已保存筛查结果的操作 ID；若相应请求
检查点存在，还核对结果中的请求哈希和双方实际共有的候选、来源
版本、复核哈希。读取时发现不一致会返回绑定错误，不展示篡改的
正常历史。旧结果缺少某个字段或旧操作没有请求检查点时，不补造
该字段或改写历史文件；已有结果诊断校验仍执行。此为只读校验
收紧，不改变筛查模型调用、修正预算或审核结论。

2.4 多文档 `submit_revision` 的来源筛查最多保存两轮
`screen-{1,2}-request/result`。首轮结果明确失败时，调用方可用原
提交再次授权第二轮；首轮或第二轮请求已保存而结果未落盘时不得
重发。旧的首轮 `failed` 记录保持不可变，第二轮成功后由
`ready`／`committed` 覆盖其当前操作状态，不删除失败历史。
`repair_operations` 查询新增只读字段 `screen_result_uncertain`、
`screen_result_unknown_rounds`，并在筛查已成功而 `ready` 尚未保存时
返回 `awaiting_commit`；调用方应重复原提交以完成发布，无需再次
筛查。`manual_revision_attempt.error` 取当前操作错误，已提交后为
`null`。旧记录不回写，这些字段从已有请求／结果检查点推导；
调用方需接受新增的 `awaiting_commit` 状态值。此变化只扩大人工
续筛的最多一次明确失败后的重试，不增加自动内容修正额度，也不
改变人工来源审核与交接门槛。

2.3 补丁的早期授权拒绝新增
`sylph-tr.layer1-patch-boundary-diagnostic/1.0`。单编辑时记录精确
路径、原值、尝试值、约束及父候选／补丁哈希；多编辑无法确定哪个
编辑失败时，编辑序号保持 `null`、路径为 `$`。已有附诊断的类型、
补丁形状与后置验收错误继续使用各自合同；来源或上下文绑定失败
仍按原拒绝行为处理。旧尝试不倒填，GET 可读取旧空诊断；新诊断
不授予额外修改权限，修复模型下一轮只能在既有范围内继续。

首次自动内容补丁成功后的来源筛查，2.3／2.4 新结果统一使用
`sylph-tr.layer1-auto-screen-result/1.0`，显式保存筛查请求和当前
候选哈希、无响应时的 `raw_response_sha256: null`，以及已保存调用
错误对应的 `screen_call_diagnostic/1.0`。自动尝试和父操作显示该诊断；
查询投影 `content_repair_history/1.1` 新增同名字段，已保存筛查结果
但尝试写入中断时的恢复投影为 `content_repair_recovery/1.2`。没有响应
不等于响应格式错误，也不代表来源审核通过。旧结果不回写；旧 2.4
无版本结果若把 JSON `null` 的哈希存为响应哈希，仅允许在只读核验时
识别，新版本记录必须使用真正的空哈希。补丁生成结果和共享修正额度
保持原记录，不因筛查失败重新生成补丁。

单文档 2.3 新检查产生的编译诊断现在按编译路径寻找最近的来源实体，
为对象等非逻辑组错误保留 `source_segment_ids` 与对应位置。路径、错误码
及不可自动修正标记不变；旧尝试和旧审核记录不回写。诊断参与上下文
哈希绑定，因此旧诊断生成的补丁不能直接用于重新检查后的候选，须
按当前候选和来源重建诊断及授权范围；冻结历史记录仍按旧记录读取。

最终来源编译失败后的新失败回执使用
`sylph-tr.layer1-repair-outcome-diagnostic/1.1`，新增编译实际值、当前
候选的来源片段 ID、编译器原文位置与所属文档；编译器没有提供结构化
位置时这些值保持空或 `null`，不推断来源。其他阶段仍使用 `/1.0`。
旧 `/1.0` 回执原样读取，不倒填；新字段不授予编译错误的自动编辑权。

新的有界在线提取报告将 `rfc-v21/v22/v23-observed-extraction` 的执行
记录版本升为 `/1.1`；预检记录仍用原版本。`first_pass_structure_passed`、
`first_pass_draft_created` 在未持久化首次模型响应时为 `null`，
`repair_after_structure_passed` 在没有自动修正尝试时为 `null`，并增加
`first_pass_observed`、`automatic_repair_attempted` 和
`repair_response_observed`；已尝试修正但没有模型响应时，修正后指标
同样为 `null`。有响应但格式或结构
不通过仍为 `false`。旧 `/1.0` 文件不迁移或改写；
`reassess_layer1_observed_metrics.py` 可零模型调用地绑定旧报告、请求和
调用账本哈希，并逐条核对持久化主机尝试记录，生成新的解释记录。
计算通过率时只把非 `null` 结果计入
对应分母，不能把 HTTP 402、无修正轮次算作结构失败。旧的 1.0
聚合对照仍可读取；新版 `layer1-bounded-live-comparison/1.1` 同时记录
首次可观察数与实际进入自动修正的数量，写入新路径，不覆盖旧对照。

人工 `submit_revision` 已提交子版本后，父失败候选不再把尚未发起的自动
内容修正显示为可重试；旧 `retry_content_repair` 请求会在模型调用前被拒绝。
人工修订意图已保存但尚未提交时也采用同一互斥规则；调用方应先用原
`submit_revision` 请求恢复或处理该操作，不能改走自动修正。
对象表的 `submit_registry_revision` 意图已保存但子版本尚未提交时同样
阻止父候选的 `retry_registry_repair`，原人工请求仍可幂等续接；旧对象
提议及自动额度记录不迁移、不覆盖。
如果修正请求此前已经保存而结果未知，父候选仍显示
`content_repair_recovery.status=repair_result_unknown` 供审计，但
`next_action` 为 `null`。额度预占和原始响应记录保留，历史文件无需迁移。

## 对象表修正的显式重试

- 首次对象提议的提供方明确抛错且结果记录已落盘时，`object-registry` 尝试在既有 `proposal_response_diagnostic` 字段保存 `sylph-tr.object-registry-provider-diagnostic/1.0`，区分 `provider.failed` 与结果未落盘的未知状态。即使尝试记录写入中断，失败候选 GET 也会从已保存的 `registry-proposal-result` 只读重建同一诊断；尝试记录中的错误或诊断与结果不符时拒绝读取。原始响应为空时不虚构响应哈希，不把调用失败当成对象语义错误。旧尝试不倒填，查询可从旧结果重建。
- 首次 2.3／2.4 来源筛查的调用若已保存错误但没有响应，`source-screen-result` 新增 `screen_call_diagnostic`（`sylph-tr.layer1-screen-call-diagnostic/1.0`），用 `layer1.source_screen.no_response` 表明没有可检查的响应。既有 `screen_response_diagnostic` 继续专用于已落盘响应的格式和合同错误，此时为 `null`。GET 对新旧结果只读重建两类诊断并核对新字段；仅有筛查请求、结果未落盘时仍是未知，不凭异常文字推断提供方失败。
- 草稿后自动局部修正、人工修订及显式复筛的 `screen-N-result` 新记录也保存 `screen_call_diagnostic`；无响应且有已保存错误时为 `layer1.source_screen.no_response`，并带筛查请求及候选哈希。父候选 `repair_operations[].screen_call_diagnostics` 按轮展示该诊断；旧结果可从已认证的错误记录只读重建，新结果的存储诊断与原记录不符则拒绝读取。`screen_response_diagnostics` 仍只描述已有响应的格式与合同错误；只有请求、结果未落盘时两组诊断都为空，状态保持未知。
- 2.3 草稿后的局部补丁生成若提供方抛错且 `generation-result` 已落盘，新记录附 `sylph-tr.layer1-generation-call-diagnostic/1.0` 的 `provider.failed`，绑定生成请求和原始响应状态；失败操作与父候选 `repair_operations[].diagnostic` 均展示同一原因。旧生成结果可只读推导，不回写；新结果的请求哈希、响应哈希或诊断与保存内容不符时拒绝。只有 `generation-request` 而无结果时仍是未知，禁止隐式重复调用，也不编造提供方失败。
- 2.3／2.4 首次提取调用的 `extraction-result` 新增 `sylph-tr.layer1-extraction-call-diagnostic/1.0`，仅当结果已落盘、原始响应为空且有明确调用错误时记 `provider.failed`；失败候选 GET 的 `extraction_call_diagnostic` 从新旧结果只读核验或重建。仅有 `extraction-request` 而无结果时该字段为 `null`，仍禁止自动重发。来源子版本的首次提取共用该合同；它不表示候选结构或语义已通过。
- 首次对象表自动局部修正若第一轮是已保存的明确提供方失败，且原始提取及其父链仍有自动修正额度，调用方可提交 `{"action":"retry_registry_repair","request_sha256":"...","parent_candidate_sha256":"...","confirm_model_calls":true}`。两个哈希分别绑定原始完整请求与原对象候选；主机复核来源版本、原诊断、模型结果及现行对象 schema，只执行剩余第二轮，保留首轮响应和错误。第二轮成功后继续原六模块提取；重启后同一动作复用已保存的第二轮补丁与首次提取结果。若第一轮结果是否落盘未知、来源或父候选改变、已经人工修订，拒绝重发；父链已用尽预算时诊断只指向人工修订。第二轮失败不生成第三轮。人工 `submit_registry_revision` 与显式重试现在共用候选编辑锁，竞争请求得到 `layer1.working_review.concurrent`，可在先行操作结束后重新读取。历史记录无需迁移。
- 如果第一或第二轮补丁模型结果已保存，但对应 `object-registry-repair-N` 写入中断，同一个 `retry_registry_repair` 动作先验证请求、来源及已有模型结果，重建缺失尝试，不重发该轮模型调用。失败候选 GET 新增只读 `registry_repair_recovery/1.0`，区分 `attempt_write_pending`（可恢复）与 `result_unknown`（不得重发），并给出轮次、绑定哈希及可用动作；旧记录不倒填。结果未知时明确返回 `object_registry.repair_retry.uncertain`，不再误报为预算耗尽或普通补丁失败。
- 原始 2.3 候选若对象表已被主机接受，但在首次提取请求落盘前中断，GET 返回 `initial_extraction_recovery/1.2` 的 `not_started` 状态。调用方可提交原有 `retry_initial_extraction` 动作与完整请求哈希；主机先绑定初始对象提议、已接受补丁及当前 schema，再从同一候选 ID 发起首次提取，不重复对象表模型调用。已有提取请求但结果未知时仍沿用旧的禁止重发规则；来源或人工对象表子版本走各自的父子续接，不使用此原始候选入口。
- 多文档来源修订子候选若对象表补丁结果已保存、修正尝试记录未写完，重复提交相同 `submit_source_revision` 父操作会核对父操作请求、来源清单与子候选哈希，复用该轮结果并完成同一子候选，不重发已保存结果的那轮模型调用。若对象表已接受、首次提取请求尚未保存，重复父操作也可在对象表候选与清单绑定通过后发起首次提取；已有提取请求而结果未知时不重发。子候选 GET 的 `initial_extraction_recovery/1.3` 会显示 `not_started`、父候选 ID 和应重复的父操作。两个分支在子候选编辑锁内运行，完成后才写父操作提交记录；旧父子记录仍可读取。

## 英文来源输入约束

- 新的六模块提取只接收英文协议原文；完整原文替换、`original_addendum`、`user_requirement` 和 `modeling_choice` 也按同一规则准入。明显的中文、日文、韩文、西里尔文等非英文书写系统会在模型调用和新来源版本落盘前被拒绝。来源文本不会被后台翻译或改写，原文哈希与引用仍基于收到的逐字文本。
- 这是可重复的文字系统入口检查，不是可靠的自然语言识别或语义审核。拉丁字母书写的其他语言仍可能通过；英语专业术语、数学符号和原文引文按原样保留。真实评测集应只选择经人工确认的英文输入，不把检查器通过率报告为英文语义识别率。
- 已有非英文历史清单继续可校验和读取；新的多文档解译不能从这类旧清单继续追加来源。界面文案、历史记录以及 RAG/第二层输入合同不在本次迁移范围内。

## 记录与版本

- 原始提取响应、`extraction-0`、逐轮 `extraction-1/2` 继续独立保存。失败时可以通过候选 ID 查询 `working_candidate`；它不具备交接资格。
- 对缺少新版 `repair-budget-1/2` 记录的旧父子链，预算读取会累计各祖先的 `extraction-1/2` 和 `source-repair-1/2` 已有尝试；首次预占先在根候选补记旧消耗，不覆盖历史尝试。草稿、首次尝试、来源清单或对象谱系若记录了互相矛盾的父 ID，预算与提供方调用账本均报绑定错误，须先核查记录，不会选择其中一个父链继续自动调用。新记录格式和旧记录读取接口不变；异常中断前的外部提供方调用仍可能只在账本中显示为未验证下界。
- 2.3／2.4 首次内容或形状修正的提供方调用明确失败时，保存当轮 `extraction-N` 的原错误与 `sylph-tr.layer1-repair-provider-diagnostic/1.0`；GET 可查询失败候选和机器诊断。2.4 路径停止本次自动循环，再次提交相同、已授权的来源修订请求才会动用剩余的下一轮预算；2.3 路径维持既有停止行为，只补充机器诊断。请求已保存但结果未知仍不可重发；旧失败尝试没有该诊断时按原记录读取。该改变不把传输失败当成来源语义错误，也不自动改变候选内容。
- 首次对象表局部修正若提供方明确失败，`object-registry-repair-N` 同样保存上述版本化 `provider.failed` 诊断并停止当前自动循环，不再同请求消耗第二轮。失败对象表及历史响应保持可读；当前续接入口是带逐对象来源依据的 `submit_registry_revision`，没有自动重发提供方请求的入口。结果未知仍独立标记为不可重发；旧记录无需迁移。
- v2.3 首次提取的提供方调用抛异常时，也先保存 `extraction-raw` 和 `extraction-0`（响应与响应哈希均为空，失败原因单独记录），再返回可查询的失败候选 ID。来源修订子候选仍保留 `source_revision_extraction` 阶段与 `source_version` 查询字段。
- 草稿前的局部修复保持原有 `source_sha256`、原始响应、父候选、schema、诊断、允许范围、补丁和新候选哈希绑定。`repair-op-*` 为追加式操作记录；已有草稿、修订和审核记录不被覆盖。
- 主机证据密钥首次创建改为先写完整且同步到磁盘的临时文件，再原子发布最终路径。并发实例只读取已完整发布的同一密钥；既有密钥、记录签名格式与读取接口不变。此修复不代表全部父子提交故障位置已经验收。
- Windows 上长的 `repair-op-...-generation-request` 记录名不再被复制进同目录临时文件名；原子发布仍使用随机短临时名，最终记录路径、认证格式和旧记录读取方式不变。真实 TOTP 首次运行曾在 264 字符临时路径失败，现有 MAX_PATH 回归固定了该反例。
- 对象表补丁新增 `sylph-tr.object-registry-patch/1.3`，每轮最多 64 个逐项受检编辑，以覆盖真实 TOTP 13 个、DPoP 27 个独立 scope 诊断；旧 1.0–1.2 补丁保持原先的 8 编辑上限并继续可验证。上限扩展不授权状态降级、无来源引用或改动未诊断对象。
- 六模块内容补丁新增 `sylph-tr.layer1-repair-patch/1.1` 的 `replace_section_question`，仅在章节 `question` 缺失或类型错误且章节已有来源引用时授权；补丁不能改章节正文或引文，修正后仍须完整检查。旧 1.0 补丁继续按旧操作集合验证；空问题字符串仅表示没有提出额外澄清，不构成来源语义审核。
- 2.3 字段修正上下文在建依赖图前核对非局部诊断：畸形容器使候选不可安全检查时，该字段入口返回 `layer1.repair.shape_required`；其他非局部错误返回 `layer1.repair.unscoped`。首次提取运行入口现可将可定位的畸形容器转入独立形状修正阶段，不用损坏的父候选建立依赖图。原始响应、`extraction-0` 和机器诊断保持可读；无法定位的形状错误仍须人工修订或补充来源。
- 2.3 自动形状修正新增 `sylph-tr.layer1-shape-repair-context/1.0`、`shape-repair-patch/1.0` 与 `shape-repair-receipt/1.0`。上下文绑定原文、首次响应、父候选、schema、诊断、允许容器路径及轮次；补丁只能替换这些损坏容器，每个恢复实体仍须单独引用原文，不能把错位的现有内容当成空容器重造。每轮最多 16 个路径；17–32 个独立损坏路径可在两轮中累计受限修正，尚未恢复的路径留在工作候选，不提前交接。超过两轮容量时调用前报告表示能力不足。形状补丁与普通字段补丁共用两轮额度和原有持久请求／结果检查点；写入中断后从已保存结果续接，不重发模型调用。完整检查通过后才筛查来源；若还有局部引用错误，可用剩余轮次修正。既有 `layer1-repair-patch/1.0`、1.1 和历史尝试记录继续按原格式读取。该机制只产出未审核候选，不认定引用所指内容符合原文。
- 事实、对象、关系、逻辑组或原文陈述列表中的整行若为 `null`、列表、字符串或数字，形状修正使用 `sylph-tr.layer1-shape-repair-context/1.1`，单独授权该行路径。父行没有可信 ID，主机只在比较副本中建立占位实体，恢复后的实体仍须逐条引用原文并完整验收；占位实体不进入保存候选。多个此类无 ID 行必须在同一补丁内原子恢复，超过 16 行在模型调用前报告 `unsupported`。不含这种损坏行的旧 1.0 形状上下文、补丁和保存记录保持原样并可续接。人工 `submit_revision` 也可在该行范围内逐实体引证恢复，不能顺带修改其他模块。
- 2.3 必需章节项单独缺失，或其值为 `null`、列表、字符串、数字时，形状上下文 1.0 现在只授权 `/sections/<章节名>`；恢复该章节必须逐项给出原文片段依据，其他健康章节不可顺带修改。修正后仍完整执行 schema、跨模块、来源编译与筛查，旧上下文和已保存尝试不重写。这是结构恢复能力，不签发语义保真结论。
- 2.3 的对象、关系、陈述、逻辑组或事实保有稳定 ID，但其 `source` 对象缺失或不是对象时，形状上下文 1.0 只授权该实体的 `/source` 路径；补丁仍需该实体的逐项原文引证，不能改写实体其余字段。若形状修好后还有独立的旧 schema 错误，受限事务可保存带剩余诊断的 `working_candidate`，但不得发布草稿或签发语义保真；新增 schema 错误、越界和无形状进展仍拒绝。旧尝试与上下文不重写。
- 形状补丁的越界、缺少逐实体来源依据，以及恢复后引入新结构错误或编译失败，新增 `sylph-tr.layer1-shape-repair-diagnostic/1.0` 机器诊断。单编辑失败记录编辑序号、字段路径、原值、尝试值、允许路径和约束；多编辑整体失败不猜测单一责任编辑，序号与路径为 `null`。诊断随 `extraction-1/2` 保存，并由 GET 的 `content_repair_history.rounds[].repair_diagnostic` 只读展示，也进入下一轮修正反馈。旧尝试没有该字段时仍可读取；绑定错误和提供方异常仍可能只有错误文字。诊断不授予扩大修改范围或来源语义通过权限。
- 形状补丁自身不符合 patch schema、`context_sha256` 过期或 `decision` 与 `edits` 不匹配时，也使用上述 1.0 诊断；记录出错补丁字段、可确定的编辑序号、违反约束与当前允许路径。上下文的原文、父候选或诊断绑定失败仍直接拒绝，不从不可信上下文生成修正建议。单／多文档内容修正重复上一轮失败编辑时，新增只读 `sylph-tr.layer1-repair-no-progress-diagnostic/1.0`，绑定前后补丁、上下文及上一轮失败原因，并终止当前自动修正。旧尝试缺少这些可选诊断时仍按原样读取；提供方异常没有已保存响应时不虚构诊断。
- 2.3 失败候选的现有 `submit_revision` 可对损坏的 `sections`、`citations`、结构列表、模块、事实列表及事实字段提交受限人工形状修订：新候选在损坏容器外必须与父候选完全一致，容器内恢复的每个实体须单独引用原文，随后仍执行完整 schema、结构、来源编译和筛查。成功的修订依据增加可选的 `sylph-tr.layer1-manual-shape-scope/1.0`、路径及路径哈希；原始响应和父候选不覆盖，不能据此签发语义保真。原有为全部实体提供来源依据的全量重建入口继续可用；旧记录按原格式读取。缺失原文依据时仍需补充信息，不能由主机生成容器内容。
- 重复失败补丁的无进展判定在对象表、2.3 内容和 2.4 多文档内容路径统一按实际编辑内容比较；自由文字 `reason` 和编辑顺序不能使相同无效修改重新获得一次机会。每轮完整原始补丁及文字理由仍原样持久化，历史记录格式不变。
- 2.3 确定性引用诊断在没有任何已声明、同类型对象可选且首次错误不能授权新增非消息对象时，标为 `information_needed`。无合法修正动作时，原始响应及 `extraction-0` 仍保存、GET 仍可查询，但不发出空权限模型调用；后续可通过有依据的人工修订或来源新版本续接。
- 首次候选的来源编译预检现在会把逻辑分支文字不属于其引证片段的错误定位到具体 `/structure/logic_groups/N/alternatives/N/text`，附原文位置并标为不可自动修正；保留 `extraction-0` 后停止内容修正调用。其他不能精确定位的来源编译错误仍按非局部诊断记录，不能由对象引用补丁掩盖。历史已保存候选与真实运行记录不重写；可通过人工逐实体引证修订续接。
- 新增 `draft-prepared` 主机记录（`sylph-tr.layer1-prepared-draft/1.0`），在 v2.3 草稿最终发布前保存完整草稿、来源、请求、当前提取 schema、诊断、成功尝试和候选哈希。若准备记录或最终草稿写入中断，主机可从成功且来源绑定的提取尝试确定性重建，不重发模型请求；发布前仍须用当前 schema 和检查器重新验收，结果与旧准备记录不一致则拒绝。旧草稿无需该记录仍可读取。
- `sylph-tr.layer1-section-citations/2.0` 将 `structured_v2_3` 的章节引用容量调整为 64 且要求去重。静态合同 `docs/contracts/layer1-extraction-2.3.schema.json` 与六模块草稿入口均已对齐，并有 22 条引用的端到端回归。旧的 12 项以内候选仍可读取；旧版本 schema 不随之改变。超过 64 个真实必要引用返回表示能力不足，不截断有效来源。
- 来源筛查新增 `sylph-tr.layer1-source-agreement/3.0`，包含对象、关系、逻辑组、陈述的逐实体探针及发现，并将未解决事实字段实际送入筛查请求。旧 1.0/2.0 报告继续验证，但不具备新探针覆盖。
- 来源审核原 1.0 记录继续读取。人工补充模型漏报疑点时生成 `sylph-tr.source-review/1.1`；补充项绑定审核者、候选和原文，初始为 `pending_review`。后续复核是另一条版本化记录；候选一旦变化，旧审核不继承。
- 新增清单合同 `sylph-tr.layer1-source-version/2.0`：将原文、原文增补、用户新增要求和建模选择保存为不同文档类别，分别绑定文本哈希并分配文档作用域的来源片段 ID。完整原文替换继续使用 `source-version/1.0`；新增独立文档的子候选使用 `source-version/1.1`、`source-lineage/1.1` 和 `source-revision/1.1`，同时保存 `source-manifest-2`，绑定父来源版本与父候选。旧记录仍按原合同读取。
- 新增在线提取合同 `sylph-tr.layer1-extraction/2.4` 与结构合同 `sylph-tr.layer1-structure/1.3`。2.4 候选必须绑定来源清单哈希，并在每条来源记录中声明文档 ID；编译器只接受同一文档内的引用，将片段位置按各文档独立解析，拒绝跨文档混引和来源类别冒充。跨文档错误给出具体引用字段路径。1.3 的静态 schema 位于 `docs/contracts/layer1-structure-1.3.schema.json`；旧 1.0–1.2 schema 保持原样。新增类别的模型首次响应保存于 `extraction-raw/1.1` 和 `extraction-attempt/1.1`，草稿发布前使用 `prepared-draft/1.1`；后者可从成功尝试重建，避免写入中断后重发模型请求。
- 多文档首次响应的 `extraction-raw/1.1` 新增 `extraction_schema_sha256`；新运行会在 4.0 筛查调用前后分别追加 `source-screen-request` 与 `source-screen-result`（`sylph-tr.layer1-screen-checkpoint/1.0`），后者单独绑定筛查原始响应与报告哈希。若中断发生在原始响应与 `extraction-0` 之间，同一来源修订请求先核对原文、清单、请求、schema 与响应哈希，再从已保存响应确定性重建首轮尝试。已保存成功筛查结果时重建草稿，不重发模型请求；结果未落盘时保留待筛查候选，须显式 `retry_screen`，不猜测调用是否执行。旧记录仍可读取，但缺少 schema 绑定的旧原始响应不会被自动重新解释为有效新候选。
- 新增筛查合同 `sylph-tr.layer1-source-agreement/4.0` 和审核记录 `sylph-tr.source-review/1.2`。4.0 请求绑定 2.4 候选、来源版本与文档内片段；事实、对象、关系、逻辑组、陈述以及未映射片段的疑点须引用所属文档。响应的来源版本哈希、文档 ID 和片段 ID 不匹配时拒绝。1.2 审核继续保存原文哈希，另存来源版本哈希；模型疑点仍为 `pending_review`。旧 1.0–3.0 筛查及 1.0–1.1 审核记录按原合同读取。新增独立文档的在线提取后强制执行 4.0 筛查，筛查失败可在保留首次响应后单独 `retry_screen`。
- 对象注册失败新增 `object-registry-repair-1/2` 和相关 `repair-op-*` 记录。`sylph-tr.object-registry-repair-context/1.2` 和 `sylph-tr.object-registry-patch/1.2` 支持已诊断的 scope、非法或缺失 kind、畸形 aliases 的字段级修正。补丁必须引用该对象原有来源；有效旧别名不得删除，新别名须以完整词组实际出现在所引片段。超过上限的有效别名不会截断。若 scope 指向类型尚未确定的对象，只给出待定诊断，不授权改动 scope。补丁应用后重新执行完整对象表检查，不签发语义保真。旧 `object-registry-patch/1.0` 的 scope 补丁和 1.1 的 kind 补丁仍可按各自 schema 验证，原候选、原始响应和每轮失败仍可取回；旧上下文哈希不能重用于新 schema 的补丁。
- 对象表补丁尝试记录新增 `model_result_uncertain`。若调用请求已保存而结果未持久化，停止后续自动轮次并保存不确定状态；同一候选可转人工引证修订，不把未知结果记成可安全重复的失败补丁。
- 多文档对象表使用 `sylph-tr.object-registry/2.0`（同步子版本为 2.1）和 `object-registry-attempt/1.1`，同时绑定原文哈希与来源清单哈希。提议对象必须声明所属文档，并只引用该文档的片段；来源类别与文档权限不符时拒绝。受限对象补丁沿用 1.2 编辑格式，新增绑定文档清单的 `object-registry-repair-context/1.3` 和回执 1.3。人工对象修订的链接、谱系与候选保留独立版本；修订子候选继续执行 2.4 提取和 4.0 筛查。对象表由主机分配稳定 ID，2.4 提取必须原样使用；这些检查不认定对象含义得到原文支持。
- 对象表补丁尝试记录 `sylph-tr.object-registry-repair-attempt/1.1` 新增 `repair_diagnostic` 和 `previous_repair`。字段级或补丁 schema 错误记录编辑序号、路径、当前值、尝试值、约束和适用的合法候选，下一轮同时看到上轮补丁及拒绝原因；旧 1.0 尝试记录保持可读。提供方结果未知仍单独标识，不作为新的协议修正诊断。
- 已落盘但不可用的对象表补丁响应使用 `sylph-tr.object-registry-repair-response-diagnostic/1.0`，逐轮保留原始响应哈希，并将未完成、非法 JSON、严格格式降级或畸形包的机器原因传给下一轮。诊断不增加授权范围；请求已保存但结果未落盘时仍标为结果未知，禁止自动重复调用。旧尝试记录的空诊断继续可读。
- 对象表失败候选的 GET 在既有 `working_candidate/1.0` 中增设 `registry_repair_history`，其内部合同为 `sylph-tr.object-registry-repair-history/1.0`。每轮摘要绑定记录阶段与记录哈希、候选和补丁哈希、错误、诊断及结果未知标志；历史 1.0 尝试缺少新诊断字段时仍可读取为空，不重写旧记录。
- 对象表第二轮修复成功形成草稿时，GET 也返回同一 `registry_repair_history/1.0` 摘要，保留第一轮失败的可查询原因；只增加派生的只读展示字段，不改变已保存草稿、草稿哈希或审核标签。
- 一致性报告新增 `relation_contract_version: "sylph-tr.layer1-relations/1.0"`，不改变旧 `sylph-tr.layer1-consistency/1.1` 顶层版本。新报告把关系端点缺失定位到 `from_id`／`to_id`，候选声明冲突定位到关系本身。`depends_on`、`same_as` 的混合端点保持兼容并须来源复核。历史来源绑定草稿在显式兼容入口中按旧关系诊断算法确定性重建并核对整份旧哈希；不会仅因为它缺少新字段而放行任意报告。

## 接口行为

- 失败提取的 GET 返回 `working_candidate`、失败阶段、当前候选及检查结果。完全无法解析的首次响应可通过现有 `submit_revision` 入口提交一个完整 v2.3 候选；`change_evidence` 必须逐实体覆盖新候选并引用原文。主机仍做完整检查和新一轮来源筛查。
- 对象注册阶段失败时可提交 `submit_registry_revision`：提供 `parent_candidate_sha256`、完整对象候选、逐个改变对象的 `change_evidence` 和 `confirm_model_calls:true`。主机先检查对象结构、来源 ID、scope 与变更覆盖，再创建关联子候选并使用新注册表继续首次解译。父记录返回 `registry_revision_child_id`；原始对象响应及失败记录不变，子候选继承原始两轮内容修复预算。相同提交复用子版本；模型调用结果未知时不自动重发。
- 对失败工作候选已有完整更正原文时，可提交 `submit_source_revision`，指定 `source_kind:"original_replacement"`、原文与父候选哈希、完整 `replacement_original_text`、理由和 `confirm_model_calls:true`。主机保存单独的 `source-version` 与父子链接，子候选对新原文重新提取，继承原始内容修复预算；旧补丁和旧审核与新来源哈希不匹配，不能沿用。父 GET 返回 `source_revision_child_id`。调用失败仍可查询子候选；相同提交不重发未知模型调用。
- 对失败工作候选补充**独立文档**时，使用同一 `submit_source_revision` 动作，`source_kind` 取 `original_addendum`、`user_requirement` 或 `modeling_choice`，并提供 `parent_source_sha256`、`parent_source_version_sha256`、`parent_candidate_sha256`、新的 `document_id`、`text`、理由和 `confirm_model_calls:true`。主机保留原文不变，创建新清单版本，按文档 ID 重新提取并强制进行 4.0 来源筛查；父 GET 返回子 ID，子 GET 返回完整清单、逐文档片段与失败诊断。有效结果仍待人工审核，不会自动获得语义保真。三类来源在模拟提供方的运行入口已验收，未执行真实模型调用。
- 2.4 失败候选可用既有 `submit_revision` 动作提交完整候选及逐实体 `change_evidence`；主机按文档内片段核对变更、重新编译并执行 4.0 筛查。失败修订的候选、证据和错误通过父 GET 的 `manual_revision_history` 查询。旧 2.3 人工修订记录不变。多文档对象注册及其自动／人工对象表修订已接入。
- 2.4 的 `submit_revision` 请求格式不变。若草稿来自首次自动引用修正，人工修订现在绑定草稿实际使用的最后一次 `extraction-N` 候选及其尝试哈希；最初失败候选仍作为不可覆盖的历史记录。草稿 GET 的既有 `revision_editor` 字段现在也返回 2.4 当前候选、候选哈希和逐文档来源片段，供现有编辑入口构造提交；读取时校验来源清单哈希。多文档路由以主机保存的 `source-manifest-2` 为准，即使首次模型 JSON 缺少版本字段、返回 `null` 或提供方未返回候选，仍可通过逐实体来源引证提交完整人工重建。人工子版本会重新编译与执行 4.0 筛查，不继承语义审核通过状态；旧 2.3 请求和记录继续按原路径读取。
- 新增 `sylph-tr.layer1-multidocument-repair-context/1.0`、`...-patch/1.0`、`...-receipt/1.0`：2.4 首次候选通过 schema 和文档内引用检查后，若结构错误仅为已诊断的对象引用缺失或类型不符，主机可授权 `replace_reference`。补丁只改指定事实字段的 `value`，保留状态、问题、事实、关系与对象表；数组字段还必须保留原有有效引用及顺序。新引用须选已声明且类型相符的 ID，证据须来自该事实所属文档。来源清单、首次原始响应、父候选、诊断、允许范围及每轮结果分别绑定哈希。修正后的候选重新完整编译与 4.0 筛查；多个独立错误可在继承的两轮额度内分批处理。模型结果或筛查结果未持久化时不自动重发。已完成修正但首轮尝试或草稿写入中断时，从已保存的修正响应与筛查结果恢复，不重复调用模型。旧 2.3 补丁合同不变。
- 2.4 补丁选错对象类型、跨文档引用或试图删除数组中已有有效引用时，主机返回带编辑序号、路径、原值、尝试值、预期类型、约束及类型相符对象候选的机器诊断；若尚有第二轮额度，诊断与前轮失败补丁一同进入下一轮。这个反馈只针对确定性修正合同，不将语义疑点自动确认为错误。
- 2.4 草稿后、经主机确认的来源矛盾可通过 `repair_source` 创建受限来源补丁子版本；同一 `review_sha256` 与请求重复提交会返回已提交的子版本。子版本的来源谱系、来源版本、清单、`ready`、提取尝试、草稿、父链接和 `committed` 写入点各有故障注入回归：已持久化的补丁与筛查结果恢复时不重复调用模型。若补丁响应或筛查响应尚未落盘，保持结果未知并禁止自动重发；已落盘且明确失败的筛查可在同一操作内只重试筛查。子候选始终重新筛查并保持待审核状态。
- 同一 `repair_source` 合同的编辑约束失败会在操作失败记录中保存 `diagnostic`；父候选 GET 的 `repair_operations[].diagnostic` 返回编辑序号、路径、原值、尝试值、预期类型、约束及类型相符对象候选。旧操作没有该字段时返回 `null`，其读取方式不变。对象候选只表示机械类型相符，仍须文档来源审核。
- 局部编辑已应用但全候选 schema、文档来源编译或跨模块一致性检查失败时，也在同一失败记录返回 `stage`、机器约束和错误路径；能够关联到编辑路径时给出 `edit_index`，不能定位到单一编辑时明确为 `null` 并保留全部 `changed_paths`。逻辑分支文字不在所引原文时返回具体 `alternatives/<index>/text` 与来源片段位置。该诊断不授权新的修改范围，不改变原补丁与父候选哈希绑定。
- 补丁 JSON 缺字段等形状错误现在使用 `patch_schema` 阶段和字段级 schema 约束反馈；`context_sha256` 不符仍单独按版本绑定拒绝。旧的有效补丁格式、操作 ID 与历史记录读取方式不变。
- 新的编译器定位诊断标记 `sylph-tr.layer1-structure-diagnostic/1.0`，包括精确路径、错误代码、来源文档与位置；覆盖逻辑组重复／缺失引用、来源权限、来源片段位置、旧版初始信任模块的网络密钥和来源版本不符。2.4 来源修正失败的外层诊断标记 `sylph-tr.layer1-source-repair-diagnostic/1.0`，在 `constraints` 内保留编译器诊断。旧失败记录可能没有这些版本号或字段，GET 继续按原样读取，不倒填结论；新增版本只扩展失败信息，不授权自动修正。
- 当逻辑组错误精确指向 `object_ids/<index>` 或 `statement_ids/<index>` 时，外层失败诊断可列出当前已声明的对象或陈述 ID。这些是机械上可引用的候选，不能替代来源适用性审核；多编辑共同触发同一父级诊断时，编辑索引保持 `null`。
- 2.4 `repair_source` 的提供方响应已落盘但不能使用时，父候选 GET 的 `repair_operations[].diagnostic` 使用既有 `sylph-tr.layer1-source-repair-diagnostic/1.0`，区分未正常结束、非法 JSON、明确的格式模式降级和畸形响应包，并以 `raw_response_sha256` 绑定保存的完整响应。旧失败操作仍可读取，缺少诊断时为 `null`。若请求已发出而结果尚未持久化，仍按不确定状态处理，不能通过伪造失败诊断重发同一次模型调用。
- 2.3 `repair_source` 也使用同一个已落盘响应检查器和 `sylph-tr.layer1-source-repair-diagnostic/1.0`。父候选 `repair_operations[].diagnostic` 可区分未完成、非法 JSON、严格格式降级及畸形包，绑定完整原始响应哈希；旧操作无诊断时仍返回 `null`。已有“请求已保存但结果未落盘”的不确定状态与禁止自动重发行为保持不变。
- 2.4 首次自动内容修正复用同一响应检查器；已落盘但不可用的结果在 `content_repair_history/1.0` 的逐轮 `repair_diagnostic` 中使用 `sylph-tr.layer1-content-repair-response-diagnostic/1.0`，绑定完整原始响应哈希。该记录仍属于失败工作候选，不会形成草稿或已审核输入；旧历史中 `repair_diagnostic: null` 保持可读。响应结果未落盘时继续保持不确定状态，不把它误记为确定失败。
- 2.3 首次自动内容修正也使用 `sylph-tr.layer1-content-repair-response-diagnostic/1.0`：`extraction-1/2` 尝试在完整保存不可用的模型响应后记录分类机器原因，并向下一轮提供该诊断；有效补丁、原始首次输出和旧尝试读取合同不变。
- 2.3 首次自动内容修正现在在调用补丁模型前保存稳定的 `generation-request`，收到结果后先保存 `generation-result`，再写逐轮 `extraction-N`。补丁后需要来源筛查时，另保存 `screen-1-request/result`，筛查结果未落盘时不重复调用。新动作 `retry_content_repair` 需提交 `parent_candidate_sha256` 和 `confirm_model_calls:true`；主机绑定首次候选、原始响应、来源及既有检查点，复用已保存结果重建缺失尝试，再经当前检查器发布草稿。同一请求可重复取回结果，旧补丁／schema／诊断不匹配时拒绝。完整原文替换及单文档人工对象表修订的 2.3 子候选，也可在各自谱系、版本和父操作链接一致时续接已落盘内容修正结果。
- 首次自动修正的请求／结果已保存但尝试记录尚未发布时，GET 增加只读的 `sylph-tr.layer1-content-repair-recovery/1.0` 摘要，区分补丁结果已保存、结果未知、筛查结果已保存及筛查结果未知；包含操作 ID、轮次、请求与响应哈希。结果未知时不提供自动续接动作，也不将其记作确定失败。初始候选因结构错误未能进行来源筛查、修正后才筛查成功时，草稿元数据的首次筛查哈希及发现数明确为 `null`，而不是伪称首次筛查无发现。
- 首次内容修正续接在对象表曾自动修正的运行中读取**最新已接受对象表**，不退回初始失败表；恢复仍重新执行当前 schema、对象引用、来源和跨模块检查。来源或对象修订子候选的统一内容修正续接尚未纳入本动作。
- 2.3 首次候选的来源筛查现先写 `source-screen-request`，其绑定请求、原文、候选、当前提取 schema、预检结果与筛查输入；收到模型结果后先写 `source-screen-result`，再写 `extraction-0`。首次尝试写入中断时，`retry_content_repair` 可凭原始提取响应及已保存筛查结果恢复，GET 的 `initial_screen_recovery/1.0` 区分已保存、失败与结果未知；工作候选同时从原始响应还原候选供查看。只有请求记录、没有结果记录时不重复调用筛查模型；并发实例只有成功占用请求记录的一方发起调用。旧 2.4 检查点使用不同 schema 版本，历史记录保持可读。
- 通用自动补丁调用 `_patch_call` 也改为独占发布 `generation-request`：并发进程即使先后都读到“尚无请求”，也只有发布成功的一方调用模型；另一方核对已发布内容后返回结果未知，不以相同记录调用第二次。原始响应及结果仍为不可覆盖记录。这个约束已用两个真实进程共享同一主机存储测试；其他来源筛查、人工修订和来源子版本的所有请求入口尚未完成同样的跨进程矩阵。
- 同一独占占用函数现覆盖已有检查点的来源筛查重试、人工修订筛查、来源／对象修订子版本提取，以及 2.3／2.4 内容和来源修正后的筛查。占用失败时逐项比较已保存请求；相同请求保留结果未知状态，不启动第二次模型调用，绑定不同则拒绝。首次提取及更广的跨进程提交故障尚需单独处理；这里的检查点不表示来源语义审核通过。
- 首次对象表提议新增 `registry-proposal-request/result`，请求绑定原文、提取请求和实际模型参数（含当前对象 schema），结果保存完整原始响应及哈希，随后才写既有 `object-registry` 记录。原始提取的对象表记录写入中断时，GET 返回 `registry_proposal_recovery/1.0` 和可读工作候选；`retry_registry_proposal` 需提交 `request_sha256`、`confirm_model_calls:true`，仅复用已落盘结果继续原始运行。请求已保存而结果未落盘时不重发，竞争进程不能同时调用，schema／请求改变则拒绝。来源修订子候选可查询该检查点，但本动作不接管它的父子续接；首次提取模型本身仍需单独的中断处理。
- 原始 `structured_v2_3` 首次六模块提取新增 `extraction-request/result`（`sylph-tr.layer1-initial-extraction-checkpoint/1.0`）。请求在模型调用前独占写入，绑定完整请求、英文原文哈希和实际提供方参数哈希（包括 schema 与对象表）；模型返回后先保存完整响应及哈希或明确调用错误，再写旧有的 `extraction-raw`、`extraction-0`。GET 的 `initial_extraction_recovery/1.0` 区分结果已保存与未知；仅结果已保存时可提交 `{"action":"retry_initial_extraction","request_sha256":"...","confirm_model_calls":true}`，在新运行实例重用响应。已有对象表修正记录时复用最新已接受对象表；请求已占用但无结果时禁止自动重发，当前 schema 或对象表改变则拒绝旧结果。旧响应和历史记录仍按原合同读取。来源／对象修订子候选的父子续接及完整跨进程故障矩阵另行验收。
- 若原始 2.3 响应是完整 JSON 对象后**恰好多一个 `}`**，首次 `extraction-0` 仍记录 `json.syntax` 和 `candidate:null`。另存 `format-probe`（`sylph-tr.layer1-format-probe/1.0`），绑定请求、实际提取调用参数哈希（含 schema）、原文、原始响应、首次诊断及派生候选哈希，记录唯一允许移除的位置和派生候选的当前结构诊断。GET 会从不可覆盖的原响应重新推导同一移除位置及候选，再展示 `format_recovery_suggestion`；它仅供查看与有证据的后续修订，不是自动内容修正、有效草稿或语义审核。多余文本、多个括号和其他 JSON 错误不触发该规则。若首次尝试已保存而探测记录写入中断，原始 `retry_initial_extraction` 可在绑定校验后无模型调用地补写探测记录。历史失败记录不倒填此字段。
- 对 2.3 候选中“顶层有 `logic_groups` 列表，而 `structure` 内完全没有该字段”的单一容器位置错误，主机可形成 `shape-probe`（`sylph-tr.layer1-shape-probe/1.0`）。它只把原列表原样移动至 `$.structure.logic_groups`，遇到目标字段已存在或原值不是列表即拒绝；记录父候选、首次尝试、来源、实际提取参数、唯一允许的移动及新候选哈希，并重新检查**全部**结构。非法 JSON 的格式建议可作为其父候选，但两层派生均不改首次记录。GET 会重新推导移动结果并显示 `shape_recovery_suggestion`；记录写入中断可用 `retry_initial_extraction` 从已保存首次响应无模型续接。
- 失败候选可提交 `{"action":"adopt_shape_probe","shape_probe_sha256":"...","parent_candidate_sha256":"..."}`，无提供方调用地保存 `shape-adoption`（`sylph-tr.layer1-shape-adoption/1.0`）。GET 将经校验的派生候选作为**工作候选**展示，同时保留 `first_pass_inspection` 和原始 `extraction-0`。同一提交幂等，旧哈希或已成草稿的候选拒绝；这一步不签发草稿。其后的 `submit_revision` 可在派生候选基础上提交逐实体有来源依据的更正。若派生候选已经完整通过确定性检查，提交相同候选和空 `change_evidence` 可单独启动来源筛查，成功后产生权限为 `host_shape_repair` 的未审核子草稿；存在其他错误时仍拒绝，不能靠容器移动掩盖原文覆盖缺失。旧候选、草稿和历史记录不因新增阶段改变。
- 一致性诊断中的陈述覆盖错误现在定位到实际 `/structure/statements/<index>/fact_ids` 或 `/status`；对象作用域引用错误定位到 `/structure/objects/<index>/scope`。`coverage.mapped_without_fact` 同时给出陈述 ID、空的当前事实引用、原文片段及同片段既有事实的**机械候选**，保持 `repairable:false`、`resolution:manual_revision`。这些候选不授权自动补事实或降低陈述状态。旧 `sylph-tr.layer1-consistency/1.1` 顶层合同和已保存记录保持可读；新检查结果的诊断哈希与旧路径不同，因此旧修正输入不可复用。
- 对尚无有效草稿的 2.3 工作候选，新增 `review_working_statement` 动作：提交当前 `parent_candidate_sha256`、`parent_review_sha256`、陈述 ID、`decision`、可选 `target_fact_id`（仅 `link_existing_fact`）、当前原文片段 ID 与理由。允许的意见为 `needs_new_fact`、`link_existing_fact`、`representation_unsupported`、`not_protocol_requirement`、`insufficient_source`。主机只对仍有 `coverage.mapped_without_fact` 确定性冲突的陈述保存 `working-review-N`（`sylph-tr.layer1-working-review/1.0`），逐版绑定原文、候选、诊断和前版哈希；同一提交幂等，旧父哈希拒绝。GET 返回完整历史与当前意见。意见不会更改候选、授权自动补事实或签发语义保真；源片段和既有事实 ID 只作边界检查，语义判断仍属后续人工审核。
- 2.4 多文档工作候选的同一动作使用 `sylph-tr.layer1-working-review/1.1`，额外要求 `source_version_sha256` 与 `document_id`。片段必须属于所审陈述的文档；记录绑定完整来源版本与当前覆盖诊断。2.4 人工修订若已有该意见，也须提交 `parent_working_review_sha256`，子尝试、提取元数据及父子链接保存这一绑定。没有工作意见的旧 2.4 请求与旧 1.0 意见读取规则不变。多文档 `coverage.mapped_without_fact` 诊断现在给出陈述 ID、`fact_ids` 路径、文档内原文位置及同文档同片段的既有事实候选；对象作用域和关系端点冲突也携带实体 ID、所属文档与原文位置。这些仅用于人工复核，不授权自动补事实或改动关系。
- 若失败候选已有上述意见，随后的 2.3 `submit_revision` 额外要求 `parent_working_review_sha256` 等于最新意见哈希；子尝试、草稿提取元数据及父子链接保存该绑定。没有工作意见的旧 `submit_revision` 请求格式不变；历史旧记录仍按原样读取。先前的形状采用与已有工作意见不能在同一父候选上交错进行，需先采用形状再提交意见，避免旧诊断被暗中复用。
- 同一候选的 `review_working_statement`、`submit_revision`、`adopt_shape_probe` 和 `retry_content_repair` 现在共用跨进程非阻塞编辑锁。另有未完成的人工修订意向时，新意见被拒绝；意向明确失败后可重新提交意见。已保存工作意见的候选不能再由原 ID 的内容修复恢复动作改变。竞争请求得到明确 `layer1.working_review.concurrent`，可在当前操作结束后重新读取候选并提交；锁文件只是本机互斥，不是审核或证据记录。旧记录仍按原格式读取，跨进程更广故障矩阵仍待验。
- `submit_source_revision` 也使用同一父候选编辑锁，在锁内读取最新候选并检查未完成的人工修订意向。同一失败候选的竞争来源替换在第一操作尚未提交时返回 `layer1.working_review.concurrent`，不会先创建另一个来源子目录或发起模型调用。锁释放后的幂等重试仍沿用原来的来源子版本和操作记录；历史记录格式不变。这只关闭已复现的竞争窗口，不代表全部故障位置已覆盖。
- `draft_sha256` 沿用既有内容身份合同：绑定待确认的协议内容，排除 `clarification_id` 和 `extraction` 运行元数据。`draft-prepared.draft_sha256` 另外绑定完整保存草稿；两种哈希不可混用。失败候选逐陈述意见和人工修订子版本不改变旧草稿或原始响应的哈希规则。
- 完整原文替换的 2.3 来源子候选复用同一检查点。若子对象表提议或首次提取结果已经持久化，但对象表尝试、`extraction-raw` 或 `extraction-0` 写入中断，重复提交原父操作时先验证父操作请求及子来源谱系，再从子检查点续接并完成子草稿发布；不会重新调用已有结果的模型。补丁响应已保存、`extraction-1/2` 写入中断时，同一父操作先核对当前子来源版本，再从子内容修正检查点续接，完成后追加 `committed` 记录；子候选直接提交 `retry_content_repair` 也执行同样的来源版本绑定。首次来源筛查仅有请求、没有持久结果时仍保留未知状态，不能凭父操作重发筛查。父操作的历史失败记录不覆盖。其他来源类别与未覆盖的多文档中断点仍需分别验收。
- 单文档人工对象表修订子候选在内容补丁响应已保存、`extraction-1/2` 写入中断时，同一父操作也可从子检查点续接。主机先核对注册谱系、人工修订链接、当前对象表哈希和原文版本；子候选直接提交 `retry_content_repair` 使用相同绑定。多文档 2.4 人工对象表子候选在补丁及筛查结果已经保存、`extraction-1` 写入中断时，也可由同一父操作核对原始来源、清单、父候选和对象表后完成续接，不重复模型调用。对象表约束导致错误 ID 的首次候选 schema 失败时，主机仅在基础 2.4 schema 通过且诊断只授权局部引用时尝试修正；修正结果必须重新通过对象表约束。原始对象表提议与人工候选保持不可覆盖，累计自动修正预算不因创建子版本而重置。结果未知、并发写入等其他断点仍需分别验收。
- 人工对象表修订的 2.3 子候选也复用已保存的首次提取结果；`extraction-raw` 或 `extraction-0` 写入中断后，同一人工修订操作可从结果检查点续接，父操作原失败记录保留、成功时追加提交记录。多文档 2.4 子候选新增 `sylph-tr.layer1-initial-extraction-checkpoint/1.1`，在首次提取模型调用前保存独占请求，结果先于 `extraction-raw/1.1` 保存；绑定完整请求、原文、来源清单和实际 schema／对象表参数。已落盘结果可通过原父操作续接，结果未知不得重发，schema 改变时拒绝旧结果而不伪造提供方失败。工作候选 GET 使用 `initial_extraction_recovery/1.1` 与逐文档来源片段展示这一状态；旧多文档原始响应及旧 1.0 检查点仍可读取。多文档人工对象修订同样可续接已保存的首次结果；其他写入位置仍需故障注入。
- GET 可选返回 `sylph-tr.layer1-content-repair-history/1.0` 摘要，逐轮列出尝试记录哈希、父尝试、候选、补丁与原始补丁响应哈希、错误、机器诊断、剩余诊断及结果未知状态。历史原始响应仍以不可覆盖的尝试记录保存；这个展示字段不修改旧记录。第二轮修正尝试写入中断时，也可从已落盘的请求、补丁响应及筛查结果无模型续接。
- 上述来源子候选还保存 `source-manifest-2`；GET 会校验并返回 `source_manifest`。清单原文哈希若与子候选输入不一致，读取失败而不展示为可信来源版本。
- 首次或自动修复后的来源筛查失败，可对该失败候选提交 `retry_screen`：`{"action":"retry_screen","parent_candidate_sha256":"...","confirm_model_calls":true}`。主机只对已保存的同一候选再筛查一次，不生成新内容补丁；成功时创建子草稿，父 GET 返回 `screen_recovery_child_id`。同一请求重复提交返回同一子版本。筛查结果已落盘但提交中断时，不重复调用模型；请求已落盘而结果未知时停止，避免不确定的重复调用。
- 对已保存完整且检查通过的**原始首次提取**，如果只在发布草稿时中断，可提交 `{"action":"retry_finalize","parent_candidate_sha256":"..."}`。该动作绑定最新成功尝试，读取或重建准备记录，并幂等发布原候选 ID 的草稿；不会调用模型，不适用于仍有结构或来源筛查失败的候选。来源修订和人工对象表子候选使用各自原操作重试，避免绕过父子提交记录。
- 人工审核 `review_source` 可带 `added_findings`，各项为 `{"category":"fact|coverage|entity","finding":...}`。主机按当前原文探针核对路径、实体 ID 和来源 ID。新增项不能在同一提交中直接确认；需再提交带当前 `review_sha256` 的独立决定。
- 父记录 GET 可从新操作记录或旧 `source-repair-1/2` 子链接找回修订子版本。旧链接须匹配父 ID、原文哈希与子版本的父关系。
- GET 的原有 `provider_call_accounting/1.0` 按当前候选父链读取持久化 DeepSeek/Codex 调用证据，区分对象注册、提取、来源筛查、内容修正，并统计提供方尝试、传输重试、格式重试、可观察采样重试下界及耗时；当前读取结果采用上文的 1.1 合同。`observed_provider_attempts` 始终只是持久证据下界。`unverified_workflow_ids` 保留工作流级别提示，不能将其当作零次调用或完整逐次对账。GET 不改变旧草稿、审核或交接哈希。
- 首次对象表提议的失败尝试可选带 `proposal_response_diagnostic`，合同版本为 `sylph-tr.object-registry-proposal-response-diagnostic/1.0`，给出不可用响应的代码、位置、预期对象类型和原始响应哈希。GET 在 `object-registry` 尝试尚未写入、但 `registry-proposal-result` 已保存时也可计算同一只读诊断。旧尝试没有该字段时仍可读取为 `null`；原始响应、已有请求／结果检查点和对象表候选哈希规则不变。此字段只描述已保存响应的格式和完成状态，不授予对象表修复权限或语义审核通过。
- 首次 2.3 来源筛查的 `source-screen-result` 可选带 `screen_response_diagnostic`，合同版本为 `sylph-tr.layer1-source-screen-response-diagnostic/1.0`。它只分类已保存的不可用响应或不合筛查合同的报告，绑定原始响应哈希；失败候选 GET 以 `source_screen_response_diagnostic` 只读展示。旧结果没有该字段时按原始响应与保存的错误重建；新结果若字段被改动则拒绝。没有结果的请求继续为未知，不生成虚假诊断。该字段不改变原有筛查报告、候选或草稿哈希，也不构成来源语义审核。
- 首次 2.4 多文档来源筛查的同名 `source-screen-result` 也可选带上述诊断字段，沿用同一版本及 GET 读取规则；原文和补充文档仍按各自来源类别保存，不因诊断而合并。旧多文档结果没有此字段仍可读取；没有已落盘模型响应时不生成响应诊断。
- 2.3 首次自动内容修正的 `repair-op-<id>-screen-1-result`、`extraction-1/2` 可选保存同版 `screen_response_diagnostic`。GET 的 `content_repair_history.rounds[]` 和写入中断时的 `content_repair_recovery` 展示由筛查结果重建并校验的诊断；旧筛查记录没有新字段仍可读取。该只读字段使历史摘要哈希随当前投影重新计算，不改变已保存原始响应、尝试哈希或修复额度。没有已落盘筛查结果时仍标为未知；诊断不授权重新生成补丁或跳过来源审核。
- 单文档修正操作、单／多文档 `retry_screen`、多文档人工修订和多文档草稿后已确认来源错误修正的 `repair-op-<id>-screen-<n>-result` 在新写入时也保存原始响应哈希及同版 `screen_response_diagnostic`。父候选 GET 的 `repair_operations[].screen_response_diagnostics` 按筛查轮次列出可重建的只读诊断；旧结果缺少新字段时仍从原始响应与错误重建，新字段与原始响应不一致则拒绝读取。传输异常没有已落盘模型响应时数组为空，操作错误仍保留；此数组不改变修订候选或审核状态。
- 首次 2.4 多文档内容修正后的筛查结果和 `extraction-1/2` 现在也保存同版响应诊断。`content_repair_history.rounds[]` 从尝试记录的操作 ID 找对应筛查结果，交叉核对诊断和原始响应哈希；旧 2.3 尝试没有操作 ID 时继续按原规则计算。已有历史记录不重写。该改动只改善可追溯失败反馈，仍不签发来源语义通过结论。

## 兼容与剩余限制

- 2.3 受限内容补丁的无变化或后置结构验收失败可附带 `sylph-tr.layer1-repair-outcome-diagnostic/1.0`。它记录父／补丁／拟议候选哈希、剩余和新引入错误；只有唯一编辑时才填写编辑索引、路径、原值、尝试值和预期类型。首次自动修正路径仍可将严格减少错误的结果保存为 `working_candidate`，此时没有失败诊断，下一轮读取剩余诊断。旧尝试的 `repair_diagnostic: null` 可照常读取；本字段不改原响应和已有候选哈希。
- 同版结果诊断现也用于 2.3 补丁通过结构检查后的来源编译失败，`stage` 为 `source_validation`，`constraints` 保存编译器错误及其实际路径；编译器不给出路径时使用 `$`，`edit_index` 保持 `null`，不把另一实体的来源错误归给某条局部编辑。若错误路径不在该轮授权范围内，运行入口保存本轮失败记录后返回 `layer1.repair.source_validation`，不会继续花第二轮额度；带该诊断的已保存记录重读时沿用相同判断。此为结果诊断的可选新阶段，不修改历史记录、补丁格式、哈希合同或审核标签。首次 JSON 失败的错误说明由“非完整对象”改为“非有效对象”，错误代码和已保存的精确语法位置不变。
- 2.3 当前检查器对部分 `reference.kind` 诊断增加可选 `source_support` 和 `reason`：当错误类型的已声明对象与事实共享原文引证、却没有同片段的正确类型对象时，`repairable` 改为 `false`、`resolution` 为 `information_needed`，不再把任意同类型 ID 纳入自动字段修正权限。客户端应按现有 `repairable` 和 `resolution` 字段决定是否展示自动修正操作，并容忍额外的诊断字段；旧尝试仍原样只读。新检查结果及允许范围的哈希与旧结果不同，旧补丁或缓存不得直接用于当前候选。该预检不宣称跨片段指代非法，也不替代独立来源审核；人工修订／确认后的来源授权仍按原有版本链处理。
- 2.3 检查器现在容忍章节 `question` 的非字符串 JSON 值：原始值保留在不可覆盖的首次尝试中，诊断使用原有 `schema.type` 与 `/sections/<module>/question` 路径；只有该章节有有效来源引证时才允许 `replace_section_question`。这不修改 schema 或历史候选，旧失败记录仍按原样读取；新检查结果不能回填为旧运行的首次成功。
- 2.4 多文档候选 schema 失败时，新的失败尝试在 `inspection.diagnostics` 中逐项保存校验代码、规范化字段路径、原始 JSON 路径、已有来源片段及文档位置；`allowed.reference_paths` 仍为空。首次响应后写入中断的恢复会从已保存响应重建同类诊断，不重复调用模型。旧记录原有的根路径错误保持只读，不重写历史或把来源位置当作语义通过；其中 schema 确诊的损坏容器可进入下述独立受限形状合同，其他非引用错误仍交给人工修订。
- `format_valid`、`structurally_valid`、`source_traceable`、`semantic_fidelity_passed` 和 `security_verified` 是不同判断。通过上述检查只产生未审核草稿；独立来源审核及证明器结果不由修复流程伪造。
- `retry_screen` 只适用于已保存、结构完整且已有筛查失败记录的候选。对象表局部自动修复覆盖明确诊断的 scope、kind 与畸形 aliases 字段；人工注册表修订和自动修复都不是原文语义审核通过。
- L02 的三类新增文档已接入模拟模型的在线工作流，原文和补充材料未被拼成同一原文。多文档对象表首次提议、受限自动补丁、人工对象修订和修订子版本首次响应恢复有模拟运行验收。2.4 首次候选的确定性对象引用错误现可受限自动局部修正；已形成草稿后，**经主机确认的来源矛盾**也可进入限定字段的 2.4 局部修正，补丁须绑定当前审核、来源清单、候选和受影响引用，子候选重新完整编译及 4.0 筛查。该路径目前只有定向模拟调用验收，不会把模型疑点自动当作确认错误；跨文档来源错误、未覆盖的非引用结构错误及更多写入故障位置尚未自动打通。真实模型验收和独立语义审核仍未完成。语义上错误但 schema 合法的对象种类和别名，以及关系的更强来源语义，仍需独立审核与明确合同。不能将本文件作为最终迁移完成声明。

2.4 多文档首次候选现另外支持 `sylph-tr.layer1-multidocument-shape-repair-context/1.0`、`...-patch/1.0`、`...-receipt/1.0` 和失败诊断 `...-diagnostic/1.0`。仅 schema 确诊的损坏容器可授权 `replace_malformed_container`，补丁对每个改变实体提供当前来源清单中的片段 ID。上下文绑定原始响应、原文及来源版本、schema、父候选、父尝试、诊断与允许范围哈希；原始响应和旧引用补丁合同不改写。核心容器若同时损坏且不能分别枚举实体，必须在一个补丁中一并恢复；超出单轮原子容量时在调用前返回不支持。新候选重新从头检查，结构有效后才进入 4.0 来源筛查，审核状态仍为待复核。首次失败尝试和每轮修正记录沿用 `extraction-0/1/2` 及既有幂等操作；已落盘补丁与筛查结果可在尝试写入中断后无模型续接。旧 2.4 失败候选仍可走原人工修订入口；以上只经模拟提供方与离线测试，不应算作真实模型解译成功。

对象表约束与该形状入口联用时，`structure` 或 `structure.objects` 尚未形成列表的首次候选先保存 schema 的具体字段诊断，再执行形状修正；恢复出对象列表后必须与当前已接受注册表一致。已有列表但内容不同的候选仍按 `object_registry.binding` 拒绝。形状模式的补丁请求上限为 12000 输出令牌，普通引用修正仍为 4500；调用次数及两轮修正额度不变。旧记录、旧补丁及读取接口不作迁移改写。

2.4 章节 `question` 缺失或为非字符串时，若章节仍有当前来源清单中的有效引用，schema 诊断新增 `allowed.section_question_paths` 并标记 `bounded_shape_repair`。此时形状上下文／补丁／回执分别升为 `1.1`，允许 `replace_malformed_question` 只替换确诊的叶级字段，值必须为不超过 3000 字符的非空字符串；改变的章节仍需逐实体来源引证。既有 1.0 容器补丁继续按旧合同读取，只有混合容器与问题字段的补丁使用 1.1。有效但超长的字符串、缺少可用引证的章节及其他 schema 错误不会获得这项自动权限。来源位置和修正后的结构有效性仍不构成语义保真审核。

1.1 问题字段补丁若试图清空文本，逐轮 `repair_diagnostic` 会保存编辑索引、路径、当前值、尝试值和非空约束；有第二轮额度时，后续请求会收到前轮补丁及诊断。决定为 `information_needed` 的响应仍保留失败工作候选，不产生草稿。历史 1.0 尝试及没有这项权限的旧检查结果仍可读取，但其旧诊断哈希不能用于当前 1.1 补丁。

2.4 确定性引用诊断现在对“没有任何已声明正确类型对象”以及“错误类型对象与事实共享文档内引证、却无同片段正确类型对象”返回 `resolution: information_needed`，不再把该字段加入 `allowed.reference_paths`。后一类可附 `source_support`，包括所属文档、错误对象 ID、共享片段和同片段候选 ID 列表。检查器没有把跨片段指代判为非法，也没有改变来源确认后的人工修订入口；该规则只是阻止原始结构错误直接授权无依据的自动 ID 替换。新诊断改变诊断和允许范围哈希，旧补丁不得通过重算哈希迁移。历史失败记录继续按原样只读。

当上述 2.4 预检使当前轮没有合法自动修正动作时，运行入口现在返回 `layer1.multidocument_repair.information_needed`，并列出至多五个待补依据的字段路径。首次尝试记录中的原始 `layer1.consistency` 错误不改写；客户端可用新的返回代码区分待补信息与可继续自动修正的结构错误。若某轮补丁后才出现此状态，也不会继续消耗模型调用额度。旧记录及哈希保持只读。

同一调用前检查若没有合法自动动作、且不存在待补来源信息的诊断，返回 `layer1.multidocument_repair.unsupported` 和受影响路径。这里的 `unsupported` 只表示当前**自动补丁**不支持该结构修改，例如空的陈述事实映射；它不否定协议需求，也不关闭绑定来源的人工修订入口。历史 `extraction-0` 仍保存原检查阶段的错误；调用方应依据新返回码和保存的诊断选择人工修订或补充来源，不能把错误码当作来源语义审核结论。

2.4 的新检查结果与首次失败尝试将结构编译器返回的相对路径规范为候选路径：例如 `/logic_groups/0/statement_ids/1` 展示为 `/structure/logic_groups/0/statement_ids/1`，原值保留在可选 `compiler_path`。新失败尝试的 `nonlocal_error_paths` 也使用同一位置；从已落盘原始响应恢复时采用同一规则。直接调用 `compile_multidocument_extraction` 的原相对路径未改变，跨文档引证诊断原本的完整路径也未改变。历史记录只读，不回写旧路径；新诊断和允许范围哈希不同，旧补丁不得仅重算哈希迁移。路径修正只改善定位，不授予自动修改权限或来源语义通过。

2.4 首次响应已落盘而 `extraction-0` 写入中断时，新恢复记录与正常首次记录使用同一 `inspect_multidocument_candidate` 一致性预检。可修引用的 `diagnostics`、`allowed.reference_paths` 和 `nonlocal_error_paths` 不再退化成根路径；恢复不会重发已完成的首次模型调用。旧失败记录照原样读取，不追溯生成新权限或新哈希。恢复原始响应的那次父请求只返回工作候选；随后显式重试同一已确认请求时，若首次尝试已保存、修正尚未预占、仍有额度且诊断有合法动作，就可以启动受限修正。已有修正请求但结果未知时仍不得重发；已落盘的补丁或筛查结果按原操作 ID 续接。客户端应以 `extraction-1/2` 和操作记录判断修正是否实际执行，不能把可修诊断当作已执行补丁。这一行为不改变补丁或存储合同版本，也不重写历史记录。

2026-09-27 追加：2.3 受限内容补丁在执行前对每种已知编辑操作检查必需字段的 JSON 类型与存在性。错误的 `decision` 类型、编辑操作类型、字段路径、引证项以及缺失的单元值不再抛未处理的 `TypeError`／`KeyError`；运行时逐轮 `repair_diagnostic` 可选保存 `sylph-tr.layer1-repair-patch-shape-diagnostic/1.0`，含编辑序号、补丁字段路径、尝试值和 schema 约束。这个预检只接管形状错误；类型正确但不受来源或权限支持的值仍沿用既有范围／类型错误。旧补丁、旧尝试和原始响应不重写；诊断不授权新编辑，也不代表来源语义审核。

2.3 内容修正预算槽已经持久化、但对应 `generation-request` 尚未写入时，主机现在**不**生成虚假的 `extraction-N` 模型尝试。失败候选 GET 可选返回 `sylph-tr.layer1-content-repair-recovery/1.1`：`status=request_not_started`、已绑定的 `budget_slot`、`model_result_uncertain=false` 和 `next_action=retry_content_repair`。客户端须显式请求续修；主机核对根候选、操作 ID、槽位和来源绑定后复用同一预算槽，只调用尚未启动的那轮。原 1.0 恢复合同仍用于请求已落盘的历史记录；请求已保存而结果未知时仍禁止重发。篡改槽位绑定在模型调用前拒绝，旧记录无需迁移。

预算槽的写入已经持久化、但保存函数在返回前中断，也按同一 `request_not_started` 状态恢复。主机从存储记录重新核对已绑定槽位，不把函数未正常返回误记为一次模型请求或 `extraction-N`；若存储中没有槽位且没有生成请求，则保留原写入错误，不生成虚假模型尝试。

若首次 `extraction-0` 已保存、预算槽**尚未写入**且从未保存模型生成请求，失败候选 GET 可返回同版 `content-repair-recovery/1.1` 的 `reservation_not_started`，`budget_slot: null`、`model_result_uncertain: false`。仅当首次候选与原文、原响应、诊断哈希相符、有合法的受限局部动作、未被来源筛查或输出模式错误阻断且共享预算尚有额度时展示该动作。客户端显式提交原父候选哈希及调用确认后才会预占预算、保存新请求并调用模型；来源不足或没有合法动作的候选不展示该续接。旧记录不回写，未落盘的外部调用仍不能从存储推断。

对象表内容补丁的 `RegistryPatchError` 新增 `sylph-tr.object-registry-patch-diagnostic/1.0` 版本字段。若编辑路径不是字符串，诊断的 `path` 使用补丁位置 `/edits/N/path`，`attempted_value` 保存原坏值，`expected_type` 为 `string`；合法路径的既有诊断字段含义保持不变。第二轮重复同一坏路径的无进展诊断也采用此格式。历史无版本诊断继续按原值读取，不重写已保存的补丁或尝试记录；该结构诊断不授予新的对象类型修正权限。

对象表补丁的顶层 schema 错误也使用同版字段诊断，例如错误的 `decision` 定位到 `/decision`，携带尝试值和合法枚举；下一轮模型会收到此失败上下文。无进展比较现在要求决定与编辑都相同，因而前一轮坏补丁之后返回 `information_needed` 不会仅因两轮 `edits: []` 而被误拒。旧失败尝试仍按原样读回，新诊断只作用于新生成的尝试；`information_needed` 不创建有效草稿。

对象表自动修正补充 `sylph-tr.object-registry-repair-recovery/1.1` 预调用状态：已保存的预算槽且没有生成请求时为 `request_not_started`，尚无预算槽且保存的首次对象提议经来源、原始响应、候选、诊断和可执行局部动作复核后为 `reservation_not_started`。两者均显示 `model_result_uncertain: false`，须客户端显式提交原请求与父候选哈希及调用确认才继续。主机复用已绑定槽位或重新申请尚未占用的额度；已保存请求但结果未知仍按原 1.0 状态禁止重发。历史尝试、原始响应与旧 1.0 恢复记录不回写，若对象表已人工修订或没有合法自动动作，不展示未预留续修入口。

若父候选已经提交人工对象表修订，GET 不再展示先前预调用对象修正的 `retry_registry_repair` 提示；已保存的预算、原始响应和操作历史仍可读取。第二轮预调用中断也使用 1.1 的 `request_not_started`，保留轮次与已绑定槽位；续修仍须同一请求、候选及来源版本，且不会重发已保存但结果未知的模型请求。

人工修订不会抹去已经发出但结果未知的对象表修正调用。该类旧 1.0 恢复投影继续返回 `result_unknown`，`next_action` 为 `null`；已保存模型结果、尚未写入修正尝试的记录也保留原状态，但人工修订后不再提供自动续修动作。仅尚未发出模型请求的 1.1 预调用提示被隐藏，原始预算和操作记录不删除。

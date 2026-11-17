# 第一层后端修复逐项验收表

## 当前结论（2026-09-27）

当前状态以 [原审查清单收口验收](layer1-backend-repair-closure-20260927.md) 为准。
F01—F18、L01—L02 的实现与对应离线验收已完成：本次 57 个测试文件
共 **1,085 passed，0 failed，0 skipped**，受监测的 167 个源码与测试文件
在运行期间无变化。每项按证据性质标为“仅离线验证”，具体测试与剩余限制见
`artifacts/layer1-backend-audit-20260925/closure-20260927/acceptance-evidence.json`。

充值后另已执行一次有总调用上限的真实验收：TOTP 4 次、DPoP 2 次、
Sigfox 3 次。TOTP 与 Sigfox 形成待审核草稿，DPoP 仍被拒绝。
没有独立来源语义审核通过记录，也没有安全验证结论；这些真实效果的限制
不被改写为成功。原始响应、旧尝试和历次结果不覆盖。

## 历史实施记录

以下保留各阶段当时的结果，包括当时的“部分完成／未完成”和未验边界；
它们是历史记录，不替代上面的当前逐项验收结论。

2026-09-27 F02／F03／F09 重新诊断后的逐陈述意见（phase265）：
旧失败候选新增的只读覆盖冲突之前无法进入 `review_working_statement`。
现 2.3 意见可绑定 GET 提供的 `reinspection_preview_sha256`，保存
`working-review/1.2` 快照和目标诊断哈希。检查器诊断改变后旧意见仍可读，
GET 标出 `working_statement_review_stale`，旧预览提交被拒；新预览可
继续追加下一版意见。意见本身不改候选、不调用提供方，也不授权自动
补丁。快照丢失即使重算意见哈希也会被拒。坏 `structure` 的 null、
列表、字符串、数字在意见目标检查中返回明确错误，不再抛属性异常。
旧 1.0／1.1 意见保持可读。最终相关回归
`phase265-preview-review-final-adjacent.xml` **44 passed**，坏形状与
快照绑定定向 **5 passed**；更广的人工修订／多文档回归在快照硬化前
`phase265-preview-review-adjacent.xml` **132 passed**。
另将真实 DPoP 运行目录复制为独立测试副本，零模型调用登记一条
**合成接口意见**，验证 33 条预览诊断可进入 1.2 记录、原始响应哈希
不变、工作候选仍不可交接；见
`phase265-dpop-preview-review-copy-replay.json`。该意见不是独立来源
审核，不能计语义保真或真实自动修复成功。

2026-09-27 F02／F05／F07 历史失败候选的只读重新诊断（phase264）：
上一阶段的新检查器虽可离线发现 DPoP 的 33 条诊断，但旧 GET 仍只能
展示保存时的 1 条。现 GET 对有完整绑定的 2.3 失败候选，在不改动
`inspection` 或提取尝试的前提下计算可选 `reinspection_preview/1.0`。
只有当前确定性诊断不同才展示；预览列出新旧检查哈希、原文／候选／
尝试哈希和新诊断，不带 `allowed`，固定 `repair_authorized=false`。
检查器重检失败时明确返回 `unavailable` 并保留旧记录；缺少必要字段
的历史格式跳过预览。真实 DPoP 保存目录只读 GET 现同时返回旧 1 条
和预览 33 条，候选仍是 `working_candidate`、不可交接，保存的
`extraction-0` 文件哈希前后相同；证据
`phase264-live-dpop-readonly-preview.json`。定向测试先红后绿，失败候选、
局部修正、发布恢复和单元相邻回归
`phase264-readonly-reinspection-adjacent.xml` **150 passed**。预览仅供
人工定位，不是新补丁授权或来源语义审核。

2026-09-27 F02／F07／F17 陈述状态叶级诊断（phase263）：充值后的新
DPoP 首次响应把 `not_stated`（事实单元的状态）填进第 42 条陈述的
`status`（覆盖状态）；旧检查只报告
`$.structure.statements[41].status` 为不可修的非局部错误，掩盖后续
覆盖诊断。现在对存在且为对象的陈述行单独识别状态叶节点，输出
`/structure/statements/41/status`、原 schema 路径、陈述 ID、非法值、
合法枚举和所引原文位置，并标 `information_needed`、
`repairable=false`。主机不自动把非法值换成另一种合法语义状态；
人工提交引证修订后仍须重新筛查与独立审核。新测试对字符串、null、
数字和列表四种非法状态验证零修正调用、原始响应保留、候选可查询和
人工子版本入口。相邻回归 `phase263-statement-status-adjacent.xml`
**95 passed**。对本次冻结 DPoP 响应的零调用离线回放从旧 1 条诊断
看到新 33 条诊断，其中 1 条状态错误、32 条此前被遮住的陈述覆盖冲突；
证据见 `phase263-dpop-live-response-offline-replay.json`。旧已保存运行
仍按旧诊断读取，不篡改原记录。此结果只改善定位与续接，**没有**
完成 DPoP 的来源语义审核或内容修正。

2026-09-27 充值后的有界真实验收：先冻结三份英文原文的哈希和每例最多
7 次、合计最多 21 次提供方请求，再通过生产 `structured_v2_3` 入口顺序
运行 TOTP、DPoP 和 Sigfox。实际合计 9 次提供方调用，均得到响应；TOTP
首次结构通过并形成待审核草稿（4 次调用，11 条未映射陈述），Sigfox 首次
结构通过并形成待审核草稿（3 次调用，0 条未映射陈述），DPoP 首次输出
合法 JSON，但第 42 条陈述的 `status="not_stated"` 不在合同枚举内，
2 次调用后被拒，未触发自动修正。三例都没有内容修正补丁或人工复核，
因此不能声称真实修正成功；两份草稿也没有语义保真或安全验证标签。
调用计划和逐项证据见 `artifacts/layer1-backend-audit-20260925/`
下的 `live-recharge-plan-20260927.md`、`live-recharge-results-20260927.md`
及三个 `live-*-recharged-20260927/report.json`。DPoP 的陈述状态错误提示
一个尚未覆盖的语义状态修订边界，不能把非法状态机械替换为另一种合法
状态来追求结构通过。

2026-09-27 F10 多编辑补丁的失败定位（phase262）：Sigfox 签名片段中，
同一补丁先修 actor、后把仍有原文依据的 signing key 降为未知；旧反馈
虽拒绝越界，却把失败位置记成 `$`、编辑序号记成 `null`。现受限编辑
循环记录实际处理的原始编辑序号；授权失败时返回对应字段路径、原值、
尝试值和合法对象候选。另一个旧多编辑反例的无效 `fact_id` 现在定位
为 `/edits/0/fact_id`，不再假称无法定位。运行入口保留失败的第一轮
补丁，第二轮收到第 1 个编辑的诊断并完成合法修正，首次候选不覆盖。
定向红测转绿；单元和 Sigfox 运行相邻回归
`phase262-multi-edit-final-adjacent.xml` **71 passed**，旧越界运行断言
定向 `phase262-multi-edit-boundary-fix.xml` **2 passed**，新运行闭环
`phase262-multi-edit-runtime.xml` **1 passed**。此定位适用于主编辑循环；
注册对象的前置原子检查与补丁后全量验收仍按各自诊断合同处理，F10
其他文本错误分支保持部分完成。

同日重跑原审查脚本产生
`artifacts/layer1-backend-audit-20260925/run-20260927T093523112023Z/report.json`。
其中状态降级、长度约束、网络密钥错模块、关系端点和无权限调用等纯
探针与当前修复方向一致；多个运行探针因脚本使用过长 Windows 输出
路径或旧调用方式而得到文件路径／预调用错误，**不能**把这份旧探针
报告当作当前运行验收。正式回归以上述测试与保存记录为准。

2026-09-27 F02／F05 父提交未完成时的子草稿隔离（phase261）：故障注入
分别中断父链接和最终提交标记，旧 GET 已能读取子草稿为
`needs_outline_confirmation`，复核入口也未检查父提交状态。现在从子
尝试定位父操作的 `ready` 检查点，核对完整子尝试和草稿；未见有效
父提交标记时，GET 将子版本标为 `working_candidate`、
`commit_pending=true`、`ready_to_resolve=false`，写入入口拒绝该子
版本继续复核或确认。重试相同父操作后，子版本重新成为可审核草稿，
不重复模型调用。已完成定向红测转绿；相邻回归结果见
`phase261-pending-repair-child-adjacent.xml`，**128 passed、7 deselected**；
最终提交前后状态的新增断言定向回归见 `phase261-postcommit-state.xml`，
**8 passed**。此行为只处理已有父操作
`ready` 检查点的子版本；无该检查点的历史记录按旧合同读取。

2026-09-27 F02／F05 修订子草稿的读取绑定（phase260）：自动来源修正与人工
修订的子草稿没有 `draft-prepared`；旧 GET 接受被改动的子草稿，即使其
内部 `draft_sha256` 也被重算。现对有父操作 `ready` 检查点的子版本，
逐项比对已保存首次尝试、完整草稿、父链接和提交标记。差异返回绑定
错误；无 `ready` 的历史版本继续按原读取合同处理。回归覆盖自动来源
修正、人工修订、来源筛查恢复以及 Sigfox 修正入口；这是一条与协议
名称无关的存储一致性约束，不证明自然语言语义保真。单文档修复和
Sigfox 相邻回归 **46 passed**，筛查恢复新增断言与两种修订子版本
定向回归 **3 passed**，多文档人工修订和筛查恢复相邻回归
**9 passed**；记录分别为 `phase260-repair-child-ready-binding.xml`、
`phase260-repair-child-all-roles.xml` 与
`phase260-multidocument-ready-binding.xml`。

普适性验收不能只以 TOTP、DPoP 为样本。当前 Sigfox 英文签名片段
提供第三种结构，但仍是局部投影。后续应按结构特征分层取样：签名与
消息绑定、密钥与信任来源、状态／时间与防重放、条件或可选检查、
跨步骤依赖及多文档来源。每组须分别统计首次提取、受限修正、遗漏
陈述、越界补丁和独立来源审核；跨协议回归或形状扫描通过，不能
冒充对未见协议族的真实解译成功。

2026-09-27 F02／F05 已保存草稿的 GET 绑定（phase259）：来源替换及追加
文档的子草稿故障注入表明，旧 GET 即使读到被改动的草稿，也会按有效
草稿展示。反例还把草稿内部 `draft_sha256` 重算，防止只检查自带哈希
得到假阳性。现有 `draft-prepared` 记录时，GET 比对完整草稿快照及
准备记录中的完整草稿哈希；不一致直接拒绝。旧版没有准备记录的
草稿继续由原存储认证和旧读取合同处理。红测转绿，冻结真实记录
回放、草稿发布中断和来源子版本相邻回归 **17 passed**，见
`artifacts/layer1-backend-audit-20260925/phase259-draft-get-binding.xml`。
此检查不等于独立来源审核，F02／F05 仍为部分完成。

2026-09-27 F05 已落盘子草稿的父入口重试校验（phase258）：
故障注入把已保存子草稿的一段内容替换，旧父入口在来源替换、追加来源
文档和人工对象表修订三条路径均直接返回改动后的草稿。现三条路径在
重试时从绑定的首次提取／自动修正记录重建草稿，并与已有准备记录、
草稿通过 `save_once` 比对；不一致则在返回前拒绝，不重复调用模型。
三类红测转绿（追加文档覆盖 original_addendum、user_requirement、
modeling_choice）；来源修订、对象表人工子版本及跨文档相邻回归
**111 passed，79 deselected**，结果见
`artifacts/layer1-backend-audit-20260925/phase258-child-draft-revalidation.xml`。
此项修复本地保存草稿被改动时的幂等返回边界；未覆盖所有存储损坏、
跨主机一致性或外部调用未知结果，F05 仍为部分完成。

2026-09-27 F16 2.3／2.4 提取编译器 schema 反馈（phase257）：
红测确认直接调用两种编译器时，坏对象字段仅产生没有 `diagnostic` 的
`extraction.schema` 文本。现在共用
`sylph-tr.layer1-extraction-schema-diagnostic/1.0`，记录候选 JSON
路径、原 schema 路径、当前值、预期约束、可定位的来源片段及文档 ID；
保留旧错误文本前缀。诊断明确 `repairable=false`，不会绕过已有
2.3／2.4 检查器的授权计算。两项红测转绿；提取编译、来源权限、
多文档诊断、冻结真实记录回放相邻回归 **63 passed**，结果见
`phase257-extraction-schema-diagnostics.xml`。这只补全直接编译入口的
机器反馈，不证明候选语义保真，F16 保持部分完成。

2026-09-27 F03 2.3 跨协议坏形状扫描（phase255／256）：使用 Sigfox
英文公开描述的手写局部六模块投影，不借用 TOTP／DPoP 的模型输出。
按 JSON 路径形状去重后，对 58 类容器和 56 类标量执行 402 次
单点损坏；另对 1,421 对无父子包含关系的容器同时注入 `null`。
共 1,823 次检查，1,320 次判定可生成受限形状修正上下文，
均成功构造，未见未捕获异常。脚本
`tools/evaluation/run_layer1_v23_malformed_sweep.py`，落盘
`phase255-v23-malformed-sweep.json` 与
`phase256-v23-pairwise-malformed-sweep.json`；冻结真实记录回放及 Sigfox
相邻回归 **19 passed**。此扫描验证所测检查器与上下文的稳健性，
不证明模型会给出正确补丁，更不证明该局部投影是 Sigfox 的完整语义；
F03 保持部分完成。

2026-09-27 F03／F16 结构编译入口的 schema 诊断（phase254）：红测确认
`validate_structure` 对 `null`、列表、字符串、数字顶层结构抛程序异常，
对合法对象中的坏字段只抛无机器位置的 `layer1.schema` 文本。
现统一使用已有 `sylph-tr.layer1-structure-diagnostic/1.0` 错误对象，
记录精确 JSON 路径、错误值、预期约束和最近可用的来源跨度；缺失字段
及不支持的结构版本也给稳定字段位置。旧错误文本前缀仍保留，
不从诊断自动授予编辑权限。新增红测转绿；结构编译器单元回归
**43 passed**，与多文档、来源预检和传输相邻回归 **64 passed**。
未覆盖全部组合损坏和真实模型语义保真，F03／F16
仍为部分完成。

2026-09-27 F05 人工修订的审核版本竞争（phase253）：跨运行实例反例在
人工修订读取来源复核后、取得候选锁前追加新复核版本；旧流程仍使用
锁外旧复核，推进到模型筛查。现人工修订在候选锁内重新读取草稿、
失败候选或形状收养候选，以及最新来源复核，再校验提交绑定。
过期提交在模型调用和子版本写入前拒绝。反例红测先失败后通过；
人工修订与恢复相邻回归 **45 passed**，Sigfox 跨协议机械回归
**11 passed**。此项证明版本约束，不证明 Sigfox 或其他协议的
真实模型语义解译成功；F05 仍为部分完成。

2026-09-27 F10 单文档顶层补丁失败反馈（phase252）：用 Sigfox 签名
片段作为独立于 TOTP／DPoP 的第一层夹具，七项红测复现 2.3 补丁
非对象、过期上下文、错误版本、缺少或多余字段、畸形及空 `edits`
只有文本 `layer1.repair.binding`，没有可查询诊断。现新增
`sylph-tr.layer1-repair-patch-binding-diagnostic/1.0`，保留原异常
前缀和旧 1.0／1.1 补丁入口，记录顶层路径、当前及尝试值、约束、
来源／父候选／上下文／授权范围哈希。原候选不变，错误不能扩权。
模拟 Sigfox 运行确认首轮畸形补丁及其诊断在修正历史中可查，并
进入第二轮输入；第二轮形成草稿但不获语义保真标签。红测转绿，
单文档相关单元及 Sigfox 运行回归 **68 passed**，新增运行定向
**1 passed**，2.3 修复恢复相邻回归 **4 passed**。这些只验证
机械约束和模拟提供方流程，F10 仍为部分完成。

2026-09-27 F10 多文档顶层补丁失败反馈（phase251）：红测确认 2.4
引用修正补丁的 `edits=null`、`decision=patch` 却无编辑，以及整个
补丁非对象、过期上下文哈希、错误版本、多余字段或缺少必填字段时，
入口只给文本 `ValueError`，没有机器诊断。现在复用版本化
`sylph-tr.layer1-multidocument-patch-diagnostic/1.0`，记录顶层路径、
当前值、尝试值、违反的约束和原有受限路径；过期上下文继续拒绝，
不扩大权限也不修改父候选。模拟运行还验证 `edits=null` 的首轮
诊断保存在失败尝试与查询历史中，并进入第二轮修正输入；第二轮
仍须完整验收。相关单元和多文档修正回归 **39 passed**，真实模型
语义修正效果仍未验证，F10 保持部分完成。

2026-09-27 F05／F13 来源子版本操作的结果找回（phase250）：真实运行
入口的红测确认，多文档来源子版本已提交、父记录也能单独显示
`source_revision_child_id` 时，`repair_operations` 中同一操作的
`child_clarification_id` 仍为空；提交记录实际使用该字段，而读取
代码只查看旧的 `candidate_id`。现摘要从操作意图、准备和提交记录
读取子 ID，并拒绝各阶段互相矛盾的 ID。另一故障注入在父链接写入前
中断；父操作保持 `pending`、显示已保存意图绑定的目标子 ID，重启后
用相同请求恢复为同一已提交子版本，模拟提供方仅执行提取与筛查
各一次。对象表人工子版本在意图保存后、父链接写入前中断也有同类
红测；现从旧意图中的对象表哈希按稳定创建公式只读还原子 ID，
后续提交必须与之相符。来源子版本红测先失败后通过；来源类别和
多文档对象表相邻回归 **23 passed**，修复历史与对象表子版本相邻
回归 **55 passed**；新增对象表中断回归先失败后通过，定向 **1 passed**。
这是查询及特定中断点的恢复证据；其他写入故障和外部调用中断仍未
完整证明，F05 保持部分完成。

2026-09-27 F03 2.4 多文档畸形结构矩阵（phase249）：以已通过的来源版本化
六模块候选为基线，按 JSON 容器路径的形状去重得到 146 类，分别注入
`null`、列表、对象、数字和字符串，共 730 次离线检查，未观察到未捕获
异常；其中 244 个候选被判定为可做受限形状修正，244 个均成功生成
绑定来源、父候选和诊断哈希的上下文。正式回归
`tests/unit/test_layer1_multidocument_malformed_matrix.py` 固定了横跨章节、
对象、事实、关系、逻辑组和陈述的 14 个路径及六类损坏／缺失，共
**84 passed**。另对 249 类标量叶级路径分别注入 `null` 和删除，
498 次检查中 12 个被判为可修，12 个均生成上下文，未见异常；
Sigfox 的独立协议夹具和既有多文档形状修正相邻回归 **19 passed**。
可复跑脚本为 `tools/evaluation/run_layer1_v24_malformed_sweep.py`；
落盘结果 `artifacts/layer1-backend-audit-20260925/phase249-v24-malformed-sweep.json`
记录基线候选与来源版本哈希、合计 1,228 次变异、256 个受限上下文和
零未捕获异常。
这些数据仅证明所测结构入口和上下文构造的稳定性，
不能证明补丁正确、语义保真或对新协议的真实模型解译成功；F03 仍为
部分完成。

2026-09-27 F04 历史真实调用账本的 1.1 回放（phase248）：将 2026-09-26
保存的 TOTP、DPoP 运行目录复制到临时实例，零提供方调用读取当前
`provider_call_accounting`。TOTP 的可验证提供方尝试仍为 **5**
（提取 1、对象表 2、来源筛查 1、内容修正 1），DPoP 仍为 **3**
（提取 1、对象表 2）。两例新阶段缺证据列表和阶段预约数下界均为空；
此结果已加入冻结历史正式回归，定向 **2 passed**。空列表只说明
当前识别的持久请求阶段未显示可证明缺口，不能证明外部调用在异常
中断前全部落盘，也不改变两例首次结构失败或语义审核状态。

2026-09-27 F04 持久调用证据的阶段粒度（phase247）：对象提议与首次
解译共用 `outline-{candidate}` workflow。红测确认只保存对象提议调用
证据时，旧 `unverified_workflow_ids` 为空，即使 `extraction-request`
已保存却无解译调用证据。另一个红测确认对象表修正实际使用
`outline-{candidate}`，旧报表却错误期待 `layer1-revision-{op}`，造成
虚假的缺证据 workflow。现查询时计算 1.1 合同的
`unverified_request_stages`，区分对象提议、首次解译、来源筛查和有
明确阶段的修正请求；对象表修正映射到实际 workflow。同阶段两次
独立预约仅有一次持久调用证据时，`stage_request_deficits` 给出
可证明的最小缺口。旧 `unverified_workflow_ids` 与已观察总数保留，
原始响应和旧记录不回写。调用账本、首次调用失败及冻结真实记录
离线回放 **17 passed**；最终源码的调用账本、修正与对象提议恢复
相邻回归 **48 passed**，语法检查通过。这仍是持久证据下界；一次请求的重试与另一
次请求的证据不能逐条配对，异常中断前未落盘的外部调用仍不可证明，
F04 保持部分完成。

2026-09-27 F05 恢复入口的候选版本顺序（phase246）：逐一核对
`resolve_requirement_clarification` 的写入型分支后，发现
`retry_screen`、`retry_finalize` 和 `retry_registry_proposal` 尚未取得
候选跨进程锁。三个持锁反例分别复现筛查仍进入调用路径、旧提取仍发布
草稿、已保存对象提议仍继续生成后续内容；现三个入口在同一候选锁内
运行。筛查与对象提议的争用保持各自既有的 `uncertain` 类返回，不新发
模型调用；最终发布争用不写草稿，释放锁后原请求仍可恢复。红测均先
失败后通过。最终源码的首次发布、修正与筛查恢复、对象提议恢复和
多文档筛查相邻回归 **50 passed**，修改过的 Python 文件语法检查通过。
这不覆盖所有写入位置或跨主机共享存储，F05 仍为部分完成。

2026-09-27 F02／F05 最终确认的跨进程版本顺序（phase245）：
双运行实例反例显示，已有一个实例持有候选修改锁时，另一个实例仍可
写入 `resolution`，从而与来源复核或修正争用。现最终确认也使用同一
跨进程候选锁，并在锁内重新读取草稿和最新来源复核后生成结果；
争用时不写确认记录，锁释放后原请求可完成。红测先失败后通过。
最终源码的普通确认、来源审核、并发确认、来源修正与恢复相关回归
**63 passed**。这只证明所测本机跨实例版本顺序；未覆盖所有外部
存储故障或真实跨主机协调，F02／F05 仍为部分完成。

2026-09-27 F02／F05 来源复核与修正的跨进程候选锁（phase244）：
双运行实例反例确认，一个实例持有候选修改锁时，另一个实例原可写入
`review_source` 的新复核版本，或继续执行 `repair_source` 的模型调用。
现在两入口均在既有候选锁内重新读取当前草稿和最新复核，再作版本绑定
及保存；来源修正争用仍返回原有 `layer1.repair.uncertain` 语义，避免
改变既有调用方的重试判断。锁被占用时不产生新复核记录或模型调用，
释放后同一请求可继续。两项定向红测先失败后通过，原有并发重复修正
测试与定向新测 **3 passed**；最终源码的完整修复与恢复文件
**38 passed**，来源筛查、实体审核及多文档来源修正相邻回归
**28 passed**。这验证了所列入口的本机跨实例争用，不证明
所有写入中断或真实跨主机存储情形均已覆盖，F02／F05 仍为部分完成。

2026-09-27 F10 多文档补丁整体复验诊断（phase243）：在两个 `binds`
引用都缺失、且两个操作存在 `verifies` 关系的反例中，补丁分别换入
两个已声明且类型正确的数据对象，单字段检查均可通过，但新候选出现
`binding.mismatch`。旧入口仅报笼统事务失败；现在拒绝整个补丁并保留
父候选，同时把新增冲突、涉及的事实及原文位置、修改路径、父／拟议
候选哈希和复验诊断哈希放入版本化 `repair_diagnostic`。模拟两轮运行
核对第一轮诊断已落盘并进入第二轮输入，第二轮仍须通过完整检查。
这是与协议名称无关的机械关系反例，测试夹具仍来自 TOTP；不能将其
计为新协议的真实模型解译，也不能据此声称跨协议普适性。内容修正、
编译诊断、来源修正及多文档运行入口相邻回归 **125 passed**；新增两项
在最终源码下再跑 **2 passed**，`git diff --check` 通过。

2026-09-27 F10／F03 多文档非对象补丁编辑（phase242）：2.4 内容补丁
`edits` 中若有 `null` 等非对象项，旧验证器虽拒绝，却只返回笼统
`binding`，无法定位该项。定向红测复现后，同一编辑级机器诊断现返回
`edit_index=0`、`/edits/0`、尝试值与 `$.edits[0]` 的 schema 类型约束，
不访问不存在的字段或改动父候选。模拟运行验证失败诊断进入第一轮尝试、
父候选历史和下一轮受限输入；第二轮合法补丁仍需全量验收。最终单元、
多文档运行入口及冻结真实记录回放
`phase242-edit-schema-adjacent.xml` 为 **37 passed**。模型响应为模拟，
不能据此声称真实自动修正成功；F10 其他全局结果错误仍需处理。

2026-09-27 F10 多文档补丁的越界／畸形编辑反馈（phase240／241）：
2.4 内容补丁修改未授权字段时，旧主机只返回文本 `scope` 错误；
编辑内部的非法操作、空来源 ID 或非字符串路径则被笼统归为
`binding`，第二轮拿不到哪个编辑违反什么约束。定向红测复现后，
拒绝范围保持不变，但新失败诊断用
`sylph-tr.layer1-multidocument-patch-diagnostic/1.0` 保存编辑序号、
实际字段路径、原值、尝试值、字段类型、文档、允许的引用路径和
schema 约束；顶层版本或上下文哈希不符仍归为绑定失败，不向模型
开放新路径。合法 JSON 中 `path: null` 现在返回该机器诊断，不抛
底层 `TypeError`。模拟提供方两轮运行验证失败记录、父候选历史与
下一轮受限输入均接收到诊断，随后合法补丁可继续完成；旧真实响应
仍只读回放。最终单元、运行入口及历史相邻回归
`phase241-patch-feedback-adjacent-final.xml` 为 **35 passed**。
没有新增真实模型调用或独立来源审核，F10 其他错误分支仍未完成。

2026-09-27 F05 多文档原始响应恢复的孤立筛查结果边界（phase239）：
在 `extraction-raw` 已保存、首次尝试未落盘时，故障注入只返回
`source-screen-result` 而没有对应 `source-screen-request`。旧恢复路径
由于候选本身有结构错误，未检查孤立结果，继续调用内容修正模型；
红测观察到这一误调用。现在恢复首次尝试前即拒绝该不完整筛查链，
返回 `layer1.source_revision.binding`，不创建新的尝试或发模型调用。
有效记录仍沿 phase238 的路径续接；定向 `phase239-orphan-screen-final.xml`
为 **2 passed**，首次尝试恢复、筛查预约和旧真实响应相邻回归
`phase239-raw-recovery-adjacent.xml` 为 **11 passed**。孤立文件故障已
离线覆盖，其他磁盘中断位置仍未穷尽，F05 仍为部分完成。

2026-09-27 F05／L02 多文档首次尝试写入中断后的修正续接（phase238）：
来源新版本的首次模型响应与 `extraction-raw` 已保存、`extraction-0`
尚未写成时，旧父请求重试只恢复诊断并返回工作候选；即使错引用可受限
修正，也需要再次提交才会继续。故障注入红测先复现这一缺口。现在同一
已授权父请求先核对父操作的提取预约、原始响应及来源版本，恢复不可变
首次尝试；只有不存在首次来源筛查预约且检查器授权修正时，才继续同一
两轮预算内的局部修正与筛查。中断前／后两种 `extraction-0` 落盘位置
均验证只调用一次首次提取，修正与筛查各一次；重复提交不再调用模型。
伪造父提取预约的来源版本会在调用前被拒绝。原有零调用诊断回放测试
改为直接验证恢复函数，来源筛查预约已存在时仍只保留工作候选，避免
重复筛查。定向红测为 `phase238-initial-attempt-repair-red.xml`，最终
多文档运行入口及旧真实历史回放
`phase238-multidocument-recovery-regression.xml` 为 **91 passed**。
这些是模拟调用与离线恢复，不增加真实模型成功样本；F05 的完整故障
矩阵和 L02 的独立语义审核仍未完成。下文 phase135 所记的“父请求仅
返回工作候选”已由本次受条件约束的续接取代。

2026-09-27 F10／F05 多文档关系反馈与筛查历史绑定（phase236／237）：
`before` 关系端点误指角色时，2.4 检查器原来只把解释性错误文字放在
`actual`，丢掉检查器已有的端点 ID、实际类型及预期类型。两端点红测
复现后，诊断现分别保留 `/structure/relations/0/{from_id,to_id}`、
`actual`、`actual_kind`、`expected_kinds` 和原关系的文档内来源位置；
不授予自动改写关系的权限。扩大回归又发现：自动修正后的来源筛查结果
把 `request_sha256` 绑定到完整来源审核请求，操作历史查询却一律按调用
预约记录核对，导致正常多文档子候选 GET 被误拒。查询现按已保存结果
合同区分两种哈希对象，同时比对预约记录与完整请求的候选、来源版本，
并对被改动的预约记录保持拒绝。先前相邻回归为 **49 passed、5 failed**；
修订后同组 `phase237-relation-feedback-adjacent-final.xml` 为 **54 passed**，
另有 `phase237-auto-screen-binding.xml` 的 **5 passed**；操作历史与
筛查恢复整组 `phase237-operation-history-regression.xml` 为 **36 passed**。
均为本地或模拟
提供方验证，不计真实首次解译或独立语义审核，F05／F10 仍属部分完成。

2026-09-27 F01／F03／F10 历史单引用修正上下文兼容（phase235）：
`invalid_reference_id` 只在列表引用诊断中新增；单引用已有字符串
`actual`，重复加入该字段会无必要地改变旧真实修正补丁的诊断哈希。
保存的真实 TOTP／DPoP 响应重新回放 **8 passed**，包含 TOTP 原修正
响应；来源修正、边界、Sigfox 模拟运行和历史回放合计 **155 passed**，
记录 `phase235-cross-family-repair.xml`。旧补丁若原文、候选、schema
或实际诊断改变仍须拒绝；这项兼容修订不把旧模型补丁算作新实跑成功。

2026-09-27 冻结真实首次响应零调用回放（phase234）：使用当前第一层代码
重新检查原有 TOTP、DPoP `structured_v2_3` 原始响应，逐项核对冻结
原文、请求及首次响应哈希；未发起模型调用、未覆盖旧尝试。两例首次
结构通过仍为 **0/2**，结构冲突各 **2** 条，未映射原文陈述分别
**12／1**。DPoP 当前冻结响应的可修诊断是错误消息 ID 与 nonce
数据误作密钥；这份响应没有 `contents` 列表错误，不能用它作为
phase232 列表回归的真实模型证据。新旧报告见
`phase234-frozen-comparison.json`，新回放位于
`artifacts/layer1-backend-repair-20260925/frozen-replay-{totp,dpop}-phase234/`。
这只验证相同首次响应在新主机检查下的结果，不计自动修正成功或
独立来源语义审核。

2026-09-27 F01／L01 列表单元的原子修正边界（phase233）：两个无效引用
位于同一个 `inputs` 单元时，首轮仅更正其中一个、把另一个无效 ID
留在新候选中的补丁必须拒绝；它不是可分批提交的两个独立字段。
定向反例验证父候选保持不变、完整替换两处无效 ID 的一轮补丁可形成
结构有效候选。受限修正边界回归 `phase233-atomic-list-reference.xml`
为 **37 passed**。这说明 L01 的分批能力不放宽单个字段的原子合法性；
新引用是否忠实原文仍须来源审核。

2026-09-27 F01／F03／F10 列表引用诊断与保留（phase232）：合法 2.3
JSON 在操作 `inputs` 列表中引用错误类型事实时，旧 `inspect_candidate`
把整个列表用作对象字典键并抛 `TypeError`；另一个反例表明列表引用
补丁可删掉原本合法的输入仍通过。两项红测确认后，诊断把当前完整
列表与出错的单个 ID 分开记录，多个坏 ID 不互相覆盖；补丁须保留
原有合法引用及其相对顺序，同时允许把错误占位扩展为附原文引证的
多个候选输入。受控模拟运行验证首次响应与失败候选先落盘、GET 可查，
不生成草稿。首次过严的“列表长度不变”规则使既有分轮修正用例失败
（`phase232-list-reference-repair.xml` 为 **161 passed，1 failed**）；
调整为保留合法旧引用后，定向用例及最终相邻回归
`phase232-list-reference-repair-final.xml` 为 **162 passed**，含 Sigfox
模拟链路。新补入值的来源语义仍未独立审核，不能凭结构通过签发
保真标签。

2026-09-27 F16／跨模块身份一致性（phase231）：正式来源编译器原已有
重复 ID 拒绝，但直接六模块 `check_structure` 会把同名关系放进
字典／图并返回 `consistent=true`。定向红测用合法候选复制一条同 ID
的关系复现误报，也覆盖对象 ID 与另一模块事实 ID 碰撞。现在检查器
对对象、事实、关系、陈述、逻辑组及分支备选的全局 ID 报
`identity.duplicate`，列出第二处与首次出现的路径；重复身份不能
再得到“结构一致”结果，且不授予自动合并或改名权限。关系、受限修正、
六模块结构、编译诊断及运行入口相邻回归
`phase231-duplicate-identity-consistency.xml` 为 **177 passed**。
正式编译入口的既有拒绝保持不变；此项只消除直接检查器的假阳性，
不证明同名不同 ID 的实体语义相同，也不改变真实模型验收数据。

2026-09-27 F10／F18 混合关系端点反例（phase230）：同一 `before` 关系
左端为已声明角色、右端为不存在的事实 ID 时，旧检查器先报右端缺失就
跳过左端类型检查，使两个独立错误被迫分轮暴露。定向红测复现后，
现在对每个**已存在**端点分别检查类型，两个错误在同一轮诊断中保留
各自字段路径；第一层检查入口也能同时返回两条来源绑定诊断，均不
授予自动改写关系权限。关系、修复边界、六模块结构与多文档相邻回归
`phase230-mixed-relation-endpoint-diagnostics.xml` 为 **104 passed**。
这是确定性结构诊断的完整性补强，不代表关系内容获得来源语义审核。

2026-09-27 F10／F18 关系端点诊断补强（phase229）：`before` 等关系原已
拒绝错误类型端点，但 `relation.endpoint_kind` 只定位整条关系，不能区分
左、右端点，进入失败候选检查后还会丢失该关系的来源引证。新增左右端点
独立反例后，结构检查现逐端点返回精确字段路径、当前 ID／类型和预期
类型；第一层候选诊断保留关系 ID、来源片段及其原文位置。若两端都错，
保留两条诊断。该错误仍不授予自动字段修正权限，须经有来源依据的人工
修订及完整复验。定向测试先失败后通过；关系、受限修正、多文档和
运行入口相邻回归 `phase229-relation-endpoint-diagnostics.xml` 为
**173 passed**。这只补 F10 的一个反馈分支与 F18 的端点可定位性，
不是关系的来源语义审核，也不改变跨协议真实模型验收状态。

2026-09-27 F01／F02／F04／F10 跨家族运行入口回归（phase228）：在上一
Sigfox 分析者局部投影上，以模拟提供方返回错类型密钥的首次响应。
合法受限补丁经实际 `prepare_requirement_clarification` 路径形成
`repair_rounds=1` 的草稿，持久预算账本及 GET 查询均记 1 次自动修正；`extraction-0`
保留原始错误候选及响应，`extraction-1` 保留修正后候选。另一反例
让修正模型把明确密钥降为 `not_stated`，运行入口保存可查询的
`working_candidate` 与 `layer1.repair.preservation` 失败记录，不创建
草稿，最多两轮自动修正。Sigfox 定向、单位边界与原有来源修正运行
相邻回归 `phase228-sigfox-runtime.xml` 为 **88 passed**。这验证
非 TOTP／DPoP 来源上的宿主执行路径，但两个模型响应均由测试模拟，
不计真实首次提取成功或独立来源审核。

2026-09-27 F01／F06／F10 跨家族受限修复反例（phase227）：从已固定
的 Sigfox 英文公开描述构造**分析者手写、局部投影**的 2.3 六模块
候选，仅映射服务器签名条款，另一种被加密的内层字段保持 `unresolved`；
这不是完整标准答案或模型首次输出。将签名操作的密钥引用误填为
数据对象后，`inspect_candidate` 返回字段级 `reference.kind`，只将
对应密钥单元列为可修，不授权删除密码操作。来源引证补丁恢复对
`ltkA` 私钥对象的引用并保留原事实和陈述映射；把 `specified` 改为
`not_stated` 被 `layer1.repair.preservation` 拒绝，原文改变后的旧补丁
被 `layer1.repair.binding` 拒绝。Sigfox 与既有受限修复相邻回归
`phase227-sigfox-cross-family-repair.xml` 为 **55 passed**。这说明一项
后端修复合同对另一协议来源同样执行，但不推断其他 Sigfox 语义已
覆盖，更不计入真实模型解译成功率。

2026-09-27 跨家族第一层输入入口（phase225／226）：原有有界实跑脚本
只接受 TOTP／DPoP 两个 RFC case，现可接收由调用方 SHA-256 固定的
其他英文既有协议请求，仍使用同一 2.3 六模块 schema、来源筛查／
对象表开关、提供方调用上限和首次／修正后分账；旧 `--case` 兼容。
新增来源准备脚本从仓库已有 AutoSM 公开描述分别固定 Sigfox、
EDHOC、KEMTLS 的正文，记录原文件哈希、正文哈希、请求哈希和
归属限制。三份 2.3 预检均生成请求、schema、来源目录与报告，
来源哈希一致，**模型调用均为 0**；材料和报告见
`phase226-cross-family-inputs/`。入口、旧 RFC 兼容、旧计量逻辑及
三份来源绑定回归 `phase226-cross-family-intake.xml` 为 **19 passed**。
这仅解除验收脚本的两协议硬限制并冻结后续测试输入，不构成
Sigfox／EDHOC／KEMTLS 的首次模型输出、自动修正成功或来源语义审核。
尤其 EDHOC 上游片段自述不完整，不能凭预检把它纳入“正确输入”组。
迁移见 `layer1-backend-repair-migration-20260925.md`。

2026-09-27 跨协议范围核对（phase224）：TOTP／DPoP 是目前唯二保存了
可回放的真实第一层首次模型输出的案例，故只能作为已知错误的冻结回归，
不能从这两个案例推断通用语义提取准确率。另以仓库已有的
SignedChallenge 签名挑战六模块夹具运行结构、来源覆盖、关系端点及
受限修复的通用机械回归，`phase224-generic-protocol-mechanics.xml`
为 **114 passed**。生产第一层检查／修复代码中未发现按 TOTP 或 DPoP
名称分支；对象表提议提示词中存在一个 TOTP 范例，但未改变后端规则。
这 114 项证明通用合同的部分机械行为，不是第三个真实模型提取样本。
仓库已有 Sigfox、EDHOC、KEMTLS 等公开英文描述，但目前缺少它们的
冻结首次输出和逐项独立来源审核。后续跨家族验收应至少覆盖签名与
加密、DH 或 KEM 密钥交换、状态／重放三类不同机制，按来源文档或
协议家族隔离测试，并分别报告首次结构、修正后结构、未映射陈述、
越界补丁和语义审核；在完成前不宣称六模块解译具有跨协议普适性。

2026-09-27 F09／L02 冻结 DPoP 来源充分性定向核对（phase222）：
`stmt_authorization_header` 引用冻结原文 `source_0067`–`source_0071`；
其中明确写明 DPoP 绑定的 access token 通过 Authorization 请求头、
使用 DPoP scheme 与 token68 credentials 发送。该陈述在原始模型候选
及修正错类型引用后的分析者子候选中仍为 `unmapped`、`fact_ids=[]`。
定向回归据冻结原文重建片段目录与一个**仅用于充分性检查**的宿主
交接对象；当 `statement/stmt_authorization_header` 是本次建模任务的
必需目标时，`assess_task_sufficiency` 返回 `incomplete`、将该目标
列入 `blocking_targets`，且 `runtime_admission_granted=false`。
这证明现有任务范围闸门能阻止**声明了该必需目标**的输入被误当成
充分输入，不证明分析者子候选已获来源审核，也不证明未声明范围的
调用会自动补齐这条义务。同一回归构造了仅作为可表达性探针的
来源引证消息事实：Authorization 头、DPoP credentials 与 access token
作为消息及内容，发送方、接收方和执行结果在该引证范围内保持未知；
`inspect_candidate` 无结构冲突、`compile_anchored_extraction` 成功，
说明该条至少有可编译的候选表达方式，**不等于语义审核通过**。
随后用现有 `submit_revision` 将消息对象、交互事实和陈述映射一并提交
为第二个人工子版本，来源筛查使用模拟提供方；原始模型响应、首次
失败候选和第一个人工子版本保持可读，第二个子版本重置来源审核状态，
不计入首次或自动修正成功。该路径已在定向回归通过；完整相邻回归
见 `phase223-dpop-manual-source-revision.xml`。下一步仍须独立审核
该事实的字段与原文对应关系；不能把明确要求改作背景说明，也不能仅靠
类型、编译及模拟筛查通过宣布该表达正确。定向回归位于
`test_layer1_failed_candidates.py`，前一轮相邻回归见
`phase222-dpop-sufficiency.xml`。

2026-09-27 有界真实调用复核（phase221）：当前环境已配置凭据，
先保存 `phase221-live-call-budget.json`，冻结 TOTP 的 2.3 提取含对象表、
来源筛查、内容修正和传输重试共设 **7 次 HTTP 尝试上限**。
实际第 1 次对象表提议即收到 DeepSeek HTTP 402 `Insufficient Balance`；
本次 1 次提供方传输／模型调用、0 次被预算拦截、约 1.18 秒。
没有首次六模块响应，故本次首次及修正后结构通过率均为
**未观察（null）**，未映射陈述也无可计算分母；不能把它计为
新的结构失败。失败候选 `0256ff6a4ddb4a8095a0ae22` 在新运行实例
只读查询为 `working_candidate`、`failure_stage=object_registry`、
`ready_to_resolve=false`，查询不调用模型。由于同一余额错误，未继续
对 DPoP 发调用。运行证据在 `phase221-live-totp/`，哈希绑定的
`phase221-live-acceptance-summary.json` 记录预算、原文、请求、
报告和调用账本；已检查保存文件不含 API 密钥。冻结旧首次响应
的结构结果仍为 **0/2**，不能与本次未观察结果合并。独立来源
审核与安全验证仍未完成。

2026-09-27 F05／F10 操作历史的筛查绑定：定向红测复现 2.4 人工
首轮筛查返回非法 JSON 后，若已保存结果的候选哈希被改动，提交
路径会拒绝，但父候选 GET 仍把它显示成正常失败历史。现在操作
查询逐轮核对筛查操作 ID、已有请求哈希，以及请求／结果双方
实际存在的候选、来源版本和复核哈希；不完整旧记录不强行补造
缺失字段。结果形状损坏也返回绑定错误，不抛属性异常。查询与
筛查恢复回归 `phase220-operation-screen-binding.xml` 为
**13 passed，30 deselected**，冻结历史读取
`phase220-frozen-history.xml` 为 **8 passed**，另一条多文档已审核
来源修正相邻回归 `phase220-reviewed-repair-adjacent.xml` 为
**20 passed**。这证明已覆盖记录的机械绑定，不代表筛查内容
语义正确；F05／F10 其他边界仍为部分完成。

2026-09-27 F05／F12 多文档人工续筛的并发与查询状态：两个运行实例
同时重试同一首轮明确失败的人工修订时，工作候选锁使第二实例在
模型调用前返回并发／不确定错误，第一实例只发出一次筛查调用；
提交完成后同一请求取回相同子版本。另以红测复现第二轮有效筛查
已保存、`ready` 尚未写入时，旧查询仍标“失败”。现在操作查询显示
`awaiting_commit` 且错误为 `null`，调用方以原提交继续发布，不需要
重做筛查。该状态由已有检查点只读推导，历史文件无需迁移；
`screen_result_uncertain=true` 时则不得自动重发。并发、子提交与
筛查相邻回归 `phase219-manual-concurrency-status.xml` 为
**24 passed，19 deselected**，冻结历史读取
`phase219-frozen-history.xml` 为 **8 passed**。未穷尽所有跨进程及
磁盘中断位置，F05 保持部分完成。

2026-09-27 F05／F11／F12／L02 多文档人工续筛：2.4 人工修订过去在
首轮来源筛查已明确失败并保存响应后仍把同一提交判为终态；定向红测
复现 `layer1.manual.failed`。现在同一绑定的人工提交可使用第二轮
筛查，最多两轮；只有首轮结果明确失败且候选、请求、响应和人工依据
仍匹配时才能续筛。第二轮结果未知时不重发；两轮明确失败后不发
第三次调用。首轮响应被篡改、第二轮存储形状损坏均在调用前拒绝。
第二轮成功后即使 `ready` 写入中断，新运行实例也从持久结果继续
提交，不重复筛查。查询中的 `repair_operations` 增加只读的
`screen_result_uncertain` 和 `screen_result_unknown_rounds`；旧记录按
既有请求／结果检查点推导，未增加存储迁移。已提交操作的查询错误
不再残留首轮失败；失败记录与逐轮原始结果仍保留。新增行为不重置
自动内容修复预算，也不意味着来源语义审核通过。定向、单文档恢复
及失败候选相邻回归 `phase218-multidocument-manual-screen-retry.xml`
**75 passed**；冻结历史读取 `phase218-frozen-history.xml` **8 passed**。
多文档人工入口的其他并发与存储中断位置仍待完整矩阵验收。

2026-09-27 F05／F11／F12 筛查结果落盘后的发布中断：新增自动来源修正
及人工修订两条故障注入，在有效筛查结果已保存、`ready` 检查点尚未
写入时中断。新的运行实例使用相同请求恢复子候选，两条路径均不再
调用模型；重复请求返回同一子候选，来源审核仍未通过。保存的筛查
结果与操作候选哈希一致。相邻子提交与筛查失败回归见
`phase217-ready-checkpoint-recovery.xml`（**17 passed，19 deselected**）。
该检查补上一个明确写入位置，不声称全部并发和磁盘故障已覆盖，
F05 仍按下表为部分完成。

2026-09-27 F02／F09 冻结 DPoP 人工续接反例：以原始首次响应和候选
作为不变父版本，模拟自动修正返回 `information_needed` 后，人工另提
一个带逐实体原文引证的候选：声明 proof 消息对象并修正消息引用，
移除把 nonce 数据误作密钥的事实，同时修改两条受影响的陈述映射。
运行入口保存父失败候选和原始响应，子候选经完整结构检查一致，
`authority=manual_revision`，来源筛查使用模拟响应；子候选仍为
`semantic_fidelity_passed=false`、`handoff_ready=false`。冻结原候选的
首次通过率保持 0/2，人工提案不计首次或自动修正成功。定向及相邻
回归见 `phase216-frozen-dpop-manual-revision.xml`（**37 passed**）。
该反例说明人工续接入口可运行，不代表删除该事实及重新映射已获
独立来源审核，也未证明其他失败形状、并发或真实提供方筛查。

2026-09-27 当前源码冻结首次响应再验收：以 `json_object` 的原始
TOTP、DPoP 响应各作一次零提供方调用离线回放，原文、请求、响应和
候选哈希与冻结记录逐项一致；新目录为
`frozen-replay-{totp,dpop}-phase215/`，新旧对照为
`phase215-frozen-first-pass-comparison.json`。首次结构仍 **0/2**，
两例各有 2 个跨模块结构冲突；未映射陈述分别为 **12／1**，该数值
只是当前冻结选段的机械覆盖计数，不是整体提取召回率。相对 phase119，
TOTP 修正上下文未变；DPoP 上下文哈希变化是因为
`/structure/modules/interaction/facts/15/fields/key` 的 `data_nonce`
引用现在是 `information_needed`，同一引证片段没有已声明的合法
密钥对象，故不再授予该字段自动引用替换权限。原始响应不覆盖，
分析者修订不计自动成功，未签发来源语义或安全验证标签。

2026-09-27 F10 单文档补丁早期拒绝反馈：2.3 的合法补丁若在编辑范围、
类型、依赖、来源或内容保留检查中被拒，部分分支原来只抛文字错误，
失败尝试的 `repair_diagnostic` 为空。新增单编辑越界反例先失败后
通过；现在该类失败以 `layer1-patch-boundary-diagnostic/1.0` 保存父候选
及补丁哈希、错误约束、原值与尝试值。只有补丁恰好一个编辑时才标
`edit_index: 0` 和目标字段；多编辑不能唯一归因时保留 `null`／`$`，
不虚构失败编辑。既有 DPoP 两轮越界运行反例新增持久记录与 GET
历史诊断断言；来源修正、边界及冻结历史相邻回归
`phase214-patch-boundary-diagnostic.xml` 为 **150 passed**。没有改变
授权、来源语义或自动预算，F10 其他错误类别和真实模型效果仍待验。

2026-09-27 F10／F05 首次自动补丁后的来源筛查无响应：2.3 与 2.4 原
流程已保存补丁，但筛查提供方未返回响应时，结果和自动修正历史没有
机器调用诊断；2.4 还把 JSON `null` 的哈希存成响应哈希，导致失败
候选查询按“无响应”验签时拒绝读取。两条真实运行入口的模拟提供方
反例先失败后通过。新 `layer1-auto-screen-result/1.0` 逐轮绑定筛查
请求、补丁后的候选、空响应和 `screen_call_diagnostic/1.0`；自动尝试、
父操作及 `content_repair_history/1.1` 均能读回同一诊断。尝试写入
中断时 `content_repair_recovery/1.2` 也展示诊断，重复动作复用已存
筛查结果，不再次调用模型。旧无版本的 2.4 空响应哈希只读兼容；新版
若仍写该哈希则拒绝，篡改请求绑定同样拒绝。单／多文档筛查、修复及
历史回放的相邻回归 `phase212-auto-screen-call-diagnostic.xml` 为
**177 passed**。这些是离线及模拟提供方验收，不证明来源语义审核
或真实提供方恢复；F05／F10 的其他路径仍为部分完成。

2026-09-27 F16 后置来源编译失败反馈：原 `RepairOutcomeError` 在已经
获得编译器精确路径时，仍把实际值、引证和原文位置清空。反例先失败后
通过；`source_validation` 阶段的新 `layer1-repair-outcome-diagnostic/1.1`
保留编译器实际值、所属文档与精确位置，并从候选当前实体补出来源片段
ID；无结构化编译诊断时明确保持空引证，不虚构依据。原始候选与补丁
哈希不变，仍不因编译错误自动扩大编辑权限。修正、运行入口与历史
只读回放的相邻回归 `phase210-source-validation-diagnostic.xml` 为
**149 passed**；该证据限于离线及模拟提供方，F16 仍有未审核的真实
语义修订边界。

2026-09-27 F16 单文档编译诊断的来源映射补齐：编译器原已将重复对象
ID 定位到 `/structure/objects/1/id`，但检查层只为逻辑组路径保留引证，
将对象错误的 `source_segment_ids` 和 `source_positions` 清空。新增反例先
失败后通过；现沿编译路径查找最近的有来源实体，保留该实体的原文片段
位置，错误仍标为不可自动修正，不授权模型改对象身份。编译诊断定向与
相邻回归 `phase208-compiler-source-diagnostics.xml` 为 **12 passed**，
冻结历史记录只读回放 `phase209-compiler-historical-replay.xml` 为
**8 passed**。这一项只补全来源定位；其他编译错误、真实语义修订及
独立来源审核仍未完成，F16 保持“部分完成”。

2026-09-27 当前源码的第一层核心 61 个文件重新验收，
`phase201-layer1-core-current.xml` 为 **985 passed、0 failed、0 skipped**。
这次包含近期父子恢复、人工／自动互斥和冻结响应读取，按原任务边界
排除查询／检索／RAG 对照文件；仍不能证明真实模型修正效果或语义保真。

验收口径补正：旧 `rfc-v23-observed-extraction/1.0` 报告把“没有首次
模型响应”写成结构失败，并把没有自动内容修正的案例计入修正后失败。
新执行报告使用 `/1.1`，将未观察的结构结果记为 `null`，并显式记录
`first_pass_observed`、`automatic_repair_attempted` 与
`repair_response_observed`；修正调用无模型响应时修正后结果也为 `null`。
历史报告保持不变。
绑定四份冻结请求、报告、调用账本哈希的离线重评
`phase206-observed-metric-reassessment.json` 显示：2026-09-26 首次
结构 **0/2**、自动修正后 **0/1**；2026-09-27 首次仅 DPoP 有可评估
响应，为 **0/1**，TOTP 的 HTTP 402 是未观察，自动修正后比例无分母。
重评逐条核对持久化主机尝试与提供方调用账本，不靠重新计算旧报告哈希
掩盖不一致；不调用模型、不签发来源语义或安全标签。新口径、篡改拒绝及
旧响应读取的定向回归 `phase207-observed-metric-durable-binding.xml` 为
**23 passed、0 failed**。原
`live-post-english-comparison-20260926.json` 的修正后 0/2 旧口径已在
`live-post-english-comparison-observed-20260927-v2.json` 更正为 0/1；
两份汇总并存，不重算旧文件的哈希。

2026-09-27 F05／F06 对象表人工修订交错：自动对象修正请求尚未发起，
人工 `submit_registry_revision` 的意图已持久化、父子提交尚未结束时，
旧查询仍给出 `retry_registry_repair`，显式入口可能继续动用自动额度。
故障注入先复现该状态。现在待完成的人工对象表操作会撤销尚未发起的
自动重试提示，并在模型调用前拒绝显式重试；同一人工请求可恢复完成。
原对象提议、修正额度、操作意图和未知模型结果仍按原记录保存。
当前源码的对象表、多文档子链、内容修正和保存真实响应回放组合
`phase200-pending-registry-manual-recovery.xml` 为 **235 passed、0 failed、
0 skipped**；未调用真实提供方。该修正只处理父子操作互斥，
不判定对象类型的来源语义。

2026-09-27 F05 人工修订与内容自动修正交错：若自动内容修正额度已预占、
生成请求尚未写入，人工已提交子版本后，父失败候选原来仍显示
`retry_content_repair`，显式入口也可能再次调用模型。现在已提交
`manual-revision-1` 时隐藏尚未发起的旧修正恢复动作，并在显式重试入口
于模型调用前拒绝；若旧请求已发出但结果未知，查询仍保留
`repair_result_unknown` 与原请求绑定供审计，`next_action` 为空。
两种真实提交路径的模拟提供方故障注入回归见
`test_layer1_source_repair_runtime.py`，均不将人工子版本计为首次提取或
自动修正成功。当前源码的内容修正、人工修订、对象表、恢复及存储相邻回归
`phase197-manual-content-interleaving.xml` 为 **192 passed、0 failed**；
保存的真实响应只读回放 `phase198-saved-live-replay-current.xml` 为
**8 passed、0 failed**，未调用提供方。冻结真实 TOTP／DPoP 修改后结构
通过率仍未取得。

同一 F05 交错的写入中断边界已继续验证：人工 `submit_revision` 的操作
意图已经持久化、但 `manual-revision-1` 尚未提交时，父候选也不得继续
展示自动内容修正的可执行动作。故障注入先复现旧查询误提示；现在待完成
人工操作会阻止该自动重试，原人工操作可用相同请求恢复。已发出但结果
未知的旧模型调用仍按原状态保留，不能因此重发。当前源码的内容修正、
人工修订、恢复及保存真实响应回放组合
`phase199-pending-manual-content-recovery.xml` 为 **129 passed、0 failed、
0 skipped**；这仍是模拟提供方／离线验收。

2026-09-27 F04／F05／F06 对象表自动修正的预调用恢复：旧流程若额度槽或
`repair-op-*-intent` 写入中断，首次对象提议和失败候选可读，但 GET 不返回
修正恢复动作，显式重试也把尚未发出的模型结果误判为“不确定”，因此阻断续修。
现在预算槽已保存、生成请求尚未落盘时返回
`object-registry-repair-recovery/1.1` 的 `request_not_started`；槽位写入前中断时，
只对来源、原始响应、候选、诊断及合法动作绑定一致且额度尚可用的记录返回
`reservation_not_started`。显式重试复用已占槽位或安全地申请第一槽；
请求已保存而结果未知仍不重发。预算写入前／后和操作记录写入前／后三类位置
均有先失败后通过的故障注入，模型只在续接后调用一次。该证据仅覆盖模拟提供方，
不证明所有磁盘故障与真实模型语义结果。
对象表、失败候选、多文档对象表与共享预算当前源码组合回归
`phase191-registry-precall-recovery-adjacent.xml` 为 **111 passed、0 failed、0 skipped**。
随后补入预算槽候选 ID 篡改拒绝断言，与多文档来源修订对象表入口的定向回归
`phase192-registry-precall-multisource-final.xml` 为 **23 passed、0 failed、0 skipped**；
该补充只扩大测试断言，未改产品代码。

同一恢复状态的后续边界：已提交人工对象表修订的父候选先前仍显示
`retry_registry_repair`，但提交入口会拒绝，造成不可执行的查询提示。
现保留人工子版本与父操作记录，同时不再展示该过期自动续修动作；
若修正请求**已经发出而结果未知**，仍显示 `result_unknown` 供审计，
仅令 `next_action` 为空；不能为了移除过期提示而隐藏未知调用。
人工修订后的显式自动重试继续在调用前拒绝。第二轮提供方失败后若
额度槽 2 已预占、操作记录在模型请求前中断，GET 返回第二轮
`request_not_started`，显式续接只调用一次第二轮模型。
两项故障／交错反例分别先失败后通过或完成定向验收。
人工交错与第二轮预调用改动后的组合回归
`phase193-registry-manual-precall-final.xml` 为 **133 passed、0 failed、0 skipped**；
随后保留人工修订后的未知调用状态，当前源码的对象表与失败候选回归
`phase194-registry-manual-unknown-final.xml` 为 **99 passed、0 failed、0 skipped**。

2026-09-27 F06／F10 对象表补丁新增畸形路径反例：合法 JSON 的 `path` 为
`null`、列表或数字时，旧主机在构造补丁诊断的 `.split` 处抛未处理异常；
第二轮重复相同坏补丁的无进展判定也会抛同类异常。现保留原始补丁，返回
`sylph-tr.object-registry-patch-diagnostic/1.0`，用 `/edits/0/path` 定位坏字段、
记录尝试值与预期字符串类型；重复编辑保留 `object_registry.no_progress`，
逐轮历史可查询。两组正式反例均先失败后通过。此项只证明形状反馈可用，
不把引用位置或枚举类型检查当作对象语义保真审核。

同一 F10 反馈链另有顶层 `decision` 非法反例：旧实现只返回文字错误，
下一轮没有字段诊断；修正后 `/decision`、错误值与合法决定集合进入逐轮反馈。
由此复现出“第一轮坏补丁和第二轮 `information_needed` 都有空编辑列表，
却被误判为重复编辑”的问题。无进展判定现同时比较决定与实际编辑，
允许第二轮明确报告信息不足；同一坏决定和同一编辑仍按无进展处理。
正式集成反例均先失败后通过，未增加自动修正额度。
对象表、运行入口与多文档对象表当前源码组合回归
`phase189-registry-shape-feedback-adjacent.xml` 为 **73 passed、0 failed、0 skipped**；
`compileall` 通过。这是模拟提供方与离线合同验收，不是两份真实协议的
修正后结构通过率。

对象提议自身的形状另有可复现扫查脚本
`tools/evaluation/probe_layer1_registry_shape.py`：以有效对象表为基线，
对全部对象的 157 个 JSON 路径分别执行 `null`、列表、字符串、数字与删除，
共 785 次检查；其中 128 个可修结果成功形成受限上下文，0 个未处理异常，
记录在 `phase190-registry-shape-sweep.json`。这是单字段损坏的稳健性证据，
不能推出任意组合损坏、错误对象类型的语义识别或真实模型修正成功。

2026-09-27 F03／F10 新增实际运行反例：2.3 自动内容补丁若有合法 JSON 但
`decision`、`op`、字段路径、引证项类型错误，或必需值缺失，旧主机可能抛出未处理的
`TypeError`／`KeyError`，中断逐轮记录。现对每种已知补丁操作先检查字段类型与存在性，
返回绑定字段位置和约束的 `layer1-repair-patch-shape-diagnostic/1.0`；运行入口保存失败
补丁和诊断，下一轮可读取反馈。TOTP／DPoP 基线共 526 个单字段变异的离线扫查
`phase183-patch-shape-sweep.json` 为 0 个未处理异常；这不证明组合变异、补丁语义或
真实模型修正成功。正式回归见 `test_layer1_source_repair.py` 和
`test_layer1_source_repair_runtime.py`。

2026-09-27 F04／F05 新增故障反例：内容修正预算已预占，而对应
`generation-request` 尚未写入就中断，旧实现会保存虚假的 `extraction-N` 尝试，
显式重试误报预算耗尽。现将该状态记录为 `content-repair-recovery/1.1` 的
`request_not_started`，绑定根候选、操作、槽位和来源，显式重试复用原槽位；
请求已保存而模型结果未知仍禁止重发。第一、第二轮预调用中断、错绑拒绝及
不重复模型调用均有故障注入回归。进一步注入“预算槽已落盘、保存函数随后报错”：
旧流程凭空保存 `extraction-1`，新流程从持久记录识别预调用状态并允许显式续接；
单项测试先失败后通过。上述前两组修正后的相邻源码回归
`phase185-patch-precall-recovery-adjacent.xml` 为 **257 passed、0 failed、0 skipped**；
新增边界的组合回归记录在 `phase186-persisted-reservation-recovery-adjacent.xml`。
该轮当前源码相邻回归为 **258 passed、0 failed、0 skipped**（697.13 秒）。
仍未覆盖所有存储故障位置、真实外部调用或独立来源语义审核。

2026-09-27 F04／F05 继续验证预算槽**写入前**中断：原始响应与 `extraction-0`
已保存、额度和模型请求都未落盘时，旧 GET 没有续接动作，显式重试被
`no recorded repair request` 拒绝。新增 `reservation_not_started` 查询状态，
仅对哈希、来源、诊断、合法动作及剩余额度均通过检查的首次候选开放显式续修；
模型请求已保存却结果未知的状态仍不重发。正例先失败后通过，另以“原文信息不足、
无合法动作”反例确认不会虚构修正调用。相关源码和回归更新晚于上面的 258 项
记录；当前相邻源码组合回归 `phase187-unreserved-repair-recovery-adjacent.xml` 为
**259 passed、0 failed、0 skipped**。尚未进行修改后的真实提供方调用。

2026-09-27 上述修正前源码的第一层核心单元／集成宽范围回归见
`artifacts/layer1-backend-audit-20260925/phase180-layer1-core-current.xml`：
**961 passed，0 failed，0 skipped**（61 个测试文件，2253.32 秒）。纳入六模块候选、
对象表、来源检查、自动／人工局部修正、预算、父子版本与故障恢复；按本任务边界排除
文件名含 `query`、`retrieval` 或 `rag_comparison` 的查询／检索／RAG 对照用例。
先前未排除检索文件的尝试在 `test_layer1_retrieval.py` 的旧草稿绑定上停止，
`phase179-layer1-broad-current.xml` 记录 **458 passed、1 failed**；该失败未通过修改
RAG 代码或测试掩盖。宽范围绿灯仅证明覆盖到的离线合同，不证明真实模型提取成功、
来源语义保真或安全验证。

2026-09-27 保存的真实响应离线回放新增三项：当前 TOTP 的首次与受限修正记录、
当前 DPoP 的 20,000-token 截断响应，以及后续 HTTP 402 提供方失败候选的只读查询。
首次原始响应哈希保持不变，DPoP 的新 `output.truncated` 诊断可查询，402 查询不触发
重复模型调用；全历史及新增回放 `phase177-saved-live-replay-all.xml` 为 **8 passed**，
结合调用上限单元测试的 `phase178-live-evidence-accounting.xml` 为 **11 passed**。
这两例修改前真实结构仍为 **0/2**；修改后在线 TOTP 在对象提议前收到 402，DPoP
没有再调用，故修改后真实结构通过率仍**不可计算**，不得记作 0/2 或成功。

2026-09-27 当前六模块真实运行、输出截断与对象表状态约束的修正记录见
`docs/development/layer1-runtime-logic-20260927.md`。修改前冻结英文 TOTP／DPoP
单次实跑仍均未形成草稿；修改后 TOTP 的验证调用因 DeepSeek HTTP 402 余额不足
停在对象表阶段，DPoP 未再调用。因此 84 项相关离线回归通过不代表真实解译成功，
F02／F03／F06／F10 和来源语义审核仍按本表的限制继续跟踪。

2026-09-27 F03 畸形输入扫查：以有效 2.3 候选及冻结来源哈希为基线，对 1,346 个 JSON 路径分别替换为 `null`、列表、字符串、数字或删除，共 6,730 次 `inspect_candidate` 调用，未出现未处理异常；列表／字符串／数字／删除的记录在 `phase169-shape-sweep.json`，`null` 同范围单独运行输出为 0 异常。进一步对 `null` 与删除字段变异生成形状修正上下文，176／113 个被判为可修的候选均成功形成受限上下文，见 `phase170-shape-context-sweep.json`。另以固定随机种子生成 500 组互不覆盖的双字段损坏，106 个可修候选均生成上下文、0 异常，见 `phase171-paired-shape-sweep.json`。这些是单点及抽样双点畸形输入的离线稳定性证据；不证明所有组合损坏、补丁语义或真实模型修正成功，F03 保持部分完成。

2026-09-27 F05 对象表人工修订提交矩阵：多文档 `submit_registry_revision` 的子谱系、子来源清单、子对象表、父链接和父提交记录五个写入点分别注入中断；重复同一请求均恢复同一子候选，未重复提议对象或重新生成已完成的首次提取。父链接写入中断时，已保存的子工作候选仍可查询。新增五例 `phase166-registry-child-checkpoints.xml` **5 passed**，含已有自动修正、人工续修与筛查分支的完整参数组 `phase167-registry-child-matrix.xml` **19 passed**。单文档两个运行实例并发提交同一人工对象表修订时，只一个实例执行子候选提取，另一个收到编辑锁错误；随后同请求读取同一草稿，`phase168-registry-manual-race.xml` **1 passed**。这扩大了已验证故障矩阵，但未证明所有磁盘故障、真实跨进程时序和真实提供方场景均可恢复，F05 仍为部分完成。

2026-09-27 F02／F10 首次提取调用失败诊断：此前 2.3／2.4 `extraction-result` 已保存明确提供方错误时，失败候选虽可查询，但只有文字错误；无结果的请求也容易与之混淆。现在新结果存 `sylph-tr.layer1-extraction-call-diagnostic/1.0` 的 `provider.failed`，失败候选 GET 显示并校验；旧结果只读重建，篡改存储诊断拒绝。结果未落盘时诊断为 `null`，不重复调用。单文档、来源子版本、旧结果和冻结响应定向回归 `phase164-initial-call-final.xml` **10 passed**；初始红测为三项缺失字段。更宽的 407 项第一层集成回归未完成，不能据此宣称整体通过；另一 `-k layer1` 运行停在已知的紧凑查询草稿绑定失败，属于本任务排除的查询路径（`phase162-layer1-broad.xml`：此前 96 passed、2 skipped）。本项只说明失败分类与记录可追溯，未改变真实解译结果。

2026-09-27 F02／F10 补丁生成提供方失败：此前 2.3 草稿后补丁生成调用已保存错误时，`generation-result` 可读，但失败操作和父候选 `repair_operations[].diagnostic` 只有空诊断。故障注入先复现；现在保存 `sylph-tr.layer1-generation-call-diagnostic/1.0` 的 `provider.failed`，绑定生成请求及无响应状态，失败操作与父候选均展示。旧结果只读推导，新结果请求／响应哈希及诊断不符时拒绝；请求已保存而结果未知时不生成失败诊断、不隐式重发。修正与恢复相邻回归 `phase159-generation-adjacent.xml` **34 passed**，来源修正运行回归 `phase160-generation-source-runtime.xml` **75 passed**，冻结真实响应离线读取回归 `phase161-generation-frozen-replay.xml` **5 passed**。这不表示补丁语义正确或真实提供方调用成功，F10 保持部分完成。

2026-09-27 F02／F10 后续来源筛查无响应诊断：此前自动局部修正和人工修订复筛已保存无响应错误时，父候选只有文字错误且 `screen_response_diagnostics:[]`。现在 `screen-N-result` 写入 `screen_call_diagnostic/1.0`，父候选 `repair_operations[].screen_call_diagnostics` 按轮展示，并绑定请求与候选哈希；已有响应但格式错误继续进入响应诊断。旧结果只读重建，只有请求而无结果仍为未知。自动修正、人工修订、多文档及恢复的相邻回归 `phase156-operation-screen-call.xml` **105 passed**；最后补入的旧记录只读重建与篡改拒绝定向回归 `phase157-operation-screen-call-final.xml` **7 passed**；`compileall` 通过。均为离线模拟提供方，不能由此推断真实来源语义保真。

2026-09-27 F02／F10 首次来源筛查无响应诊断：2.3 与 2.4 首次筛查若调用已保存错误但没有响应，原记录只有错误文字且 `screen_response_diagnostic:null`，调用方难以区分无响应与有响应但格式错误。现分别保存 `screen_call_diagnostic/1.0` 的 `layer1.source_screen.no_response` 和既有响应诊断；GET 对旧结果只读重建、对新记录核对诊断绑定，篡改拒绝，结果未落盘仍保持未知。单文档筛查、跨进程请求占用与冻结历史回归 `phase154-screen-call-diagnostic.xml` **14 passed**；多文档首次筛查两类响应定向 **2 passed**，多文档筛查相邻回归 `phase155-multisource-screen-call.xml` **9 passed**。无响应诊断不虚构响应哈希，也不构成来源审核通过；其他后续筛查入口的调用诊断仍待统一。

2026-09-27 F02／F10 首次对象提议提供方诊断：此前提供方明确报错且 `registry-proposal-result` 已保存时，`object-registry` 尝试及失败候选只有文本错误，`proposal_response_diagnostic` 为空。故障注入先复现该差异；现在保存 `sylph-tr.object-registry-provider-diagnostic/1.0` 的 `provider.failed`，包含阶段、请求绑定和无原始响应的明确标记。尝试写入中断时，GET 仍从已保存结果只读重建；篡改尝试里的诊断被拒绝。结果未落盘时仍为未知，不伪造提供方失败。对象表修复、冻结历史与多文档相邻回归 `phase153-proposal-provider-diagnostic.xml` **60 passed**。该诊断不判断对象提议的语义忠实，其他工作流的提供方异常仍按 F10 保持部分完成。

2026-09-27 F02／F05／L02 多文档父子续接：故障注入复现来源子候选的对象表补丁结果已保存、`object-registry-repair-1` 未落盘时，重复原 `submit_source_revision` 只返回工作候选；现核对父操作请求、来源清单和子对象候选后复用已保存补丁，完成同一子草稿并提交父操作，不重复该轮补丁调用。另一反例在对象表已接受、首次提取请求尚未保存时中断；原父操作现在可核验对象表与来源版本后发起首次提取，子候选 GET 以 `initial_extraction_recovery/1.3` 显示 `not_started`、父 ID 和后续动作。模拟篡改子对象候选哈希时，在调用模型前拒绝。修改前反例均失败；全多文档来源修订回归 `phase151-source-child-checkpoint.xml` **71 passed**，对象表父子参数组在最终查询代码下 `phase152-registry-child-final.xml` **14 passed**，冻结历史读取 `phase152-frozen-history-final.xml` **5 passed**，相邻对象表／预算／历史回归 `phase151-registry-history-adjacent.xml` **61 passed**。这些是离线及模拟提供方结果，没有真实模型的新调用，也不证明语义保真；F05 其他保存位置仍未完成全矩阵验收。

2026-09-27 F02／F05／F06 对象表检查点续接：故障注入复现第一轮或第二轮补丁响应已落盘、但 `object-registry-repair-N` 写入失败时，旧显式重试入口拒绝恢复。现在它从已保存的同一请求／结果重建缺失尝试，不重发该轮补丁模型；GET 以版本化 `registry_repair_recovery/1.0` 区分可恢复的 `attempt_write_pending` 与结果未知的 `result_unknown`。另一反例复现对象表已接受、首次提取请求还未保存时没有续接入口；原始 2.3 候选现返回 `initial_extraction_recovery/1.2` 的 `not_started`，原有 `retry_initial_extraction` 先核对来源、对象表候选与补丁哈希再启动首次提取。首轮和第二轮结果未知均禁止重复模型调用，旧响应及预算不覆盖。最终对象表、冻结历史、旧预算与多文档显式重试组合 `phase150-registry-recovery-final.xml` **62 passed**；随后新增“对象表本来就合法”的首次提取前中断反例定向 **1 passed**。这是模拟提供方与离线记录验收，未重新调用真实 TOTP／DPoP，也不提供语义审核或安全验证结论；F05 的其他中断位置仍为部分完成。

2026-09-27 F04／F05／F06／F10 对象表提供方异常：首次对象表局部修正若明确出现提供方异常，旧循环会在同一次请求中继续发第二轮并返回 `repair_exhausted`。反例先复现该结果。现在首轮保存原候选、调用错误及版本化 `provider.failed` 诊断，停止自动循环；失败候选 GET 可查询，未使用第二个修正额度，也不把提供方异常解释为来源语义错误。使用已有 `submit_registry_revision`，人工逐对象提供引证后仍可建立子候选并继续提取。新增显式 `retry_registry_repair`：仅在首轮结果明确失败且已落盘时，绑定完整请求与原对象候选哈希，使用剩余第二轮；旧请求、来源／schema 变化、人工修订或结果未知均不能复用。第二轮对象表修正及首次提取结果落盘后即使草稿写入中断，重启重复动作也复用结果，不重复模型调用；第二轮再失败不会产生第三轮。父链已耗尽共享预算时，诊断只指向人工修订，重试在调用模型前拒绝。人工对象表修订与自动重试使用同一编辑锁，竞争请求明确拒绝。单／多文档相邻回归 `phase146-registry-explicit-retry.xml` **112 passed**（运行时尚未收录后来新增的多文档显式重试参数）；最终对象表、两种多文档预算分支、历史回放与旧预算的组合 `phase148-registry-budget-final.xml` **58 passed**。这些均为模拟提供方与离线记录验收，不改变冻结真实结构通过率或独立来源审核状态；F05、F06 其他路径仍按下表保持部分完成。

2026-09-27 F04／F10／L02 提供方失败边界：2.4 多文档首次局部修正的提供方调用若明确抛错，旧循环会在同一次请求中立刻发起第二轮，耗尽两轮预算并只返回笼统的 `exhausted`。故障注入先复现该结果。现在第一轮保存候选、原始错误及版本化 `provider.failed` 诊断后停止，GET 的修正历史可读；仅下一次已授权的显式来源修订重试才使用剩余额度。2.3 单文档路径本已停在第一轮，但原失败尝试没有机器诊断，现也使用相同的 `provider.failed` 合同并由 GET 展示。提供方请求已保存但结果未知的分支仍禁止重发。新反例验证多文档首轮只调用一次修正模型，重试只使用第二轮并完成来源筛查；形状、引用和多文档修正相邻回归 `phase143-provider-failure.xml` **39 passed**，查询断言 `phase143-provider-query.xml` **1 passed**；最终单文档修正、双路径故障与冻结响应读取组合 `phase144-provider-diagnostics.xml` **81 passed**。这些是离线／模拟提供方验收，不改变冻结真实 TOTP／DPoP 结构通过率或来源语义结论。

2026-09-27 F04 旧记录预算补充：旧来源／对象子版本可能已有 `extraction-1/2`，却没有新版根预算槽。此前谱系扫描只统计根候选的提取修正轮次，子版本会被少算为 0。现在逐个祖先累计已有提取修正和来源修正记录，再与保存的累计数及根预算槽取保守上界；首次预占会把旧消耗写入根预算槽，因此不能在旧子版本上发起第三轮自动修正。同一候选若草稿、首次尝试、对象／来源链或来源版本记录声明不同父 ID，预算与提供方调用谱系读取均拒绝，不再静默选择第一个父 ID。仅存来源版本父链的历史子候选同样继承根预算。旧子版本、冲突谱系和来源版本父链的反例先失败后通过；相邻回归 `phase140-legacy-budget.xml` **35 passed**、`phase141-lineage-binding.xml` **6 passed**、`phase141-child-lineage-runtime.xml` **5 passed**，最终源码的来源版本预算及实际子版本定向回归 `phase142-source-version-budget.xml` **10 passed**。冻结真实运行记录读取与对象／多文档人工子版本相邻回归 `phase142-history-lineage.xml` **7 passed**。这些是离线／模拟存储与提供方验收，F04 的异常中断前外部调用可观测性边界仍在。

2026-09-26 运行逻辑回归补充：第一层后端范围的广泛测试执行到第 798 项时，发现 `test_layer1_source_logic_v12.py` 的旧模拟存储缺少当前首次响应检查点必需的 `load_clarification`，使测试在进入真实提取路径前抛 `AttributeError`。将该用例改为真实运行时与真实合同存储、只模拟模型响应后，目标用例及所属文件 **19 passed** (`phase139-source-logic.xml`)。原广泛测试中此前 **797 passed、2 skipped**；余下的来源修正、多文档恢复和畸形容器组合在同一源码状态下 **220 passed** (`phase139-runtime-core.xml`)，最后两项跨进程存储和审核互斥 **2 passed** (`phase139-cross-process.xml`)。这是分段回归，不冒充单次完整测试运行；无生产逻辑改动。更宽的 `-k layer1` 运行另停在历史紧凑查询对旧草稿绑定的失败，属于本任务排除的查询／RAG 路径，没有通过修改第一层后端或其测试来掩盖。上述通过项只验证机械运行合同，不改变冻结真实 TOTP／DPoP 的首次及修正后结构通过率 **0/2**，也不签发来源语义审核或安全验证结论。

2026-09-26 集中复核：下表固定覆盖 F01–F18、L01–L02 共 20 项，不把随后发现的中断反例另起目标。当前 10 项已修复并离线验证，F02、F03、F04、F05、F06、F09、F10、F16、L02 九项仍为部分完成，F18 仅保守结构合同离线验证且来源语义待审核。新增 2.4 续接反例：首次失败尝试已经落盘但内容修正操作尚未创建时，同一已确认来源修订请求可在下次显式重试中启动受限修正；原始响应恢复本身仍零调用，未知模型结果仍禁止重发。定向测试先失败后通过；`phase136-multidocument-resume.xml` 为 66 passed，`phase136-live-replay-boundaries.xml` 为 37 passed。该变更不改变冻结真实 TOTP/DPoP 的首次或修正后结构通过率 0/2，也不提供独立语义审核。

F03 的系统性形状矩阵新增 `tests/unit/test_layer1_malformed_container_matrix.py`：对 8 个关键容器和 8 个嵌套实体分别注入 `null`、空列表、字符串、数字及缺失，共 80 个组合；当前代码的检查与修正上下文构造均以诊断或受控 `ValueError` 结束，80 passed。空列表对部分列表容器本来合法，测试不把它误报为 schema 失败。`tests/integration/test_layer1_source_repair_runtime.py` 的顶层 `structure`／`sections` 用同五种畸形输入、开启或关闭来源筛查共 20 个运行入口组合，确认原始响应与首次失败尝试先落盘、诊断形成且不产生草稿，20 passed。矩阵尚不涵盖任意深度、所有字段组合或运行中断，因此 F03 保持“部分完成”，不据此声称穷尽所有畸形输入。

状态分别记录当前代码、离线回归与已有真实运行，绝不把检查器通过等同于真实模型解译成功。原始响应与独立来源审核、Tamarin 安全验证分开记账。2026-09-26 对两份冻结英文来源又完成一次有调用上限的真实运行；随后新增的逻辑分支预检只完成离线与模拟调用验收，不能追溯修改真实运行结果。

| 项目 | 当前状态 | 可复核证据与未闭合边界 |
|---|---|---|
| F01 状态降级 | 已修复并离线验证 | `test_layer1_repair_boundaries.py` 覆盖错误引用不能清空或降级 specified；语义确认仍须独立审核。 |
| F02 失败候选 | 部分完成 | `test_layer1_failed_candidates.py` 覆盖错误 ID、不可解析 JSON、人工全量重建；新增失败工作候选的逐陈述 `review_working_statement`，保存当前诊断、原文、候选和前版哈希，GET 可读意见历史，人工修订必须绑定最新意见；意见不改候选也不授权自动修复。`test_layer1_registry_repair_runtime.py` 覆盖对象注册错误及完全无法解析响应的逐对象引证人工续接，并使 GET 返回逐轮对象表修复摘要、错误、诊断和结果未知状态；`test_layer1_first_call_failure.py` 覆盖首次提取提供方异常仍保存 `extraction-0`、返回可查询 ID；`test_layer1_finalize_recovery.py` 覆盖已完成首次提取在草稿发布中断后无模型调用续接，并拒绝旧候选哈希。`test_layer1_multi_source_revision_runtime.py` 新增多文档原始响应已保存而首轮尝试未保存的恢复与查询。本次两份真实 TOTP/DPoP 失败记录在新运行实例中读回 `working_candidate`、失败阶段及 5/3 次可验证调用账本，均没有草稿；零调用复核见 `live-post-english-recovery-20260926.json`。其他服务中断位置与跨进程复核／修订争用仍待验。 |
| F03 畸形字段 | 部分完成，仅离线验证 | `test_layer1_source_repair_runtime.py`、`test_layer1_repair_boundaries.py` 覆盖 null、容器形状与原始响应先保存。TOTP 六个章节 `question` 缺失有受限章节补丁，但尚未观察真实模型成功提交。DPoP 多余右花括号与顶层 `logic_groups` 的组合新增独立格式／形状探测及工作候选采用入口，绑定首次响应和来源；模拟正例可重新筛查形成未审核草稿，其他错误仍拒绝。真实 DPoP 形状归位后还剩 18 条覆盖冲突，见 `format-probe-dpop-phase88.json`、`shape-probe-dpop-phase89.json`。新增独立的容器形状补丁合同，模拟 `sections: null`、`structure: null` 以及事实、对象、关系、逻辑组、陈述坏行均可受限恢复并保留首次候选；错误引用可使用第二轮修正。17 个独立损坏字段可分两轮修复，多个无 ID 坏行须原子修复。错位内容不被当作空容器，越界补丁被拒，响应落盘后的中断可无重复调用续接。`test_layer1_shape_repair.py` 与 `test_layer1_shape_repair_runtime.py` 覆盖这些边界。2.4 又增加跨 14 个路径与六类损坏／缺失的 84 项正式回归；730 次容器单点损坏和 498 次标量单点损坏扫查未见检查器或受限上下文构造异常。未覆盖的组合损坏及真实模型来源语义审核仍待验。 |
| F04 共享预算 | 部分完成 | `test_layer1_repair_recovery.py` 覆盖子版本继承两轮修正预算；`test_layer1_call_accounting.py` 覆盖从 DeepSeek/Codex 持久证据按候选父链汇总对象注册、提取、来源筛查和修正的提供方尝试、传输/格式重试及耗时，并拒绝篡改链绑定字段的记录。本次冻结英文 TOTP/DPoP 各设 7 次总提供方上限，实际 5/3 次；报告与新运行实例读回的持久账本一致，原文哈希与冻结请求一致。TOTP 两个共享自动修正额度分别用于对象表和内容补丁，故没有再次内容补丁调用。GET 明确标为已持久化调用的下界，列出有请求记录但缺证据的工作流；DeepSeek 耗时为本地记录字段，且尚不能证明所有异常中断前的外部调用已落盘。 |
| F05 父子提交 | 部分完成 | `test_layer1_repair_recovery.py` 覆盖自动／人工修订的四个子提交写入点、跨运行实例相同请求竞争、重启恢复、未知来源补丁结果及三请求竞争两额度的并发预占；`test_layer1_failed_candidates.py` 覆盖来源修订六个写入检查点及准备记录／最终草稿中断后重建；`test_layer1_registry_repair_runtime.py` 覆盖人工对象表子草稿重建、对象补丁结果写入失败不重复调用，以及首次内容修正恢复时读取最新已接受的对象表；`test_layer1_finalize_recovery.py` 覆盖原始提取在草稿发布中断后跨重启无模型续接、过期哈希拒绝和 schema／检查结果变化拒绝。`test_layer1_source_repair_runtime.py` 新增 2.3 首次自动内容修正的响应／筛查结果落盘后、尝试记录或草稿发布中断的跨实例续接、第二轮续接、过期绑定拒绝与结果未知时禁止自动重发。`test_layer1_multi_source_revision_runtime.py` 覆盖多文档筛查请求、结果和首轮尝试写入中断，并新增 2.4 已保存补丁及筛查结果后修正尝试写入中断的无模型恢复：已落盘结果不重复调用，未知结果保持不确定状态。上述四组当时源码组合回归 `phase76-v23-recovery-registry-current.xml` 为 94 passed。2.3 首次来源筛查另有请求／结果检查点、跨实例无模型恢复、结果未知阻止重发及并发占用反例；`test_layer1_source_repair_runtime.py`、`test_layer1_failed_candidates.py`、`test_layer1_source_agreement_runtime.py` 的最终源码组合回归 `phase79-initial-screen-recovery-final-current.xml` 为 51 passed。真实双进程争用首次筛查及通用自动补丁请求时均只发起一次模拟提供方调用；`test_layer1_initial_screen_cross_process.py`、修复和对象表组合回归 `phase80-crossprocess-request-current.xml` 为 91 passed。其余已有请求检查点的来源筛查重试、人工修订筛查、来源子版本提取及 2.3／2.4 修正后筛查均改用独占请求占用；来源筛查重试的竞争反例先失败后通过，六组相关集成回归 `phase81-request-claims-current.xml` 为 160 passed。首次对象表提议新增独立请求／结果检查点和显式恢复入口，已保存结果可跨实例续接，未知结果不重发；对象表、失败候选与调用账本回归 `phase82-registry-proposal-checkpoint-current.xml` 为 91 passed，多文档与对象表同步回归 `phase83-registry-proposal-multisource-current.xml` 为 36 passed。`test_layer1_repair_store.py` 复现并修复并发初始化读到部分密钥，以及真实运行在 Windows 长临时路径处中断；`test_layer1_store_cross_process.py` 验证两个真实进程只发布一份完整密钥并互读记录。2.3 来源子链首次内容修正的已落盘结果续接见后续补充；多文档对象修订子链的同类续接、首次提取模型、来源修订子候选对象提议的父子续接，以及更广写入中断和存储故障仍待验。 |
| F06 对象注册修正 | 部分完成 | `test_layer1_registry_repair_runtime.py` 覆盖已声明 scope 自动修正、schema 明确诊断的非法／缺失 kind 与畸形 aliases 的逐对象引证自动补丁、kind 与 scope 同时错误时的原子补丁、被引用对象类型未确定时延后 scope 授权，以及无法判定来源语义时的人工续接。2026-09-26 真实 TOTP/DPoP 分别出现 13/27 个独立 scope 错误；1.3 补丁可在单轮容纳至多 64 项且仍逐项检查来源、类型与路径，旧 1.0–1.2 的 8 项限制保持不变。`test_layer1_multi_source_registry.py` 与 `test_layer1_multi_source_revision_runtime.py` 覆盖多文档对象来源类别、文档内引用、2.4 受对象表约束的提取、自动和人工对象修正、错误对象表拒绝、人工子版本首轮写入中断恢复。alias 补丁必须保留已有有效字符串；新别名须以完整词组出现在该对象所引原文片段。合法但语义错误的类型／别名、更广损坏对象表及真实模型效果仍待处理。 |
| F07 叶级诊断路径 | 已修复已知路径并离线验证 | `test_layer1_repair_boundaries.py` 覆盖字段叶位置到可修单元映射；`test_layer1_mapped_statement_coverage.py`、`test_layer1_source_repair_runtime.py` 覆盖陈述 `fact_ids` 和对象 `scope` 的实际路径。`test_layer1_failed_candidates.py` 又针对真实 DPoP 所暴露的陈述 `status` 非法值，验证精确路径、原文位置和无自动改写的人工续接。冻结新响应回放见 `phase263-dpop-live-response-offline-replay.json`，仍需独立语义审核。 |
| F08 引用容量 | 已修复并离线验证 | `test_layer1_section_citations.py` 现覆盖 22 条不同引用从提取编译进入六模块草稿；修复了草稿入口残留的 12 条上限，使其与静态 2.3 schema 的 64 条合同一致。有据引用不截断，超过 64 条报告 unsupported；实际模型影响待测。 |
| F09 来源疑点范围 | 部分完成 | `test_layer1_entity_source_review.py`、`test_layer1_entity_review_runtime.py` 覆盖实体疑点、人工补漏审核、3.0 筛查实际包含未解决事实字段，以及对象、关系、逻辑组、陈述字段的确认后原子补丁；错误关系端点仍被主机拒绝。`test_layer1_manual_revision_runtime.py` 覆盖遗漏事实与对象＋关系的逐实体引证人工新增，以及事实删除时同时处理关系和陈述映射；若遗留关系或陈述映射，检查器分别报告悬空引用或覆盖错误。真实 DPoP 的 18 条覆盖冲突现逐陈述提供准确路径、原文位置和既有事实机械候选，零调用审查包见 `dpop-coverage-review-phase90.json`；其中仅 1 条有同片段候选，尚无独立语义审核，不能自动补事实或改状态。更多实体删除组合与真实语义审核待验。 |
| F10 失败反馈 | 部分完成 | `test_layer1_source_repair_runtime.py`、`test_layer1_repair_boundaries.py` 覆盖内容补丁的重复失败与类型引用诊断；`test_layer1_registry_repair_runtime.py` 覆盖对象表编辑无效或补丁 schema 错误时的编辑序号、字段、原值、尝试值、约束与合法 scope 候选，验证前一轮补丁、错误和诊断进入第二轮，且 GET 可查询逐轮失败与无进展／未知结果。真实 TOTP 发现模型可仅改写失败补丁的文字理由而绕过重复判定；现按操作、路径、值、来源及受影响引用比较，忽略理由和编辑顺序，2.3、2.4、对象表三条路径均有反例回归。`test_layer1_multidocument_content_repair.py` 和 `test_layer1_multi_source_revision_runtime.py` 覆盖 2.4 错类型引用的字段级机器诊断及下一轮反馈，GET 通过 `content_repair_history/1.0` 返回两轮记录与诊断。形状补丁现对越界、缺少引证与恢复后新结构错误输出版本化机器诊断，`test_layer1_shape_repair.py` 和 `test_layer1_shape_repair_runtime.py` 覆盖失败保存与查询。其他错误及提供方异常仍有文本诊断。 |
| F11 筛查续接 | 已修复并离线验证 | `test_layer1_repair_recovery.py`、`test_layer1_source_agreement_runtime.py` 覆盖首次及补丁后筛查失败、结果落盘后续接且不重复生成补丁。 |
| F12 人工失败保存 | 已修复并离线验证 | `test_layer1_repair_recovery.py` 覆盖人工提交后筛查失败及候选保存。 |
| F13 结果找回 | 已修复并离线验证 | `test_layer1_repair_recovery.py` 覆盖新操作及历史 `source-repair-1/2` 链接。 |
| F14 对象表同步 | 已修复并离线验证 | `test_layer1_registry_sync.py` 覆盖当前/初始注册表、句柄映射与子版本。 |
| F15 schema 执行 | 已修复并离线验证 | `test_json_schema_constraints.py` 覆盖 maxLength 和未知约束拒绝；已知传输标记单独列为注释。 |
| F16 后续诊断 | 部分完成 | `test_layer1_repair_boundaries.py` 覆盖网络密钥移动；`test_layer1_source_compiler_diagnostic.py` 与 `test_layer1_source_compiler_preflight.py` 将真实 TOTP 暴露的“逻辑分支文字不在所引原文中”提前定位到 `/structure/logic_groups/0/alternatives/1/text`，记录原文片段位置，保存首次候选且不花自动修正调用。`test_layer1_multidocument_compiler_diagnostics.py`、`test_layer1_bundle.py` 与新增的运行入口回归覆盖逻辑组重复／缺失引用、来源权限、片段位置、重复顶层 ID、来源版本及旧版初始信任模块错误的字段路径；失败候选仍不自动获得编译错误的编辑权限。其他编译错误和真实模型效果仍待验。 |
| F17 调用前检查 | 已修复并离线验证 | `test_layer1_repair_recovery.py` 覆盖无授权动作时不调用模型。2026-09-26 TOTP 实测出现状态字段仅有数据对象可选的反例；现将这种没有合法同类型对象、又不允许凭首次结构错误新增非消息对象的字段标为 `information_needed`，不授权无效引用修正；若整轮没有合法动作，保存首次候选后直接返回，不请求修正模型。相关单元和运行入口回归已通过。 |
| F18 关系端点 | 保守结构合同已离线验证，来源语义待审核 | `test_layer1_repair_boundaries.py` 与 `test_layer1_relation_contract.py` 覆盖五类关系的引用存在性、before/verifies 类型、历史混合端点、候选声明冲突和未知关系。报告标明 `sylph-tr.layer1-relations/1.0`；same_as、depends_on 不作未获依据的语义推断。 |
| L01 分批工作候选 | 已修复并离线验证 | `test_layer1_failed_candidates.py`、`test_layer1_repair_boundaries.py` 覆盖 9 个错误在 8+1 两轮内累计，最后才形成草稿。 |
| L02 补充来源续接 | 部分完成 | `test_layer1_failed_candidates.py` 覆盖完整替换原文的来源新版本与父子恢复；`test_layer1_source_versions.py`、`test_layer1_multi_source_provenance.py` 和 `test_layer1_multi_source_agreement.py` 覆盖独立文档、2.4 编译、1.3 结构、4.0 筛查与 1.2 审核绑定。`test_layer1_multi_source_revision_runtime.py` 使用模拟提供方验收三类新增文档的来源修订 API、模型提取、筛查、人工审核、交接对象、错误引用诊断、失败候选 GET、人工逐实体修订、筛查单独恢复、重复请求、对象注册及其受限自动／人工修订，以及多个写入中断恢复位置。`test_layer1_multidocument_content_repair.py` 和上述运行时测试新增 2.4 首次候选的缺失／错类型引用局部修正、文档内证据约束、结果未知保护及修正后草稿中断恢复。2.4 已成草稿后、经主机确认的来源矛盾现可提交文档内受限补丁，并重新全量编译与 4.0 筛查；仅有定向模拟调用验收，模型疑点仍不能自行确认。跨文档来源及未覆盖的非引用结构错误、更多写入故障位置、2.4 真实模型运行与独立语义审核未完成。 |

2026-09-26 后续回归新增两类多文档人工入口反例：自动引用修正形成草稿后，草稿 GET 需返回当前 2.4 候选的 `revision_editor`，`submit_revision` 必须以最后一次成功的 `extraction-N` 为父候选，旧首次候选哈希在模型调用前拒绝；首次 2.4 响应缺少版本字段、为 JSON `null` 或提供方直接失败时，主机依据保存的 `source-manifest-2` 路由到多文档人工重建，并要求新候选逐实体引证、重新编译和 4.0 筛查。三类结果均只形成待审核子候选，不计首次提取成功。草稿后、经主机确认的来源矛盾现有定向模拟修正入口，仍没有独立语义审核通过标签。

相应运行记录为 `artifacts/layer1-backend-repair-20260925/phase40-multidocument-manual-lineage.xml`（80 passed，0 failures/errors）及 `phase41-multidocument-manual-interface.xml`（29 passed，0 failures/errors）。这些是模拟提供方回归，不改变真实 TOTP／DPoP 首次结构通过率 0/2，也不证明来源语义保真。

冻结 TOTP 和 DPoP 的首次响应对照在 `artifacts/layer1-backend-repair-20260925/frozen-comparison.json`：两例都仍有 2 项结构冲突，首次结构通过率为 0/2；这不是当前自动修复后的通过率。原始运行与新回放哈希一致。本轮没有人工独立来源审核通过标签，也没有安全验证结论。

本轮新增同一冻结原始响应的新检查器回放 `artifacts/layer1-backend-repair-20260925/frozen-comparison-phase5.json`，结果仍为首次结构通过 0/2；离线回放没有发出模型请求，也没有评估自动修正后通过率。

当前代码的再次离线回放位于 `artifacts/layer1-backend-repair-20260925/phase10-totp-replay/` 和 `phase10-dpop-replay/`：两例仍各有 2 项结构冲突，首次结构通过 0/2；未映射原文陈述分别为 12 和 1，回放提供方调用均为 0。此结果不包含自动修复后的通过率。

新增 2.4 引用修正后，对同一冻结 2.3 首次输出的离线回放位于 `artifacts/layer1-backend-repair-20260925/frozen-replay-{totp,dpop}-phase33/`，对照为 `frozen-comparison-phase33.json`：原文与原始响应哈希保持不变，首次结构通过仍为 0/2，模型调用仍为 0。2.4 的模拟修正结果不能记为这两例的自动修复后通过率。最终改动相关定向回归见 `phase33-multidocument-recovery-final.xml`（68 passed）；较早开始的大范围回归见 `phase32-layer1-regression.xml`（518 passed，2 skipped）。

后续第一层相关大范围回归见 `phase35-layer1-final.xml`（523 passed，2 skipped）；新加的文档内错类型与筛查结果未知单项反例已另行通过，2.4 多文档最终定向回归见 `phase36-multidocument-final.xml`（30 passed）。这些均为离线和模拟调用验证。

迁移说明见 `docs/development/layer1-backend-repair-migration-20260925.md`。当前代码的大范围回归为 481 passed，XML 记录在 `artifacts/layer1-backend-repair-20260925/phase20-host-key-cross-process.xml`；仍以离线测试和模拟调用为主，不是独立来源语义审核。

## 冻结英文来源的本次真实调用与新增预检

运行前预算记录为 `artifacts/layer1-backend-repair-20260925/live-post-english-plan-20260926.md`。逐例请求、原始响应、主机尝试、调用账本和报告分别保存在 `live-totp-post-english-20260926/` 与 `live-dpop-post-english-20260926/`；汇总为 `live-post-english-comparison-20260926.json`。单例上限 7 次，实际 TOTP 5 次（对象表 2、首次提取 1、来源筛查 1、内容修正 1），耗时 68.09 秒；DPoP 3 次（对象表 2、首次提取 1），耗时 52.58 秒。两例合计 8 次、120.66 秒，越界补丁 0，人工介入 0，未进行第二层或证明器调用。

- TOTP 首次输出为合法 JSON 且通过 schema，但有 2 项结构类型冲突、10 条未映射陈述。一次内容补丁未通过全量来源编译；另一自动额度已用于对象表修正，故没有第二次内容模型调用。此次运行首次结构通过 0、修正后结构通过 0，没有草稿。运行后**离线**重检保存在 `live-totp-post-english-20260926/offline-source-preflight-current.json`：绑定同一原文、原始响应与候选哈希，新增模型调用 0，发现首次候选的逻辑分支文字未精确取自引用原文，并定位到具体字段与片段；旧运行记录不回写。
- DPoP 首次提取返回 `finish_reason=stop`，但文本在完整 JSON 对象后多一个 `}`；因此 JSON 无效，没有可计算的结构或未映射陈述统计。原始响应及哈希和失败候选仍可查询；没有自动内容补丁，也没有草稿。

新预检的定向单元与运行入口测试均通过；其后第一层单元／集成回归为 **558 passed、2 skipped**，记录 `phase42-layer1-source-preflight.xml`。随后新增的 2.4 已确认来源错误修正重复请求回归单独为 1 passed，证明已提交子版本可由相同请求取回而不重复调用模型。以上结果只能说明确定性检查和记录路径的当前行为，不能签发来源语义保真、正确第一层输入或安全验证结论。

F05／F11／L02 后续补充：`test_layer1_multidocument_reviewed_repair_recovery.py` 对 2.4 已确认来源错误的修正覆盖 8 个子版本提交写入中断点，均在新运行实例中用相同请求恢复，且不重复生成补丁或筛查；补丁生成结果和筛查结果分别未落盘时禁止重复模型调用，已落盘且明确失败的筛查只重试筛查。与原有成功路径的组合回归为 `phase43-reviewed-multidocument-recovery.xml`（12 passed，0 failures/errors）。这缩小了上述三项的故障矩阵缺口，但没有验证所有并发、磁盘故障或真实 2.4 提供方调用，因此三项原有“部分完成”状态不变。

F10 后续补充：2.4 草稿后已确认来源错误的受限补丁若违反编辑范围、文档证据、依赖清单、字段类型、内容保留或无变化约束，失败记录现附带编辑序号、路径、原值、尝试值、预期类型及类型相符的对象候选，父候选 GET 的 `repair_operations[].diagnostic` 可读取。定向单元和模拟运行回归覆盖跨文档补丁被拒绝后的诊断留存；相关扩展回归见 `phase44-post-draft-patch-diagnostics.xml`（43 passed）。随后实体字段值类型及关系端点候选的定向回归见 `phase46-source-patch-field-types.xml`（2 passed）。全候选编译和筛查阶段的部分错误仍需进一步统一，因此 F10 保持“部分完成”。英文来源单元及运行入口回归见 `phase45-english-source-policy.xml`（17 passed）。

F10／F16 后续补充：2.4 已确认来源补丁在**局部编辑后**仍被全候选 schema、来源编译或跨模块检查拒绝时，现保存阶段、对应机器约束、受影响编辑与字段路径；无法唯一定位时使用 `edit_index: null`，避免虚假归因。单元反例覆盖过长实体名、`before` 关系端点类型以及未被所引原文包含的逻辑分支文字；运行入口验证 schema 失败的诊断从父候选 GET 找回。相关扩展回归见 `phase47-source-postcheck-diagnostics.xml`（47 passed）。补丁 JSON 缺字段与过期版本现分开诊断，其运行入口模拟回归见 `phase48-postcheck-and-patch-schema.xml`（3 passed）。随后来源修正与恢复回归见 `phase49-source-repair-current.xml`（18 passed）；新增双编辑同属一条关系时不虚假归因的单元反例也通过（5 项单元测试），最终运行入口三种失败诊断复核见 `phase50-current-source-diagnostics.xml`（3 passed）。其他编译错误的精细定位和真实模型效果仍待验，F10／F16 状态不变。

F16 的编译器路径扩展在当前源码下完成 52 项相关单元／集成回归，见 `phase53-compiler-diagnostics-current.xml`；随后最终源码的第一层单元／集成同范围回归见 `phase54-layer1-compiler-paths-current.xml`（588 passed、2 skipped）。诊断使用 `sylph-tr.layer1-structure-diagnostic/1.0`，不会让模型疑点自动变成已确认错误；首次提取碰到这类无授权编译错误会保存失败候选并停止额外修正调用。

F10 后续补充：2.4 草稿后已确认来源修正的模型响应若已落盘但未正常结束、不是合法 JSON、明确报告严格格式降级或响应包／模式标记畸形，失败操作现在保存 `provider_response` 机器诊断和完整原始响应哈希；父候选 GET 可读。五种模拟响应的定向运行测试通过；组合回归见 `phase56-reviewed-response-current.xml`（26 passed）。调用结果未落盘时继续保持不确定，不用本诊断冒充确定失败。其余提供方和工作流的异常反馈尚未统一，F10 状态不变。

F04／F10 补充：在已有首次自动修正消耗一个额度的父候选上，2.4 草稿后来源修正只剩一个共享额度；该次提供方返回不可解析 JSON 后，下一次同请求在模型调用前被 `source_review.limit` 拒绝，父候选保留失败响应和诊断。定向预算反例见 `phase57-shared-response-budget.xml`（1 passed），说明不能通过重复同一请求重开预算；其他异常中断前调用账本仍是可证明下界。

F10 对 2.4 首次自动内容修正新增同类响应诊断：已保存的未完成输出、非法 JSON、格式降级或畸形响应包／模式标记均留在修正尝试和父候选 `content_repair_history` 中，原始响应哈希可核对，失败候选不变成草稿。五类模拟反例通过；新旧两条 2.4 修正路径共用响应检查器，相关组合回归见 `phase58-multidocument-response-current.xml`（62 passed）。其他第一层提供方入口仍有纯文本异常反馈，F10 保持部分完成。

英文来源入口当前回归见 `phase59-english-source-current.xml`（17 passed）：首次解译、原文替换与补充来源在新模型调用前检查输入文字系统，原文逐字保留；历史记录仍可读取。该门禁不能可靠识别以拉丁字母书写的非英语文本，评测来源仍须人工确认语言。

F10 再补充：2.3 `repair_source` 的五类已落盘不可用响应现在进入父候选 `repair_operations[].diagnostic`，绑定原始响应哈希；相关来源修正／恢复组合回归 `phase61-single-source-response-current.xml` 为 83 passed。对象表自动补丁的同五类响应记录为版本化 `repair_diagnostic`，第二轮收到第一轮机器原因；对象表与多文档组合回归 `phase63-registry-response-current.xml` 为 67 passed。两条路径都不将未落盘的提供方结果判作确定失败。首次对象提议和来源筛查等其他入口的异常分类仍未统一，F10 保持部分完成。

F10 对 2.3 首次自动内容修正也补充相同的五类响应诊断：逐轮 `extraction-1/2` 保存完整响应哈希，下一轮读取第一轮机器原因；`phase65-initial-content-response-current.xml` 为 76 passed。该路径的提供方调用与尝试保存之间仍有 F05 的中断窗口，不能凭本次诊断回归宣称调用恢复完整。

F05 后续补充：原始 2.3 首次六模块提取新增调用前 `extraction-request` 和调用后 `extraction-result`。注入 `extraction-raw` 写入中断后，GET 仍返回已保存的原始候选和结果状态；新实例使用 `retry_initial_extraction` 从已落盘响应继续，模型调用次数不增加。注入结果写入中断后，请求记录可查，结果标为未知并禁止重复调用。对象表已自动修正的运行会复用最新已接受表；当前 schema 改变时拒绝旧结果。包含失败候选、对象表、首次来源修正、草稿发布、调用账本与多文档来源修订的组合回归见 `phase84-initial-extraction-current.xml`（123 passed）。这些均为故障注入与模拟调用，未进行新的真实 TOTP／DPoP 运行；来源语义审核与完整跨进程故障矩阵尚未完成。

F05／L02 后续补充：完整原文替换的 2.3 来源子候选在模型响应已保存、`extraction-raw` 或 `extraction-0` 写入中断后，重复提交原父操作可在新运行实例重用该响应并完成子草稿，不重复首次提取；对象表提议响应已保存、对象表尝试写入中断的子候选也能从该响应继续。请求已保存而筛查结果未知时仍禁止重复筛查。另用两个真实进程争用同一首次提取请求，只有一个进入模拟提供方调用。上述首次提取、来源子候选、对象表、自动修正及来源修订组合回归见 `phase85-source-child-recovery-current.xml`（154 passed）。这缩小 F05／L02 的故障矩阵，但其他来源类别、对象修订子链及完整跨进程提交矩阵未验收；真实两例 0/2 的结构结果与独立语义审核状态不变。

F05／F02／L02 再补充：人工对象表修订的 2.3 子候选已覆盖首次响应落盘后 `extraction-raw` 和 `extraction-0` 中断续接。2.4 多文档首次提取新增版本 1.1 的请求／结果检查点：原始响应记录写入中断时从已保存结果续接，来源子候选和人工对象表子候选均不重发已完成的提取；对象表提议结果已保存、尝试记录中断也可续接。多文档工作候选 GET 以来源清单片段展示当前状态。结果未落盘时标为未知并禁止重复调用；schema 变化时拒绝旧响应，且不会写成虚假的提供方失败记录。相关多文档、对象表、失败候选、并发和调用账本回归见 `phase86-multidocument-first-checkpoint-current.xml`（106 passed）。旧 2.4 原始响应仍可读取；更多写入点、跨进程完整矩阵、真实 2.4 模型效果与独立来源语义审核仍待验。

验收补充：2.4 首次提取结果已保存、`extraction-raw` 写入中断的定向续接现分别覆盖 `original_addendum`、`user_requirement`、`modeling_choice` 三类独立文档（3 passed），并保留各自的来源清单类别。冻结原始 TOTP／DPoP 首次响应按当前检查器零调用重放见 `frozen-replay-{totp,dpop}-phase87/` 和 `frozen-comparison-phase87.json`：原文、原始响应及候选哈希仍匹配冻结基线，首次结构通过 0/2，未映射陈述为 12／1。这是相同首次响应的检查器回放，不是新模型生成或修正后的通过率。

F02／F10 的查询补充：对象表第一轮修正失败、第二轮成功形成草稿时，草稿 GET 现返回同一份 `registry_repair_history/1.0` 只读摘要，第一轮失败诊断仍可查询，草稿哈希不变。相关对象表与失败候选回归 `phase67-registry-history-current.xml` 为 47 passed；多文档查询及来源修订回归 `phase68-multisource-get-current.xml` 为 35 passed。

F02／F09／F16 补充：2.4 多文档覆盖冲突现在定位到陈述 `fact_ids`、所属文档、文档内来源位置与同文档同片段的既有事实候选，仍标为不可自动修复。失败候选的 `review_working_statement` 1.1 记录绑定来源版本及文档，后续人工修订须携带最新意见哈希且子记录保存该绑定；未携带时在模型调用前拒绝。相关新旧路径组合回归 **15 passed**，尚未覆盖跨进程同时复核与修订，也不构成真实 DPoP 的独立语义审核，因此三项仍为“部分完成”。

F16 多文档诊断再补充：对象作用域与关系端点结构冲突现在携带实际路径、实体 ID、所属文档及文档内原文位置；不因此授予自动修改。多文档修订、恢复及诊断相关整组回归 **53 passed**。尚未覆盖全部跨模块冲突种类和真实模型语义修复，F16 保持“部分完成”。

F02／F05 的并发补充：同一失败候选的人工意见、人工修订、形状采用及原 ID 内容修复恢复共用跨进程编辑锁；未完成的人工修订意向阻止新意见，明确失败后才可提交。先复现意见越过并发人工修订及形状采用的反例，再验证同进程双实例与真实双进程互斥；人工修订及多文档相邻流程的扩大回归 **100 passed**，形状采用和内容恢复改动后的失败候选／来源修复整组回归 **64 passed**。这只覆盖这些入口；初始提取期间及其他候选变更操作的完整并发矩阵、崩溃点与真实语义审核仍未完成，F02／F05 保持“部分完成”。

F05／L02 的来源修订并发补充：两个运行实例同时从同一失败父候选提交不同的完整原文替换时，旧实现允许第二个请求越过第一个尚未写完的子来源谱系。新增回归先复现第二个请求未被拒绝；现在来源修订入口与人工修订共用父候选跨进程锁，并在锁内重新读取候选，拒绝未完成的人工修订意向。两个定向用例 **2 passed**，记录在 `artifacts/layer1-backend-repair-20260925/phase92-source-revision-concurrency.xml`；失败候选和多文档来源修订相邻整组 **66 passed**，记录在 `phase93-source-revision-adjacent.xml`。第二请求在第一提交期间没有调用模型，也没有生成第二个子目录。该证据覆盖已复现的竞争窗口，不能代替全部来源修订跨进程故障矩阵，F05／L02 仍为“部分完成”。

F10 的首次对象提议补充：已落盘的提供方响应若未正常结束、JSON 不可解析、严格模式降级或响应包／格式标记畸形，`object-registry` 尝试新增 `proposal_response_diagnostic`（版本 1.0），记录原因代码、位置、预期对象与原始响应哈希；失败候选 GET 只读展示。若结果已保存而尝试记录写入中断，GET 仍可从结果计算相同诊断，重复请求复用结果而不重发对象提议。五类响应及写入中断回归先失败后通过；对象表、修正与来源筛查相邻组合回归 `phase94-registry-proposal-diagnostics.xml` 为 **49 passed**。保留旧补丁错误文案后，定向回归 `phase95-proposal-diagnostic-targeted.xml` 为 **11 passed**。该诊断不判断对象语义是否忠实；来源筛查等其他入口仍有纯文本错误，F10 保持“部分完成”。

F10 的首次 2.3 来源筛查补充：已保存筛查响应若未正常结束、JSON 不可解析、严格模式降级、响应包／格式标记畸形，或报告不满足来源筛查合同，`source-screen-result` 新增版本化 `screen_response_diagnostic`。GET 从该检查点只读展示同一诊断；即使 `extraction-0` 写入中断也可查到。读取时核对原始响应哈希和可重建的诊断，篡改拒绝；仅有请求而无结果时继续标为未知，不能推断为模型失败。六类响应、写入中断与篡改定向回归见 `phase96-initial-screen-diagnostic.xml` 及后续定向运行；首次筛查、来源修正和失败候选相邻整组 `phase97-initial-screen-adjacent.xml` 为 **76 passed**。其他 2.4 和补丁后筛查入口仍未统一机器反馈，F10 保持“部分完成”。

F10 的首次 2.4 多文档筛查补充：保存 `source-screen-result` 时也写入相同版本的响应诊断。用独立补充文档的失败子候选复现了旧结果缺少诊断；修复后 GET 返回与结果一致的 JSON 错误及原始响应哈希，篡改诊断被拒绝。定向回归 `phase98-multidocument-screen-diagnostic.xml` 为 **1 passed**；多文档来源修订、对象表及首次来源修正组合回归 `phase99-multidocument-initial-screen-adjacent.xml` 为 **99 passed**。修正后和人工修订后的筛查入口仍待统一，F10 保持“部分完成”。

F10／F11 的 2.3 首次自动内容修正后筛查补充：补丁已生成而再次筛查返回已落盘不可用响应时，筛查结果与 `extraction-1/2` 分别保存同版 `screen_response_diagnostic`，父候选 `content_repair_history` 展示该原因；尝试记录写入中断时由已保存结果在 `content_repair_recovery` 中重建诊断，同一请求续接不重复调用补丁或筛查模型。读取父候选时交叉核对筛查原文哈希、结果诊断与尝试诊断，篡改拒绝。先复现旧查询未检查筛查结果字段的反例，再通过定向和相邻回归；`phase100-content-screen-diagnostic-adjacent.xml` 为 **86 passed**。旧筛查结果无新字段仍按原始响应及错误只读重建；人工修订、已成草稿后的再筛查和 2.4 修正后筛查仍待统一，F10 保持“部分完成”。

F10 的人工修订筛查补充：单文档自动／人工修订和多文档人工修订的筛查结果新写入时保存原始响应哈希及版本化机器诊断，父候选 `repair_operations[].screen_response_diagnostics` 按轮显示。先用返回不完整 JSON 的模拟提供方复现“原始响应已存但操作历史只有文本错误”的缺口，再验证 JSON 错误有响应哈希，传输异常无响应时没有虚构诊断，失败候选和重试仍可继续查询。定向 **7 passed**；人工修订、恢复和多文档相邻回归 `phase101-operation-screen-diagnostic-adjacent.xml` 为 **102 passed**。旧操作结果缺少新字段时只读重建，不修改历史记录。其他筛查入口和真实语义审核仍待覆盖，F10 保持“部分完成”。

F10／F11 的筛查重试与 2.4 修正后筛查补充：单／多文档 `retry_screen` 和多文档已审核来源错误修正的筛查失败结果，现在落盘原始响应哈希及同版机器诊断，父操作按轮查询；模拟无效 JSON 先复现缺失后通过，重试仍只调用筛查而不重复生成补丁。相邻回归 `phase102-screen-retry-diagnostic-adjacent.xml` 为 **25 passed**。多文档首次自动内容修正还有一处历史摘要查错操作 ID 的缺口：已保存筛查结果却无法从 `content_repair_history` 找回诊断。现在尝试记录保存筛查诊断，历史摘要从该尝试的操作 ID 读取并核对筛查结果；无效 JSON 的尝试、操作和历史三处一致，成功及中断路径定向回归 `phase103-multidocument-screen-diagnostic-targeted.xml` 为 **11 passed**。这些都是模拟提供方与持久记录验收，其他 F10 错误类别及真实来源语义审核仍未完成。

F05／L02 的完整原文替换子候选续接补充：复现了子候选补丁响应已落盘而 `extraction-1` 写入中断后，重复父操作只返回工作候选的断点。现在原父操作在已保存结果可恢复时核对来源谱系、子来源版本及父操作链接，重建缺失尝试并发布同一子草稿；不重发首次提取或内容补丁。直接对子候选使用 `retry_content_repair` 也要求这些绑定，伪造的子来源版本哈希被拒绝。新增故障注入先失败后通过，失败候选与最终提交相邻回归 `phase104-source-child-content-recovery-adjacent.xml` 为 **28 passed**。只有请求、没有持久结果时仍保持未知状态；其他来源类别、对象修订子链和完整跨进程故障矩阵尚未验收，F05／L02 仍为“部分完成”。

F05／F04 的单文档人工对象表子候选续接补充：对象表人工修订后重新提取的子候选，若内容补丁响应已落盘但 `extraction-1` 写入中断，旧父操作只返回工作候选。新增故障注入先失败后通过；同一父操作现在核对注册谱系、人工修订链接、当前对象表和原文版本，从已保存补丁结果完成同一子草稿，模型不重复调用，累计自动修正额度仍为 2。直接对子候选续接时，变更父链接中的对象表哈希会被拒绝。对象表修正与失败候选相邻回归 `phase105-registry-child-content-recovery-adjacent.xml` 为 **65 passed**；随后新增“补丁调用可能已发生、结果未落盘”的反例，定向 **2 passed**，父操作只返回结果未知的工作候选，不重发模型调用。多文档对象表子链的补丁已落盘断点见下段；其他中断点和跨进程完整矩阵仍未验收，F05／F04 保持“部分完成”。

F05／L02 的多文档人工对象表子候选续接补充：受对象表约束的 2.4 首次响应填入不存在的密钥 ID 时，基础 2.4 schema 与检查器能定位该引用，但对象表枚举 schema 会先拒绝它，原流程因此不给局部修正机会。现在原始尝试仍记录对象表 schema 失败；仅当基础 2.4 schema 有效、对象表原样匹配、检查器仅授权局部引用时才进入受限修正，修正后必须重新通过对象表 schema。故障注入在补丁和来源筛查结果已保存、`extraction-1` 写入中断后，原父操作从同一子候选检查点续接并发布草稿，不重复调用模型；累计自动修正额度保持 2，同一请求再提交得到同一草稿。定向回归先复现“只返回工作候选”，修正后通过；多文档来源修订与对象表相邻回归 `phase106-multidocument-registry-content-recovery.xml` 为 **90 passed**。结果未落盘、其他故障位置及跨进程完整矩阵尚未覆盖；模拟回归不能代表真实六模块首次提取或来源语义保真，F05／L02 保持“部分完成”。

F03 再补充：16 种合法 JSON 容器变异（顶层结构、章节、对象表、模块、事实列表和事实字段的 `null`／列表／字符串／数字等）均由检查器返回可查询的 schema 诊断。过去直接为这种候选构造修正上下文会在依赖图访问 `structure['objects']` 等位置抛底层 `TypeError`；现在先核对检查结果，容器不可检查时返回 `layer1.repair.shape_required`，其他非局部错误返回 `layer1.repair.unscoped`，不创建不可信的部分依赖图。新增 16 项定向回归先复现异常后通过；畸形容器、字段修正及来源编译相邻回归 `phase107-malformed-container-context.xml` 为 **99 passed**，最终错误分类定向回归 `phase108-malformed-context-final.xml` 为 **33 passed**。这一步提供安全失败与明确反馈；一般畸形容器的受限形状修正和真实模型验收仍未完成，F03 仍为“部分完成”。

F03 的人工形状修订补充：原 `submit_revision` 在父候选的章节、对象列表或事实列表为 `null` 时把所有实体都视为变化，要求整份草稿重新引用。现在校验器对这些损坏容器及缺失的顶层章节建立局部形状范围；范围外内容必须与父候选一致，范围内恢复的每个实体仍须附合法原文片段与理由。它返回版本化的 `shape_scope_paths` 和哈希，原始首次响应不覆盖，修订后继续完整检查与来源筛查；模拟运行中的 `sections: null`、缺失 `sections` 和 `structure: null` 均形成未审核子草稿且重复提交幂等。恢复整个 `structure` 时，其内部新增的每个实体仍须引用原文，而未受损章节不需重新引用。原有“全部实体逐条引证”的全量重建仍可用，畸形的新候选返回明确 schema 错误。定向反例先失败后通过；首次相邻回归 `phase109-manual-shape-revision-adjacent.xml` 为 **101 passed**，缺失容器与兼容性补充后的相邻回归 `phase110-manual-shape-scope-final.xml` 为 **36 passed**；加入 `structure: null` 后的人工形状修订与失败候选相邻回归为 **38 passed**。这不是自动生成缺失语义内容；来源独立审核和其余畸形形状仍待验，F03 保持“部分完成”。

F03 的形状自动修订补充：新形状上下文仅为 schema 明确诊断的损坏容器授权路径，不从不可检查的父候选建立依赖图；模型提交的每个恢复实体要有原文片段依据，主机只应用允许路径并从头验收。`sections: null`、`structure: null` 的模拟首次运行在一轮后形成未审核草稿；形状加错误密钥引用使用形状／字段两轮共享额度，来源筛查只在结构可接受后调用。越界补丁保留父候选与失败记录，修复响应已保存但尝试写入中断可无重复调用恢复；错位的既有 `logic_groups` 继续走原有主机形状探测，不被当作空容器。23 种损坏容器类型／缺失方式的形状补丁定向回归通过；17 个独立事实字段损坏的模拟入口在两轮内分批修正并保持首次候选不变，分批补丁引入新 schema 错误时拒绝，超过两轮的容量明确报告不支持。最终相邻回归 `phase113-shape-batch-final-adjacent.xml` 为 **146 passed**。所有这些仍是模拟提供方和本地合同验收，未证明真实模型可重建复杂容器，更未证明来源语义保真。

F03 的整行损坏补充：父事实、对象、关系、逻辑组或陈述行若为 `null`、列表、字符串或数字，原来源引证修订器因读取不到 ID 而要求全量重建；现在逐行形状修订仅为坏行建立临时比较占位，恢复的实体仍须引用原文，范围外更改被拒。自动形状上下文在这种情况下升为 1.1 并列出必须同批恢复的无 ID 行；五类行的模拟首次输出均可在一轮形成未审核草稿，模型返回 `information_needed` 时仍可查询失败候选并走人工修订。17 个无 ID 行超过单轮原子补丁容量，在模型调用前返回 `unsupported`，不虚构安全的分批方案。不含坏行的形状上下文继续 1.0，旧记录不重写。相邻回归 `phase114-malformed-entity-row-adjacent.xml` 为 **176 passed**。冻结 TOTP、DPoP 首次响应零调用回放写入 `frozen-replay-{totp,dpop}-phase114/`，比较记录为 `frozen-comparison-phase114.json`：两份首次结构仍均不通过、未映射陈述分别为 12／1，原文及首次响应哈希与旧冻结记录一致；本轮没有对这两份首次响应执行自动模型修正。语义保真和真实模型表现仍未验，F03 保持“部分完成”。

F03 的章节项补充：`structured_v2_3` 单个必需章节值为 `null`、列表、字符串或数字，以及整个章节项缺失，原形状入口未授予该项路径；定向回归先以 5 项失败复现，再限定授权 `/sections/<章节名>` 并要求该章节自己的原文引证。模拟首次提取的坏章节和缺失章节均在一轮后形成未审核草稿，尝试修改健康章节被拒；`phase116-section-shape-adjacent.xml` 为 **147 passed**。冻结 TOTP／DPoP 的首次输出零调用重放保存于 `frozen-replay-{totp,dpop}-phase116/`，新旧对照为 `frozen-comparison-phase116.json`：两份首次结构仍为 **0/2**，未映射原文陈述分别为 **12／1**，本次没有对它们执行自动模型修正。不改变旧 1.0 上下文或历史记录，也不声称真实模型已重建章节内容；F03 仍为“部分完成”。

F03／L01 的实体来源与局部进展补充：对象、关系、原文陈述、逻辑组及事实仍有稳定 ID，但 `source` 缺失或为 `null`、列表、字符串、数字时，旧形状入口无法授权；先以缺失／`null` 的 10 项定向变异复现失败，再扩展到 25 项通过，现在每项仅能恢复自己的 `/source`，并须按实体提供原文引证。模拟对象和事实的首次提取在一轮修复后形成未审核草稿。另一个组合反例证实旧事务在修好来源形状、仍留有独立长度错误时会丢弃有效补丁；现在保留修正后的 `working_candidate`、剩余诊断和逐轮记录，不产生草稿，也不进行无用的第二轮调用。新增 schema 错误仍拒绝。形状、人工、失败候选和来源修正相邻回归 `phase118-shape-progress-adjacent.xml` 为 **208 passed**。冻结首次输出的零调用复核见 `frozen-replay-{totp,dpop}-phase118/` 与 `frozen-comparison-phase118.json`，结构仍为 **0/2**，未映射陈述 **12／1**；本次没有真实提供方修正或独立语义审核。F03 仍为部分完成；L01 的新增组合反例只完成模拟与离线验证，不扩大已有验收结论。

F10 的补丁合同与无进展反馈补充：先以形状补丁缺少编辑字段、上下文过期复现机器诊断缺失，再扩展覆盖顶层响应类型错误及决定与编辑不一致；这些失败现在保存版本 1.0 的补丁字段路径、编辑序号、约束及绑定说明。模拟首次提取的第一轮无效补丁将诊断传给第二轮，第二轮合法修正可形成未审核草稿；反复提交同一失败编辑时，2.3 形状／普通内容和 2.4 多文档内容路径保存 `sylph-tr.layer1-repair-no-progress-diagnostic/1.0`，绑定前后补丁哈希、上一轮错误与重复路径，然后终止自动修正。多文档回归的失败父夹具从现已可自动修复的 `structure: null` 调整为独立的长度错误，使该用例仍检验子版本反馈而不偷耗父版本预算。单元、运行时、对象表、失败候选和多文档相邻回归 `phase119-repair-feedback-adjacent.xml` 为 **272 passed**。冻结首次输出零调用复核见 `frozen-replay-{totp,dpop}-phase119/` 与 `frozen-comparison-phase119.json`：首次结构仍为 **0/2**、未映射陈述 **12／1**。其他提供方异常和真实模型修正效果未统一验证，F10 仍为部分完成。

后续定向核对表明，2.3 实际自动修正入口允许严格减少错误的补丁先保存为 `working_candidate`，第二轮只处理剩余诊断；该路径不是失败。对于明确要求一次形成完整候选的受限补丁入口，补丁仍有剩余结构错误时，现在拒绝提交并返回 `sylph-tr.layer1-repair-outcome-diagnostic/1.0`，绑定父候选、补丁、拟议候选哈希及剩余／新增错误路径。定向单元与模拟运行回归和相邻测试为 **91 passed**；未据此把冻结首次输出或语义审核标记为成功。

同版结果诊断现覆盖经确认来源错误上的无效同值补丁，记录唯一编辑的索引、字段路径、原值、尝试值、预期类型和 `repair.no_change` 约束；多编辑结果不虚构单一出错编辑。来源子版本对象表失败后，从父候选重复提交相同操作可读回同一 `working_candidate`，不重新调用模型。2.3 来源修正、修复边界、运行入口及多文档来源修订四组相邻回归 **140 passed**；F05／F10 的其他中断与错误路径仍按上表保持部分完成。

F03 新反例：合法 JSON 将任一章节 `question` 设为 `null`、数组、对象或数字，旧检查器会把 schema 的列表型 `expected_kind` 用作字典键，抛 `TypeError`，无法给首次候选形成正常诊断。现在只有字符串类型的字段描述才参与引用类型查找；四类坏值均定位到该章节的 `question`，模拟运行确认先保存 `extraction-0` 原始响应，再用受限章节补丁形成未审核草稿。形状修正、修复边界、运行入口、失败候选四组相邻回归见 `artifacts/layer1-backend-audit-20260925/phase120-malformed-question-adjacent.xml`，**215 passed**。修复后探索性单字段变异扫描了同一有效夹具的 872 个叶值，各替换为四类坏值，共 3488 次检查，未见未捕获异常；来源与夹具哈希、范围和结果见 `artifacts/layer1-backend-audit-20260925/phase120-malformed-leaf-scan.json`。此扫描不证明所有多字段组合或真实模型输出安全，F03 仍保持部分完成。

F03／F16 的 2.4 多文档诊断补充：此前候选字段 schema 错误虽然保留在 `schema_violations`，但常规诊断为空、路径只有 `$`；首次运行又先调用编译器，保存失败记录时进一步压成一条根路径错误。现在检查器把 schema 位置映射为具体字段路径，安全地附上已有文档内来源片段，保持 `repairable: false`；首次失败保存和已落盘原始响应后的无模型恢复使用同一结果。章节 `question` 的四种非字符串值和事实字段坏值有定向单元反例，模拟来源子版本运行验证失败候选 GET 可查、首次响应不覆盖、父操作重试不重复模型调用。多文档内容修正、编译诊断、来源修订和对象表相邻回归见 `artifacts/layer1-backend-audit-20260925/phase121-multidocument-schema-diagnostics.xml`，**75 passed**。修复后的探索性单字段扫描覆盖 2.4 有效夹具 936 个叶值、3744 次变异，未见未捕获异常，结果在 `artifacts/layer1-backend-audit-20260925/phase121-multidocument-malformed-leaf-scan.json`。这只改善失败定位，2.4 非引用形状自动修正及真实来源语义审核仍未完成。

F10／F16 的晚到来源编译失败补充：2.3 补丁若通过结构检查、却在完整来源编译时失败，旧路径只保存泛化的 `layer1.repair.transaction` 文本，`repair_diagnostic` 为空。现在沿用 `sylph-tr.layer1-repair-outcome-diagnostic/1.0` 保存失败阶段、编译器错误、父候选／补丁／拟议候选哈希；编译器未指出编辑路径时，编辑序号和路径保持未知，不把失败错归给唯一编辑。编译器位置不在已授权路径内时，首轮失败记录保存后即终止自动修正，重读记录也不会补发第二次模型调用；指向已授权字段的编译器路径仍允许局部续修。最终相邻回归见 `artifacts/layer1-backend-audit-20260925/phase122-source-validation-adjacent.xml`，**159 passed**。首次 JSON 报错现在称“无效 JSON 对象”；旧响应与旧失败记录不改写。上述改动只处理失败反馈和预算，不产生来源语义通过结论。

当前代码对已保存真实响应的零调用复核见 `artifacts/layer1-backend-audit-20260925/phase122-current-frozen-gates.json`。TOTP 首次候选除两处密钥引用类型错误外，还有 `/structure/logic_groups/0/alternatives/1/text` 的 `source.logic_alternative_not_cited`，因此当前修正预检不会再让模型仅为两处密钥 ID 发起局部修正调用。旧真实补丁的直接拒绝原因是这条逻辑备选文本的来源编译错误，**不能据此证明主机识别了把时间参数改指向 HOTP 的语义错误**。DPoP 首次响应末尾恰好多一个右花括号；机械格式及 `logic_groups` 归位探测可构成 schema 合法的衍生候选，但它仍有 18 条 `coverage.mapped_without_fact` 冲突，未被自动接受为草稿。这是零调用离线诊断，不是新一轮真实模型成功率；最新真实运行的首次及修复后结构通过仍为 **0/2**，独立来源审核和安全验证均未完成。F03／F09／F10／F16 继续保持部分完成。

冻结**真实响应**的运行入口零调用回放进一步见 `artifacts/layer1-backend-audit-20260925/phase123-totp-real-response-replay/report.json` 和 `phase123-dpop-real-response-replay/report.json`；正式回归为 `tests/integration/test_layer1_saved_live_replay.py`，结果见 `phase123-saved-live-replay-tests.xml`，**2 passed**。两例均按保存的对象表、对象表补丁和首次提取响应回放，模型入口由原始响应替身提供，没有新提供方调用。TOTP 当前入口在来源编译诊断处停止，形成可查失败候选，不生成内容修正尝试或草稿；该回放总共使用三份保存的阶段响应。DPoP 当前入口保留不可解析的首次响应，生成格式／形状探测；采用机械形状探测后形成 `working_candidate`，原始失败不改写，仍有 18 条覆盖冲突且无草稿。先前的 `dpop-coverage-review-phase90.json` 所绑来源、衍生候选和检查结果哈希与本次回放一致，可以继续作为待独立审核材料。回放验证的是现有后端入口与历史记录的机械行为，不是新的真实模型结构通过或语义保真结论。

F17／F10 的错误类型引用预检补充：若错误引用指向的**已声明、错误类型对象**与该事实共享原文引证，而没有任何已声明的正确类型对象共享该事实引证，仅凭类型清单不足以授权模型选一个替代 ID。现在该字段保留 `reference.kind` 诊断，附 `source_support` 中的对象 ID、共享引证与空的同片段候选集，设为 `information_needed` 且不授予 `cell_paths`。有同片段正确类型对象的对照仍可受限修正；经确认的来源矛盾另走审核授权，不受这条机械预检冒充语义结论。定向反例先失败后通过；来源修正、边界、真实响应回放、失败候选和对象表相邻回归见 `artifacts/layer1-backend-audit-20260925/phase124-source-local-reference-preflight.xml`，**182 passed**。冻结真实 TOTP 的零调用新旧诊断对照见 `phase124-source-local-reference-replay.json`：两处原本可自动改写的 key 引用现标为待补信息，旧原始响应及旧尝试记录不覆盖。它只避免无依据地替换 ID，**不能判定 X／T0 的最终事实类型，也不能签发语义保真**；跨片段指代即使合法，仍可能需要人工复核。最新真实模型结构通过率未重新测量，仍以此前 **0/2** 记录为准。

旧真实运行记录兼容性另以原运行目录的副本验证，未修改原件：当前代码可读取 TOTP、DPoP 的失败工作候选与不可覆盖的首次响应，不触发模型调用或产生草稿。正式回归见 `tests/integration/test_layer1_saved_live_replay.py` 与 `artifacts/layer1-backend-audit-20260925/phase124-live-history-compatibility.xml`，**4 passed**（含两份历史读取及两份重新回放）。历史诊断仍按原记录展示；当前检查器给同一原文／候选的新修正上下文会有不同诊断哈希，旧补丁不直接迁移。

TOTP 冻结真实候选的**分析者人工修订提案**见 `artifacts/layer1-backend-audit-20260925/phase125-totp-analyst-proposal/`，可由 `tools/evaluation/prepare_totp_provisioning_revision.py` 重建。原候选把 X 和 T0 两个数据对象写为 key 事实；提案依据 `source_0005` 的配置阶段传达说明，用两条按 prover／verifier 分别持有 X、T0 的 knowledge 事实替换，并将原陈述改连新事实。另按 `source_0001` 修正逻辑备选文本为引文中的实际短语，保留 OR 组合。六个改变实体各有来源引证；当前 schema、结构一致性与来源编译通过，但仍有 **10 条未映射原文陈述**，没有独立语义审核。定向单元和真实响应模拟入口回归见 `artifacts/layer1-backend-audit-20260925/phase125-totp-analyst-manual-flow.xml`，**7 passed**；人工修订、失败候选相邻回归见 `phase125-analyst-revision-adjacent.xml`，**43 passed**。运行时证据见 `phase125-totp-manual-runtime/`：旧首次响应不覆盖，人工子版本可形成结构草稿，来源筛查采用明确的**模拟报告**，子版本仍非已审核输入。该结果不得计入首次提取、模型自动修复成功或真实模型结构通过率；F02／F09／F16 仍为部分完成。

F03／L02 的 2.4 非引用形状修正补充：原来多文档候选的 `sections: null`、`structure: null` 等 schema 失败只有字段诊断和人工入口；现新增独立版本化的文档绑定形状上下文、补丁与回执，并接入原有首次响应落盘、共享两轮预算、修复尝试及筛查恢复路径。补丁只能替换 schema 确诊的损坏容器，每个改变实体需引用当前来源清单的片段；不可安全枚举实体的多个核心容器须同批恢复。修正后重新执行 2.4 schema、文档来源编译、跨模块检查和 4.0 来源筛查；未通过者仍是工作候选。定向单元覆盖两个根容器、章节、对象来源、事实字段与事实坏行，以及过期来源和越界／无引证补丁；模拟运行覆盖 `sections: null`、形状后再修错引用的两轮顺序及写入中断后的无重复模型调用续接。该改动**只有模拟提供方与离线验收**，尚无真实模型成功修正、更广损坏容器组合或独立来源语义审核，F03／L02 保持部分完成。相关回归位置为 `tests/unit/test_layer1_multidocument_shape_repair.py`、`tests/integration/test_layer1_multi_source_revision_runtime.py`；冻结 TOTP／DPoP 的既有真实指标不变。

同一形状入口与对象表联用的反例也已补测：对象表开启时首次候选 `structure: null` 或 `structure.objects: null`，先前对象表比对会在 schema 检查前产生根级异常；现在只有对象列表本身可检查时才比较注册表，否则保留精确的 `/structure` 或 `/structure/objects` schema 诊断，并在形状修正后重新执行注册表约束。两个模拟运行均形成待审核草稿；已声明但与注册表不同的对象列表继续被拒。形状补丁沿用 2.3 同级的 12000 输出令牌请求上限，仍受原两轮修正和总调用预算限制。上述回归不证明真实模型有能力重建大容器，也不改变语义审核结论。

本轮组合回归 `artifacts/layer1-backend-audit-20260925/phase126-multidocument-shape-registry-final.xml` 为 **40 passed**；最终代码状态的形状、两轮运行与对象表定向回归分别见 `phase126-multidocument-shape-current.xml`（**10 passed**）和 `phase126-multidocument-registry-shape-current.xml`（**2 passed**）。旧真实运行读取及冻结响应回放见 `phase126-frozen-history-current.xml`（**5 passed**），没有调用模型，也没有改写原始响应。2.4 新形状入口尚未针对真实模型执行有预算的 A/B 验收，F03／L02 继续为部分完成。

F03 的 2.4 章节问题字段补充：`sections.<module>.question` 为 `null`、列表、对象、数字或缺失时，原多文档检查器只有只读 schema 诊断；现在只在章节已有可用来源引证且该字段确诊为类型错误／缺失时授权叶级修正，使用独立的 1.1 形状上下文、补丁及回执。补丁不得改健康字段，恢复值须为非空且不超过 3000 字符的字符串，并逐章节引用当前来源清单。无可用引证、已是字符串但超长、旧来源版本或清空文本均不获该自动权限。定向单元与模拟运行分别位于 `tests/unit/test_layer1_multidocument_shape_repair.py`、`tests/unit/test_layer1_multidocument_content_repair.py` 和 `tests/integration/test_layer1_multi_source_revision_runtime.py`；尚无真实模型修正效果或独立语义审核，F03 保持部分完成。

2.4 问题字段的失败反馈也经过模拟两轮验收：第一轮把坏字段补为空字符串时，主机保存版本化机器诊断（编辑索引、字段路径、原值、尝试值和非空约束），不改变首次候选；第二轮拿到前轮诊断后才修复。相邻多文档回归 `artifacts/layer1-backend-audit-20260925/phase127-multidocument-question-final.xml` 为 **90 passed**，新增两轮反馈用例在最终源码下的定向回归 `phase127-question-feedback-current.xml` 为 **5 passed**；冻结历史读取及回放 `phase127-frozen-history-current.xml` 为 **5 passed**。这些均为本地或模拟提供方检查，没有新增真实 TOTP／DPoP 调用，也没有语义保真标签；F03／F10／L02 继续为部分完成。

F17／L02 的 2.4 引用修正预检补充：此前多文档错类型引用只要路径可定位就授权模型选另一个 ID，即使同文档同引证片段没有正确类型候选，或候选中根本没有所需类型。现在后一类直接记为 `information_needed`；前一类只在错误类型的已声明对象与事实共享文档内片段、且同片段无正确类型对象时保守地暂停自动引用替换，保存对象 ID、文档、共享片段与空候选集。已有同片段正确类型对象的正例保持可修；合法跨片段引用并未被断言为错误，经来源审核后仍可人工修订。定向单元和模拟运行反例见 `tests/unit/test_layer1_multidocument_content_repair.py` 与 `tests/integration/test_layer1_multi_source_revision_runtime.py`；模拟运行只发起首次提取调用，保存失败候选且不消耗内容修复额度。该预检不能判定引用最终语义，也不签发来源审核通过。

本轮最终源码的多文档相邻回归 `artifacts/layer1-backend-audit-20260925/phase128-multidocument-source-preflight-adjacent.xml` 为 **94 passed**；旧真实记录读取与冻结响应回放 `phase128-frozen-history-current.xml` 为 **5 passed**，零模型调用。F17 的该 2.4 子路径完成离线验证，不扩大到所有 2.4 引用语义；F06、F10、L02 及真实模型效果仍按本表保持未完成范围。

F17 的调用方返回原因现与 2.4 预检一致：没有合法自动引用修正动作、诊断为 `information_needed` 时，`extraction-0` 仍保存原始 `layer1.consistency` 错误和完整响应，但运行入口返回 `layer1.multidocument_repair.information_needed` 及具体字段路径；不会产生 `extraction-1` 或修正模型调用。修正中途若新候选只剩此类无授权诊断，同样返回该原因；已保存修正结果的重复请求可安全回到既有工作候选。首轮无授权反例先失败后通过；多文档内容、形状、运行入口及冻结历史读取的相邻回归见 `artifacts/layer1-backend-audit-20260925/phase129-information-needed-current.xml`，**94 passed**。之后另增“首轮形状补丁成功、第二轮引用无依据”的运行入口反例，定向 **1 passed**，核对没有额外模型调用、没有第二轮补丁，重复请求只返回原工作候选。这是错误分类和调用边界的验证，不改变真实 TOTP／DPoP **0/2** 结构通过或独立语义审核状态。

F17 再补充无自动权限且无需新增来源的情形：2.4 陈述映射到空事实列表时，检查器保留 `coverage.mapped_without_fact`，运行入口现在在首次响应落盘后返回 `layer1.multidocument_repair.unsupported`，明确表示**当前自动补丁不支持**该修改；不请求无权限的修正模型，也不宣称协议本身不可建模。原始 `layer1.consistency` 留在 `extraction-0`，工作候选及人工修订入口保持可用。反例先失败后通过；多文档内容、形状、运行入口及冻结历史读取的相邻回归 `artifacts/layer1-backend-audit-20260925/phase130-multidocument-no-automatic-action.xml` 为 **96 passed**。另增加“形状补丁后只剩无权限覆盖错误”的定向用例，与来源不足分支一起 **2 passed**；两类都不会消耗第二轮调用。尚未对所有不可自动修复诊断和真实 2.4 模型响应作全覆盖验收。

F03 的双字段损坏补测：在 2.4 有效夹具上组合 15 个代表性字段路径，排除祖先与后代互相遮蔽的组合后，86 组均返回可查询的 schema 诊断，没有未捕获异常；其中 72 组可构建绑定来源和父候选的受限形状上下文。另以正式单元反例验证章节 `question` 与对象 `source` 同时损坏时，可用一份分别给出来源引证的 1.1 补丁恢复，父候选保持原样，结果仍非语义审核通过。形状与内容单元回归 `artifacts/layer1-backend-audit-20260925/phase131-multifield-shape-diagnostics.xml` 为 **33 passed**。该矩阵仅覆盖所选双字段及上下文构造，不能证明所有多字段模型输出或真实提供方修正效果，F03 仍为部分完成。

TOTP 分析者修订提案的针对性原文交叉核对见 `artifacts/layer1-backend-audit-20260925/phase132-totp-source-sufficiency-review.json`，绑定冻结原文、片段目录及候选哈希。10 条未映射陈述已逐条分类：文档范围与解释性理由不应硬造事实；“同一时间步产生相同 OTP”和验证端不知道生成时刻是核心待表达内容；接收时刻使用的是可选措辞，延迟与窗口陈述影响时间窗口建模。另标出 `fact_local_check_transmission_delay` 的 `on_success=accept` 需语义复核：所引片段只支持设置延迟策略及比较过去时刻，未直接说明该局部检查成功即可接受整个 OTP。报告的字段路径、10 条陈述、引证及三个哈希均已按冻结文件核对。该报告不是完整候选审核或独立审批，仍不能签发“正确第一层输入”；F09 与真实 TOTP 的语义充分性保持未完成。

F16 的 2.4 来源编译路径补充：`validate_structure` 的编译器诊断以 `/logic_groups/...`、`/objects/...` 等**结构内部**路径返回，旧多文档检查器和首次提取记录直接展示它，后续非局部路径则压成 `$`。现在检查器、首次失败保存和已落盘原始响应后的无模型恢复统一展示完整候选路径 `/structure/...`，并用可选 `compiler_path` 保留原相对路径；直接调用编译器的原诊断合同不变。重复逻辑陈述引用和对象来源权限的单元反例先失败后通过，运行入口分别验证正常失败与首次尝试写入中断后的同路径恢复、原始响应保留及零重复模型调用；跨文档引证原本已有完整路径，仍保持不变。多文档编译、内容／形状修正、运行入口及冻结历史读取的最终相邻回归 `artifacts/layer1-backend-audit-20260925/phase134-multidocument-compiler-runtime-path.xml` 为 **108 passed**。该子路径已离线验证；其他编译错误的精细定位与真实语义修正未完成，F16 整项状态不变。

F05／F16／L02 的首次尝试恢复补充：2.4 原始响应已保存、`extraction-0` 写入中断时，旧恢复路径对可修的错引用只保存 `$` 一致性错误，丢失 `allowed.reference_paths`；正常路径则保存具体 `/structure/modules/.../fields/key` 和可修范围。故障注入反例先失败后通过；现在两条路径共用一致性预检，恢复记录保留相同字段级诊断、允许范围与非局部路径集合，不重发首次提取请求。多文档编译、内容／形状修正、运行入口及冻结历史读取的相邻回归 `artifacts/layer1-backend-audit-20260925/phase135-multidocument-consistency-recovery.xml` 为 **109 passed**；随后同一反例新增跨运行实例重启分支，定向 **2 passed**。恢复出诊断不等于已执行内容补丁：该父请求重试目前只返回工作候选，不自动发起新的修正调用；后续续修入口和完整故障矩阵仍须验收，F05／L02 保持部分完成。



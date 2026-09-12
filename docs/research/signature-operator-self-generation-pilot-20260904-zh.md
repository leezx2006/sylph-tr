# 签名认证协议自生成试点报告

## 最终验收入口

原始十二节要求的最新逐项结论见 `signature-goal-final-acceptance-20260904-zh.md`。
有限签名算子合成试点的功能、五正五负、主链、反例闭环及历史四组比较已验收；
仍不宣称任意协议合成、独立专家保真或陌生协议效果提升。
本轮修复引理 verified 与 incomplete 混合摘要可能误报成功的解析漏洞，最终相关回归 503 passed；
90 条保存证明重新判读结论不变。当前五例重生成计划一致，七份研究者签名重新核验。
下文为按阶段保留的历史记录，“下一步/尚未完成”应结合最终验收的逐项对应阅读。

## 最新进展：v4 自然语言客户端与攻击闭环实际跑通

一个固定自然语言需求经当前前端 SylphApi、本地同源代理和 gpt-5.6-sol/low 提取 Goal，
再由 v4 主机搜索生成协议。原始两项 Tamarin 证明通过，仍等待保真；研究者审核签名经
同一客户端提交后重新证明，返回 succeeded。一次模型调用 16183 tokens、137.387398 秒，
实际 Goal 与提交前记录一致；不是浏览器点击测试或自然语言 refinement。

另一个独立状态复用探针实际触发认证攻击→保守切片→候选排除→线性状态重新搜索→证明通过；
目标引理不变。随后有限结构审核和重新证明通过。切片 15 个动作、rollback=null，
不宣称唯一根因或已经证明的局部轨迹保持修复。

两项共 35 次新 Tamarin 调用：20 Seal、5 良构、10 引理（9 verified、1 预期 falsified），
无缓存、超时或工具错误。130 份冻结文件在验证结束时哈希一致。前端构建、四项现有
渲染/代理测试及 47 项相关集成回归通过。临时服务已关闭，代理恢复原 8788。
证据：`artifacts/signature-v4-client-cegis-20260904/README.md`、`VERIFICATION.json`。
下一项为原始十二节的最终逐条证据核对，不因本轮两个样本成功而宣布整个目标完成。

## 前阶段：v4 具体原子契约已接入主链

新增原子接口模块，以实际操作端口表达类型、角色、引用域及状态模式；新 Goal 搜索和
canonical 来源复核都执行接口检查，随后完整编译器继续检查来源/作用域/生命周期/事件条件。
静态接口通过不产生执行或安全权限。RAG 使用同一 v4 契约；v1/v2/v3 摘要未改动。

五个既有 Goal 在当前主链真实机器两端点 5/5，原始严格 0/5；研究者有限结构审查、
绑定签名及真实重证明后严格 5/5。共 88 次新 Tamarin 调用：58 Seal、10 良构、20 引理，
均无缓存命中、超时或工具错误，所有目标引理 verified。LLM 调用 0，CEGIS 激活 0。
120 份冻结源码/配置哈希一致，五份审核签名重新核验，原始和审核后模型哈希一致。
不是自然语言 refinement、独立专家审查或陌生协议能力实验。

最终相关回归 389 passed（28.39 秒），集成回归 86 passed（88.82 秒）；两批有交集。

详见 `artifacts/signature-atomic-contract-v4-20260904/README.md`、`FROZEN.json`、`VERIFICATION.json`。
下节及既有十二节审计中的 v3 契约缺口属于这一变更前的快照。最新自然语言客户端与反例
回归、任务覆盖核查及最终验收仍待推进，整个目标未完成。

## 前阶段：目标审计与搜索成本修正

已按原始十二节目标建立 `signature-goal-requirements-audit-20260904.md`。目标仍未完成：
原子 catalog 的部分类型/所有权声明过于概括，create_state 描述未区分线性与持久模式；
最新组合版本的自然语言客户端真实闭环也尚未重跑。不能以已有测试和历史证明替代最终验收。

RAG 已显式采用现有 v3 可执行契约，保留旧契约及历史 provenance 哈希。
公开搜索成本现在累计所有实际知识搜索和状态搜索，包括被阻断候选及预算耗尽前的工作；
完整候选数与前沿生成节点数分开记录，并标明单位。本轮成本测试先复现漏计再修正。

当前相关回归 370 passed（27.54 秒），API/切片/修复等集成回归 86 passed（86.34 秒），
专项 48 passed（7.13 秒）；这些批次存在交集，不合计为独立测试数。
本轮没有新增 LLM/Tamarin 调用。历史 state-mainline 清单中 174 份文件重新计算哈希全部一致，
旧实验未覆盖；旧版本生成率和成本不能不加说明地代表修改后的版本。
本轮证据目录：`artifacts/signature-objective-audit-20260904`。

## 前阶段：规则级状态搜索已接入签名 canonical 主链

新增 rule_state_search：在已选知识/消息动作之后进行有界状态搜索。按实际角色切换与
发送边界结束规则作用域，枚举最小存活字段或保留全部当前局部字段两种携带方式。
搜索状态包括局部知识及来源、网络包、活动/已消费状态；create/load/consume 均显式记录。
原 lowering 中的 save_continuation 和 pending_state 自动插入逻辑已移除；现在仅将
选中 state_plan 的分块与状态动作映射到 IR。候选 ID 同时绑定知识见证、状态策略和状态计划哈希。

pre-challenge pending 状态不一定已有新鲜 session_id。session_ref=null 明确表示
用保存字段元组绑定状态，不声称新鲜性或唯一性。其安全效果仍须 Tamarin 判定。
独立实现的 signature_state_review 不导入搜索器/前沿/状态机，按规则边界重放来源与
状态消费，并核对 IR 中状态操作的位置；重新计算哈希也不能掩盖六类计划篡改。

本轮真实结果：5 个既有正向 Goal 经 canonical API 机器两端点 5/5，原始严格 0/5；
另行研究者有限结构审核、签名及完整重验证后 5/5。单独的持久状态探针第一轮认证
falsified，排除候选后线性状态第二轮 verified；再审核、重验证后有限严格 1/1。
探针两份 Tamarin 源码仅对应状态事实的两个持久标记发生变化，引理块完全相同。
这仍属于候选排除后重搜索，不是已经证明的局部轨迹保持修复；15 个动作的切片只称
保守相关范围，rollback=null，没有伪造精确回滚前态或唯一根因。

13 次完整 pipeline，合计 109 次新 Tamarin 调用：70 Rule Seal、13 良构、26 引理。
25 个引理 verified，1 个预期攻击 falsified；无缓存命中、timeout、unknown、tool_error，
退出码均为 0。LLM 调用 0，常规组 CEGIS 激活 0，单独探针激活 1。
362 项签名/状态回归、86 项集成回归通过（两批有交集）。121 个事前冻结源码/配置/包装器
文件在运行后哈希一致，工具为 Tamarin 1.12.0 / Maude 3.2.1。

证据见 artifacts/signature-state-mainline-20260904/README.md、FROZEN.json、VERIFICATION.json。
本轮使用 Goal 专项研究者审核，不是独立专家或完整自然语言 refinement；不作陌生协议
成功率和 CEGIS 增益统计。本实现为“先知识/消息、再单 continuation 状态”的分层有限
搜索，不是任意并发状态拓扑搜索。此前两个阶段的“尚未接入”是历史状态，不代表本轮。
全部原始十二节的最终验收仍需逐项完成；不能仅据本轮测试把整个任务标记为完成。

## 最新进展：通用搜索器加入有界会话状态动作，主链尚未切换

`knowledge_state_memory.py` 与 `search_knowledge_transfers` 新增可选的声明式状态槽，
包括 owner、session_ref、fields、persistent，以及需要完成的消费义务。
create_state/load_state/consume_state 作为显式搜索后继，活动、已创建、已读和已消费
状态进入分支与去重键。发送边界可明确丢弃指定局部值；只有先存储再加载/消费，
才能从状态恢复这些值，并生成 loaded_from_state 来源。不是事后给日志补状态标签。

反事实单元任务：有线性存储时找到 create→transfer→consume；移除存储后同一任务
不可达；持久存储可以 load，但不能满足线性消费义务。任务是抽象规划输入，
不是安全协议或 Tamarin 模型。每个槽最多创建一次、非消费读取一次；会话引用限本地
所有的 SessionId/Nonce/Challenge。这些都是当前显式有限边界，不是任意并发会话语义。

新增 26 项状态测试；首批 15 项先失败后通过，边界扩展再发现并修复缺失来源错误。
180 项专项/相关回归、75 项集成回归通过（不宣称两批无交集）。见
artifacts/signature-state-search-20260904/README.md 和 WITNESSES.json。

**仍未完成且不能替代原目标：**签名 Goal 路径尚未提供这些状态槽/作用域参数；其
lowering 仍自动插入 continuation 状态。本轮没有声称签名协议状态结构已全部来自搜索，
没有新增 LLM 实验或真实协议 Tamarin 实验，也没有把以前的 5/5 归于这项新能力。
下一步需要从 Goal 的角色/字段域枚举状态候选，将真实 IR 规则边界与前沿同步，
使 lowering 消费并核对显式状态动作；独立审查器也必须重放状态动作后才可签发证据。

## 最新进展：搜索分支的类型化知识与独立来源重放

Goal 路径已在搜索前沿中区分可用数据、验签证据和认证事件，并维护角色局部来源。
私钥归属、算子名义类型、输入可用性及网络字段类型在探索前或扩展时检查；
不能把 Verified/Running/Commit 当作网络数据。来源记录随分支复制，不是完成后追加的摘要。

独立审查器现在根据冻结 Goal、环境声明和逐条动作重建来源、类型、所有者、
验签证据与事件集合，不调用生成器的 frontier 实现。7 类伪造先复现为未拒绝，修复后拒绝；
另覆盖布尔值替换数字动作索引，以及 8 种策略/构造/公钥模式组合。
154 项专项相关回归、75 项集成回归通过（不宣称两批完全无交集）。

本轮通过隔离的 canonical API 重跑原有 5 个 Goal：机器两端点 5/5，原始严格端点 0/5。
随后采用含知识见证重放的 Goal 专项研究者审核、签名及完整重验证，有限严格端点 5/5。
这是研究者有限结构审查，不是独立专家认证、自然语言 refinement 或陌生协议盲测。
本轮不使用 method-independent common review 作为评分；不要直接与其历史分数比较。
共 88 次新 Tamarin 调用（58 Rule Seal、10 良构、20 引理），无缓存命中或非零退出码，
全部引理 verified，无 timeout/unknown/tool_error。LLM 调用及 CEGIS 激活均为 0。

证据见 artifacts/signature-typed-frontier-20260904/README.md、VERIFICATION.json。
115 项源码快照是在 canonical 运行后采集，不冒称预注册冻结；后续核对无变化。
仍未完成原始第四节的完整状态要求：线性会话状态主要由 lowering 构造，尚未作为
create/load/consume 的显式搜索前沿参与分支；本轮的类型是名义类型，不是完整依赖类型
或 Python→Lean/Tamarin refinement。全部原始要求的最终逐项验收仍未完成，目标继续保持开放。

## 最新原始要求审计：认证事件从隐式追加改为显式搜索

发现并补齐原始任务第一节的一处实质缺口：Running/Commit 此前由 lowering 固定追加，
现成为带签名/验签证据和冻结参数前提的独立搜索动作。interleaved 策略能产生跨消息边界
的不同事件位置；默认 eager_closure 仍是尽早执行启发式。独立见证审查新增相应重放规则。

真实验证：5 个已有正向任务经 canonical API 均通过机器两端点，研究者结构审查及
重验证后 5/5 有限严格通过。额外调度诊断请求因外部候选排除参数被 API 拒绝，保留
HTTP 400 结果；不得表述为 6/6 canonical 成功。该诊断另通过独立 pipeline 验证：
可执行但认证被攻击推翻；依据绑定切片排除该候选后，新候选及重验证通过。
这属于重搜索，不是局部语义保持定理，也不证明默认搜索或 CEGIS 的效果提升。

合计 110 次 Tamarin 检查（71 Seal、13 良构、26 引理），无超时/unknown/tool_error；
LLM 调用 0。128 项专项相关测试、90 项集成测试通过（两批有交集）。证据见
artifacts/signature-event-search-20260904/README.md 和 VERIFICATION.json。

原始第四节仍部分未满足：规划前沿为单调局部知识与动作/消息义务，完整类型、来源和
线性状态主要在 lowering/IR 阶段检查；不能以事后摘要代替完整类型化搜索状态。
仍需继续整合前沿状态、审计算子端口覆盖，并按全部原始条款完成最终验收。

## 最新自然语言客户端闭环：一次失败定位与一次修复后通过

通过实际前端 SylphApi 客户端、同源代理和独立 canonical 后端，运行自然语言输入，
调用 gpt-5.6-sol / low 提取 Goal，主机搜索两消息签名认证，再运行真实 Tamarin。
首轮机器证明通过，但审核回传因 live job 的旧环境遮蔽 payload 而失败；该结果保留为 rejected。
修复冗余包装对象赋值，并保留审核前后的检索/搜索来源；新增回归先红后绿。
第二轮独立真实模型调用完成后，研究者结构审核签名经同一前端客户端回传，三端点通过。

第二轮 14 次 Tamarin 调用（8 Seal、2 良构、4 证明），原模型与重验证模型哈希一致，
无证明超时/unknown/tool_error，反例修复激活为 0。模型一次调用、16,174 token；
底层四条连接重连提示单列，不算四个模型调用。相关回归 59 项通过，另批审计回归 29 项
通过（有交集），前端现有渲染/代理检查 4 项通过。

本轮终态后另修复检索审计将 False 与 0 混同的问题，并以规范 JSON 哈希重新审计实际载荷。
实验执行时 123 个冻结文件哈希一致；后续审计代码变化不回写历史冻结清单。
细节见 artifacts/signature-web-e2e-20260904 和 artifacts/signature-web-e2e-r2-20260904。

边界：仅一个开发者编写需求的前端客户端/代理集成样本，不是浏览器点击测试、盲测或
陌生协议成功率实验。三端点中的保真证据为研究者有限结构审核，不是独立专家认证，
也不证明自然语言 refinement。不得将不同版本的两轮运行合并为方法成功率。
整体目标仍需按原始任务逐项验收；本段不宣告项目整体完成。

## 最新结构隔离对照：四个预声明有序消息类

新增可执行拓扑指纹与原子检索载荷审计，先 18 项 RED 后通过 28 项专项测试；相关回归 93 项通过。
指纹忽略角色/字段改名，保守地按有序消息方向分组；不是协议语义等价判断，也不适用于任意并发偏序图。
审计对实际检索载荷逐项与主机封闭原子资料重建结果比较，重新计算哈希也无法掩盖额外模板字段。

在生成前冻结四个拓扑类、115 项源码/配置哈希与 180 秒验证预算，随后通过 canonical API
完成 1/2/3/4 消息四类对照。四类均匹配预声明结构，实际载荷不包含完整协议；机器两端点 4/4，
原始严格端点 0/4。另行研究者结构审查、签名绑定与完整重验证后，有限严格端点 4/4。
共 68 次真实 Tamarin 调用；LLM 调用 0、反例修复激活 0、超时 0。

第一类明确要求非注入认证，其余为注入认证，因此不能当成同安全强度的比较。
本对照在每类都排除所有完整结构，不是“其余折训练后测留出折”的传统交叉验证，
也不是陌生协议或 LLM 提升实验。保留这些边界，才能如实支撑原始要求中的“目标完整结构不在检索里”。
详见 `artifacts/signature-structure-holdout-20260904/README.md`。
下一项仍是当前版本自然语言/LLM/Web 全链运行证据及逐项总体验收；整体目标未完成。

## 最新隔离修复：签名主链只读取原子语义资料

结构留出前检查发现：签名分支仍构建旧协议族/复合算子检索，并附于模型调用上下文。
这不直接证明旧输出使用了答案，但不能支撑严格信息隔离。现由主机强制该分支使用
`atomic_only` 检索：设计、动作与两个修复入口均不调用完整协议族或复合算子加载器，
并记录 `rag_isolation.retrieval_scope`。关闭文本 RAG 不能改变这个安全边界；兼容分支保留原检索。

八项先失败测试覆盖禁止数据源访问、类型检查及四种 canonical 入口组合；完整相关回归
77 项通过。实际查询对照为旧范围 3 条协议族资料/8 个复合算子，新范围均为 0，保留 17 个原子算子。
本轮没有新增 LLM/Tamarin 调用，不增加成功率样本；完整结果见
`artifacts/signature-atomic-retrieval-isolation-20260904/README.md`。

这是结构留出实验的数据隔离前提，不是已完成的 leave-one-structure-out 实验。
仍需预先冻结结构类别和评价预算，并检查候选结构与全部允许检索资料的重合情况。

## 最新反模板检查：物理移除完整 composer 后仍可合成与验证

隔离删除完整模板函数时发现包初始化仍强制导入它。已将这一项兼容导出改为按需解析；
搜索逻辑与安全判定不变，正常工作区仍保留旧基线。真实失败先由测试复现，再完成修复。

新测试在独立源码副本中删除函数体，并启动隔离 Python 进程，确认所有项目模块仅来自该副本。
12 个结构案例覆盖原五任务、改名并新增上下文的五个变体，以及 1 消息和 4 消息边界；
重复搜索一致、需求不改写、字段覆盖及编译检查通过。相关回归 93 项通过。

在保留的无模板源码快照中，另行执行五任务的 canonical 验证链：两项机器端点 5/5，
共 44 次真实 Tamarin 调用。未提交新的保真证据，所以严格三端点仍是 0/5，而非 5/5。
详见 `artifacts/signature-template-absence-20260904/README.md` 与 `VERIFICATION.json`。

这补强了下节所列的“物理移除完整模板”证据；并不证明消除了全部隐含协议先验，
严格 leave-one-structure-out、完整自然语言/Web 运行证据和总体验收仍待完成。

## 最新进展：候选绑定的攻击切片已接入 canonical CEGIS

新增 `build_operator_attack_slice`，将重新编译的模型、Typed IR、完整动作来源、冻结目标性质、
真实输出分类与重新提取的攻击绑定后，才允许生成候选排除约束。只有 `falsified` 标签、
缺失输出或不一致 provenance 不再足以触发重新搜索。相关回归 134 项通过。

独立真实探针完成两轮验证：首轮可执行性成立、注入认证被攻击；第二轮把第 3 个转换的
第 0 个动作从重复读取状态改为一次性消费状态，两项机器证明成立。随后独立保存的研究者
结构审查与完整重验证得到有限三端点 1/1；原工作流仍保留 `awaiting_fidelity`，未覆盖原结果。
三阶段共 21 次 Tamarin 调用（12 次新规则 Seal、3 次整体检查、6 次引理验证），模型调用为零。

审计重新计算首候选及切片，与持久输出完全一致；验证签名、报告哈希、模型哈希与未改写
Property AST。切片覆盖全部 15 个动作，没有精确定位收益证据；反馈仍是候选排除，
不是已证明的泛化因果修复。没有真实前态快照时 rollback 明确为空。
详见 `artifacts/signature-bound-attack-slice-20260904/README.md` 和 `VERIFICATION.json`。

这补齐了下节所说的“候选来源绑定及 canonical 切片集成”，但不是完整 refinement。
完整模板物理移除条件下的合成、严格 leave-one-structure-out、完整自然语言/Web 链路证据
及原始需求逐项验收尚需补齐。不得把本探针与冻结的 20 项对照实验合并计算成功率。

## 最新工程修复：编译后性质的攻击图接口

四组冻结实验结束后，已修复旧攻击图接口漏读 id/formula_ast 的问题。
现从经过语法校验的公式提取真实事件名，并拒绝缺失/重复目标、畸形公式和格式混用绕过。
六项负例完成先失败后修复，相关回归 61 项及服务端回归 58 项通过。新一轮真实 Tamarin 检查重现可重放
候选的认证攻击，并确认既有修复候选两项机器证明通过；切片不再漏掉 Commit 规则。
详见 `artifacts/signature-compiled-property-fix-20260904/README.md`。
这尚不是完整的攻击来源绑定或 canonical CEGIS 切片集成，也未新增语义保真认证。
下文“接口四项 RED”是冻结实验关闭时的历史状态，不代表当前六项接口测试结果。

## 最新冻结复跑结果（与下文历史实验分开）

`artifacts/signature-four-arm-frozen-20260904/FINAL-RESULTS.md` 记录最新 20 项已终结实验。
本轮 A 的共同后置严格端点为 0/5，B/C/D 各为 5/5；A 19 次 gpt-5.6-sol/low 调用，
375,174 tokens。四项最终格式失败，一项语义动作拒绝，全部未进入 Tamarin。
C/D 对应模型完全相同，CEGIS 激活均为零，不能声称本组任务证明了反例修复的增量收益。
“严格”只涵盖研究者控制的有限 Goal 结构审查与两项机器证明，不是独立专家或完整 refinement。
生成与复核共计 264 次 Tamarin 调用，具体来源与成本在同目录 BCD-COST-AUDIT.json。
原始工作流缺少签名保真时仍记严格端点失败，后置评分单列，未用复核覆盖原始输出。
153 个冻结文件在最终汇总时哈希一致；工作区非干净 Git 基线。
四项攻击图接口回归仍为 RED，生产适配与 CEGIS 切片绑定尚待完成。
下面的表格和结论为早先实验记录，不得与本轮样本合并计算成功率。

## 结论

在本次 5 个正向任务的有限符号空间内，原子算子搜索在不接收声明消息拓扑的条件下，5/5 生成候选均通过结构保真审查、可执行性证明和认证性质证明。
这支持“有限算子空间中的拓扑合成”，不支持“能够生成任意签名协议”。

## A/B/C/D 结果

| 组 | 方法 | 暴露消息拓扑 | 模板专用 | 机器两端点 | 严格三端点 | 模型调用 | tokens | CEGIS 激活 |
|---|---|---:|---:|---:|---:|---:|---:|---:|
| A | gpt-5.6-sol direct canonical generation | 否 | 否 | 3/5 | 0/5 | 23 | 424767 | 0 |
| B | fixed signed-challenge vertical slice | 是 | 是 | 5/5 | 5/5 | 0 | 0 | 0 |
| C | typed atomic operator graph search | 否 | 否 | 5/5 | 5/5 | 0 | 0 | 0 |
| D | canonical atomic search plus Tamarin CEGIS | 否 | 否 | 5/5 | 5/5 | 0 | 0 | 0 |

## 结果解释

- A 组只接收自然语言。3/5 通过 Tamarin 两项机器端点，但没有可信外部自然语言保真签名，因此严格成功为 0/5；另外 2/5 在 Action Plan 或模型调用预算处失败。
- B 组为固定 vertical slice，5/5 严格通过，但接收完整消息拓扑且使用协议专用 composer，只能作为强模板基线。
- C 组删除全部声明消息边，只保留角色、值及来源、密钥、transcript、安全事件和性质，5/5 严格通过。生成拓扑分别来自 Request、freshness、signature response 和显式 confirmation 语义义务。
- D 组通过 canonical workflow 重跑 C 组并启用 Tamarin 条件化 CEGIS，5/5 严格通过，但首个候选全部证明成功，CEGIS 激活为 0。故本实验不能证明 CEGIS 提升成功率。

## 独立 CEGIS 功能探针

该探针不并入五任务成功率：记录 1 次真实 Tamarin 反例激活、2 轮独立验证，最终严格三端点 1/1。
首候选使用搜索器临时提出的 persistent challenge cache；Tamarin 给出重放导致的 injective-agreement 攻击。CEGIS 以保守候选排除约束重新搜索线性一次性状态，随后原可执行性、认证性质和结构保真审查全部通过。该结果证明闭环可运行，不证明它在五任务上提高成功率。

## 负向任务

独立的 5 个负向任务全部在 Tamarin 前失败关闭，包括 Commit 早于验签、injective agreement 无 freshness、字段无来源、缺少签名密钥，以及匿名语义冲突。

## 证据边界

- 语义保真是研究者控制的确定性结构审查，不是外部密码学专家对自然语言意图的独立评估。
- C/D 没有接收消息拓扑，但仍接收冻结的角色、值类型、密钥所有权、transcript 组成、事件和 Property AST；因此不是从纯自然语言发明全部协议语义。
- Tamarin 证明只覆盖固定 Dolev-Yao 抽象模型，不是计算安全、实现安全或标准合规认证。
- 本试点只覆盖单签名认证、fresh challenge、身份/上下文绑定、线性 pending state 和可选确认；不覆盖多签名、证书链、匿名凭证、阈值签名、复杂 key schedule 或并发群组协议。
- D 组五个主任务没有自然触发攻击；独立探针提供真实反例闭合证据，但不构成五任务上的实证增益。

## 可复现性

- Git 分支：`codex/paper-b-semantic-core`
- Git HEAD：`40542017b67da64916caa342f77213570c0f45e4`
- 工作区：dirty
- Tamarin：1.12.0；Maude：3.2.1。
- 所有源报告及其 SHA-256 记录在同目录 `COMPARISON.json`。

## 追加：仅高层需求输入的真实验证（2026-09-04）

前述 A/B/C/D 的 C/D 仍接收 transcript、事件及 Property AST。为减少输入答案泄露，新增独立 `signature_goal` 入口，并用同一 canonical API 完成五个需求级功能测试。它们不并入原 A/B/C/D，不构成 LLM 生成能力或统计增益实验。

输入配置：`configs/signature-goal-pilot-20260904.json`。每例只提供角色、外生业务数据及持有者、信任来源、需达成一致的字段、业务顺序、威胁模型与消息预算；没有完整消息序列、transcript、事件、状态或 Action Plan。

| 任务 | 生成消息数 | 展开的设计数 | Rule Seal | 可执行性 | 认证性质 | 严格三端点 |
|---|---:|---:|---|---|---|---|
| possession | 2 | 2 | 通过 | 证明通过 | 证明通过 | 未通过：保真待审 |
| prior-request | 3 | 3 | 通过 | 证明通过 | 证明通过 | 未通过：保真待审 |
| session-context | 2 | 2 | 通过 | 证明通过 | 证明通过 | 未通过：保真待审 |
| login-notification | 3 | 2 | 通过 | 证明通过 | 证明通过 | 未通过：保真待审 |
| bilateral-inputs | 3 | 4 | 通过 | 证明通过 | 证明通过 | 未通过：保真待审 |

机器两端点 5/5；严格三端点 0/5；模型调用 0；CEGIS 激活 0；验证轮数 5；超时 0。均由本轮真实 Tamarin 运行取得，没有为这些新任务签发保真证书。`awaiting_fidelity` 是待审状态，不是严格成功。

原始输入与派生协议环境分别保存为 `public-signature-goal.json` 与 `derived-requirement-environment.json`。实验恢复校验完整请求的哈希，输入改变会要求新输出目录；拒绝空任务集、重复任务 ID 和包含路径穿越的 ID。

### 决策归属与仍未完成的目标

| 内容 | 当前来源与边界 |
|---|---|
| 角色、业务数据、安全目标、业务顺序 | 研究者编写的高层需求；本轮不是 LLM 解释自然语言 |
| 业务字段提前发送还是随签名响应发送 | 有限子集搜索，由顺序条件和消息预算筛选 |
| transcript 成员 | 宿主按身份、需一致字段和 freshness 的义务闭包推导，不是自由搜索 |
| challenge 来源 | 枚举双方，但当前语法剪枝排除仅签名方新鲜性的候选；最终都是验证方生成 |
| 消息形态 | 仍受“可选业务预消息—challenge—签名响应—可选通知”的固定设计语法限制 |
| 状态和事件位置 | 底层原子调度器在既定语义义务下构造；没有开放任意事件定义 |
| 安全结论 | 真实 Tamarin 给出固定符号模型的证明；不等于原始需求保真 |

**去掉输入中的答案不等于已经去掉宿主中的固定骨架。** `_design_environment` 仍体现上述挑战响应设计语法。因此本次只能声称“需求级有限设计入口已接通并获得五例机器证明”，不能声称已完成目标要求的通用原子图结构搜索。

`login-notification` 的通知在最终模型中由完成验签的规则发送；它不是对通知接收方的认证保证，不是双向认证，也不是密钥确认。生成模型使用固定角色身份、可信注册公钥及未妥协签名密钥，不覆盖动态多主体注册和密钥泄露模型。

仍需完成：消除高层构造器中的固定消息语法；更充分地搜索字段与状态设计；接入自然语言到闭合目标的可审查解释；对原始目标到最终模型建立独立保真证据；将新入口接入 Web；在相同输入信息与预算下重新进行对照实验。

### 本轮复现与证据

实验命令（使用加载当前源码且配置现有 Tamarin wrapper 的 canonical API）：

```powershell
python tools/evaluation/run_signature_operator_canonical_cegis.py --base-url http://127.0.0.1:8790 --signature-goals configs/signature-goal-pilot-20260904.json --artifact-dir artifacts/signature-goal-pilot-20260904/run1
```

- 汇总与输入哈希：`artifacts/signature-goal-pilot-20260904/run1/REPORT.json`。
- 每例原始需求、派生环境、搜索记录与 workflow：同目录的各任务子目录。
- 每轮真实模型、Rule Seal 与证明记录：`artifacts/benchmark-api-signature-goals-20260904/semantic-action-workflows/<workflow_id>-evaluation-001/`。
- API 本轮健康检查确认加载的 `server.py` 与当前仓库源码哈希一致；Tamarin 版本为 1.12.0。旧 release manifest 与 dirty 工作区不一致，不能视为冻结发布版。
- 本轮回归：`test_signature_goal_search.py`、`test_signature_operator_search.py`、`test_signature_operator_ablation.py`、`test_signature_operator_pilot.py`、`test_semantic_action_server_adapter.py` 共 83 项通过（75.40 秒）。其中 API 单元测试替换了外部证明调用；它们不计入上述五例真实 Tamarin 实验。

## 追加：知识传输搜索替代高层消息模板（2026-09-04，后续轮次）

本节是前一阶段之后的新实现和新运行，不覆盖前述历史结果。

新增 `knowledge_transfer_search.py`：在角色本地知识状态上进行确定性的有限均匀代价搜索，按消息数、显式字段数排序。可用动作是满足本地前提的单调推导，以及沿允许角色边传送发送者已知的字段子集；显式投递义务可要求在某个推导之后完成。搜索器本身没有 challenge、response 或 confirmation 消息阶段。

高层 `signature_goal_search.py` 不再组装“预消息＋挑战＋响应＋通知”数组，而是提交知识、原子推导前提和目标，使用搜索出的传输序列构建环境。最终 Action Plan 的发送角色、接收角色、字段和顺序必须与搜索见证逐项一致；底层擅自补字段或重排会失败关闭。

### 新运行结果

使用同一五任务输入，结果保存在 `artifacts/signature-goal-pilot-20260904/knowledge-search-run1/`；真实模型和逐引理输出位于 `artifacts/benchmark-api-knowledge-search-20260904/semantic-action-workflows/`。

| 任务 | 消息数 | 展开知识状态 | 生成节点 | 显式传输字段总数 | Rule Seal / 可执行性 / 认证 |
|---|---:|---:|---:|---:|---|
| possession | 2 | 5 | 7 | 3 | 全部通过 |
| prior-request | 3 | 6 | 8 | 4 | 全部通过 |
| session-context | 2 | 11 | 25 | 5 | 全部通过 |
| login-notification | 3 | 11 | 24 | 5 | 全部通过 |
| bilateral-inputs | 3 | 9 | 14 | 5 | 全部通过 |

本轮 10 项目标引理均为 `verified`、退出码 0。严格三端点仍为 0/5（独立保真未完成）；CEGIS 激活 0；LLM 调用 0；超时 0。计数字段是显式消息字段，不是递归展开 transcript 后的字节数或通信成本。

相关回归 64 项通过（79.40 秒）：知识传输搜索、高层目标、实验工具和 canonical API。新增通用三角色中继测试说明知识搜索器不绑定两消息挑战结构，但该中继没有经过签名 IR 降低或 Tamarin 验证，不计入机器证明实例。

### 仍须保留的限制

- 知识搜索只给出正向可构造见证，不能证明攻击者下的所有轨迹安全；`proof_authority` 为 `none`。
- 输入原子推导由宿主信任，仍需类型检查和真实 Tamarin 验证。搜索器不自动证明这些原子规则正确。
- transcript 成员仍是身份、一致性字段和 freshness 的确定性义务闭包，不是字段组合的开放搜索。
- 当前注入认证降低仍要求验证方提供新鲜值；没有把这个固定政策包装成双方来源均可用的搜索成果。
- 底层 `_candidate_space` / `_materialize_candidate` 仍分类挑战、响应、前置和确认消息。新知识搜索器可能找到该降低器不能处理的结构；此时返回 `lowering_unsupported`，不会改写搜索结果后声称成功。
- 消息见证核对只覆盖发送序列和字段，不是完整的状态/事件/攻击轨迹 refinement。
- 尚未实现任意签名结构、完整原子图到 IR 的通用降低、独立原始目标保真、纯自然语言新入口与 Web 接入。整个试点目标仍未完成。

复现时将上一节命令的输出目录改为 `artifacts/signature-goal-pilot-20260904/knowledge-search-run1`，并使用加载本轮源码的 canonical 后端。不要把旧进程加载的源码视为当前实现。

本轮关键源码 SHA-256：

```text
knowledge_transfer_search.py e7cf6c7b2ec47453d4444b0f6f08c2e82dcf1cbe6962cd0c709f308fa19333c4
signature_goal_search.py f4588530b8c9fc4bffb883f18e6639852014b18271771de1c5e0feb110943336
signature_operator_search.py e587b56ae42368f48f3f5f5087f968245569e580be306706a70e96a82ddf0617
signature-goal-pilot-20260904.json 4a1ed4199048b7a927957e49e9b121bb69e5398ac1fe5f617d6b9ca6586d11e2
```

## 追加：直接降低、反例修复及 5.6-sol 自然语言入口

### 删除旧阶段分类器

高层 Goal 路径现将知识搜索见证直接降低成 Semantic Action Plan，不再调用旧 `_candidate_space` 挑选 challenge/response/prerequisite/confirmation 消息。降低器根据跨规则活跃值自动建立 continuation state，并为每个操作建立宿主 provenance；其后仍必须通过类型、作用域、生命周期和局部可推导性检查。

自动化测试会把旧分类器替换成会立即报错的函数；高层路径仍能完成合成，证明该调用链已被切断。普通 Requirement Environment 兼容路径仍保留旧分类器，作为既有实验兼容层，不应与新 Goal 路径混称。

### 一次真实失败及修复

首次直接降低运行只有 3/5 机器两端点成功。`session-context` 和 `bilateral-inputs` 的注入认证被 Tamarin falsify；失败证据保留在 `artifacts/signature-goal-pilot-20260904/direct-lowering-run1/`。

根因是验证方自己的 `initial` 一致性字段没有进入 continuation state。Tamarin 中的 `Initial_*` 是持久来源，跨规则重新读取可以选择另一个实例，使 Commit 事件参数与此前保存并验证的 transcript 脱钩。修复后，所有跨规则仍被事件或密码操作消费的会话实例值都会随线性状态传递，而不是从持久来源重新取值。

修复后的独立输出为 `artifacts/signature-goal-pilot-20260904/direct-lowering-fix-run1/`：机器两端点 5/5，超时 0。研究者控制的结构化 Goal 审查检查六个域，用外部 Ed25519 评价密钥签名，并重新运行完整 Rule Seal 与 Tamarin；相对于冻结的 **结构化 Signature Goal**，严格三端点 5/5，见 `STRICT-REPORT.json`。该审查没有验证自然语言解释，因此不能用于宣称自然语言保真。

### 高层 Goal 路径的真实 CEGIS

独立探针：`artifacts/signature-goal-pilot-20260904/direct-lowering-cegis-probe-run1/`。

- 第 1 轮候选 `454ec08a45413dbf` 使用 persistent continuation；可执行性 verified，`HostInjectiveAgreement` falsified，攻击证据哈希 `4455346de216d10970a14293e773a5fdc133fdaba59c1b49a420fab3b76e8356`。
- canonical workflow 将该精确候选加入阻断集，不声称它是唯一根因。
- 第 2 轮候选 `a167655acba2b2a8` 使用 linear consume；可执行性和 `HostInjectiveAgreement` 均 verified。
- 共 1 次反例激活、2 轮验证、0 次模型调用。探针工具现在强制检查这些条件；若第一轮没有真实攻击，不能仅因最终证明成功而把探针判为通过。

### 自然语言 → 闭合 Goal → 搜索 → Tamarin

canonical API 和 Web 增加 `signature_goal_mode`。模型响应采用闭合 schema，只允许角色、外生业务值及持有者、一致性字段、信任来源、freshness 许可、业务顺序、通知需求、消息预算及固定威胁模型；没有 messages、transcripts、states、events、Action Plan、Property AST 或 Tamarin 字段。Web 默认展示“签名认证试点”入口，兼容模式仍可显式选择。

真实 workflow `4ac5acd57235453ab6585d31` 使用 `gpt-5.6-sol`、low reasoning，输入一个未提供消息序列的权限认证自然语言需求：

- 1 次模型调用，耗时 124.29 秒；prompt 15,861 tokens，completion 176 tokens，总计 16,037 tokens；
- 模型输出正确识别 Applicant/Authority、permission request、policy context、注册公钥、注入认证、请求先于 challenge、四消息预算及威胁模型；
- 知识搜索生成三条消息和线性 continuation state；
- Rule Seal 通过；`HostDerivedExecutability` 与 `HostInjectiveAgreement` 均 verified、退出码 0；
- 最终为 `awaiting_fidelity`：机器两端点通过，**自然语言保真没有独立签名，严格端点不得计为成功**。

真实调用记录位于 `artifacts/benchmark-api-natural-language-signature-goal-20260904/`。调用传输曾记录四次重连超时，但最终进程退出码为 0、没有总调用超时；这应计入运行稳定性分析。

### 当前最准确结论

系统现有证据支持：在两角色、普通签名、可信验证密钥、未妥协签名密钥和主动网络攻击者的有限语法中，它能从闭合高层 Goal 搜索消息传输及线性状态，直接降低成 Typed IR，并由真实 Tamarin 验证或利用反例排除候选。一个 5.6-sol 自然语言样本已贯通机器两端点。

仍不能声称任意签名协议自生成。尚未完成的主要项目包括：开放搜索 transcript 字段取舍与 freshness 所有者；支持 noninjective、双向、多签名、证书链、匿名及密钥协商组合；独立自然语言语义评价；更大盲测；通用多角色知识见证到签名 IR/Tamarin 的降低；冻结干净 Git 发布版。

### 2026-09-04 追加：结构化 Goal 保真审查漏洞与复审

发现旧 Goal reviewer 对输入归属、类型、公开性、challenge 前的业务接收顺序、认证后通知、消息预算及 freshness 许可缺乏独立核对。将满足另一份 Goal 的真实合成候选重新贴上原 Goal 标签，七类负例全部被旧 reviewer 接受。测试先复现七项失败，再修改实现。

新增 `sylph-tr.signature-goal-fidelity-review/2.0`，直接将冻结 Goal 与实际环境声明和 Action Plan 比对，输出 `frozen_goal_obligations`。该修正不调用搜索器重建“正确答案”，也不以候选声称的 witness 哈希作为这些义务成立的依据。新增正向覆盖包括业务顺序、通知、公开输入和 SessionId 输入。

对 `direct-lowering-fix-run1` 的五份冻结候选执行只读复审：bilateral-inputs、login-notification、possession、prior-request、session-context 均通过新增义务。复审时 reviewer 源码 SHA256 为 `a7483d9179482d149a83e921c137ff9f0ed031a53b7a10fe96bfd837dd1f235a`，Git HEAD 为 `40542017b67da64916caa342f77213570c0f45e4`，工作区仍未冻结。

**更正此前严格通过的解释：**旧 `STRICT-REPORT.json` 与签名证据予以保留，但其 5/5 仅代表旧检查器覆盖范围内的历史结果，不足以支撑完整结构化 Goal 保真。新增检查的只读复审不是本轮 Tamarin 重证明，不是重新签发认证，也不能补成自然语言保真证据。

仍需审计联合篡改事件、状态、派生环境及知识见证的情况。当前动作顺序和通知检查是有限结构检查，不是所有 Tamarin 轨迹上的业务顺序 refinement；通知也不是可靠交付或 authenticated key confirmation。以上缺口未关闭前，不能将新版 reviewer 宣称为完整语义保真证明。

本轮回归：`PYTHONPATH=src python -m pytest tests/test_signature_goal_search.py tests/test_knowledge_transfer_search.py tests/test_signature_operator_search.py tests/test_signature_operator_ablation.py tests/test_signature_operator_pilot.py tests/test_semantic_action_server_adapter.py -q`，结果 111 passed（80.58 秒）。其中七项新增篡改负例修复前全部失败，修复后全部通过；四项新增正向测试防止简单地拒绝全部候选。`git diff --check` 通过。这些软件测试不是新增 Tamarin 证明。

### 2026-09-04 追加：联合篡改审计与 v3 真实复验

继续测试发现，旧审查还会接受八种篡改：删除可执行性目标；扩大 Commit 或 Running 的 emitter 集合；清空知识推导动作；签名操作不声明密钥前提；签名前未构造 transcript；伪造最终角色知识；伪造消息成本。八项测试在修复前全部失败。

`signature-goal-fidelity-review/3.0` 现在独立核对完整安全目标及事件权限，并从冻结 Goal 初始化角色知识，按受信原子语义重放见证，核对推导前提、明确传输字段、最终知识、成本及实际非状态动作投影。重算哈希不能绕过语义检查。该检查不调用搜索器或 lowering 函数来产生参考答案，也不证明搜索最优性。

另外复现了一个状态携带漏洞：删掉 continuation 的业务上下文字段，旧审查仍通过。新增保守活跃值携带检查要求已选定且后续仍使用的初始值随状态传递，不能仅凭持久 Initial 事实可重读而省略。这个有限单 continuation 检查不是完整 IR→Tamarin 状态 refinement；过度保守拒绝仍可能存在。

独立复验目录为 `artifacts/signature-goal-pilot-20260904/audit-v3-r1/`。只从 `direct-lowering-fix-run1` 复制冻结 Goal、候选和历史基线 REPORT，没有复制旧证明输出。目录内 `AUDIT-PROVENANCE.json` 记录两份检查器源码哈希、复用输入及范围；`STRICT-REPORT.json` 才是此次新结果。

| 冻结候选 | Rule Seal | 可执行性 | 注入认证 | v3 结构化审查 |
|---|---|---|---|---|
| possession | 通过 | verified | verified | 通过 |
| prior-request | 通过 | verified | verified | 通过 |
| session-context | 通过 | verified | verified | 通过 |
| login-notification | 通过 | verified | verified | 通过 |
| bilateral-inputs | 通过 | verified | verified | 通过 |

真实工具输出为 Tamarin 1.12.0 / Maude 3.2.1，10 次目标引理调用均退出码 0，目标引理在各自最终摘要中唯一匹配 verified。所有静态检查和规则 Seal 通过。研究者控制评价密钥签发并经 canonical pipeline 检验后，当前有限结构化审查定义下三端点为 5/5。未重跑 LLM 生成，无新增 CEGIS 实验；不能将这些复验计作五个新增生成样本或自然语言保真认证。

同一组六文件回归命令本轮为 121 passed（85.45 秒），专项 reviewer 为 34 passed。新增九个缺陷反例均经历修复前失败、修复后通过；另加合法见证重排但不匹配实际动作的拒绝测试。原始证据未覆盖或替换。

剩余义务仍包括完整状态/轨迹 refinement、自然语言需求独立评价、开放 transcript 字段及 freshness 所有者搜索，以及同信息预算下的完整对照实验。不得以本轮安全加固替代这些原始目标。

### 2026-09-04 追加：challenge 来源搜索及真实反例闭环

高层 Goal 搜索现在枚举两个角色作为 challenge 来源。默认采用 verifier-first 启发式，某一来源的候选被精确阻断后，可以探索另一来源；可通过 `challenge_owner_order` 改变探索顺序，但列表必须包含两个角色各一次，不能修改冻结 Goal。API 已接入此项配置，重试和 CEGIS 使用同一 Goal 及配置。

这不是对全部设计空间的最优搜索：每个来源仍仅使用当前知识搜索返回的首个最小消息见证，然后枚举已支持的状态策略；总知识节点上界显式记录为两个来源各自上界之和。需要“verifier 已收到业务请求后才产生 challenge”的 Goal，目前只支持 verifier-origin 的降低；signer-origin 加跨角色接收见证尚未实现，会记录 `unsupported_owner_ordering`，不会静默忽略顺序。

独立受控探针 workflow：`81c8cb1bcdd04448a0535fb1`。探针明确设置 Badge（签名方）先于 Reader（验证方）探索，不把它当成随机盲测。输出位于 `artifacts/benchmark-api-origin-search-20260904/`，未使用 LLM，零 token。

| 轮次 | challenge 来源 | 消息数 | Rule Seal | 可执行性 | 注入认证 |
|---|---|---|---|---|---|
| 1 | Badge | 1 | 通过 | verified | falsified，找到攻击 |
| 2 | Reader | 2 | 通过 | verified | verified |

第一轮候选 `26c083977ca55aca` 的模型哈希为 `843a848f74b90bab66572f40156d446be053f32cc55973c45f75e83be237d091`，攻击证据哈希为 `a87061106bc633a94e2de18c8fbcb24b38ccf049507dc8329a8fd394d7c7bc1c`。canonical workflow 将它加入精确候选阻断集，随后生成候选 `a167655acba2b2a8`，模型哈希为 `ea80dcb1e3ec9368050aa523bbd0cca788e49d4a684f81a8ab90437dcb1eb926`。

两轮实际 Typed IR 的 security_goals 完全一致，四个目标引理调用退出码均为 0，结果与各自唯一最终目标摘要一致。最终状态为 `awaiting_fidelity`，机器两端点通过，但严格三端点仍为 false。本轮没有签发新的保真证书，不得把攻击消失解释为完整语义保持定理。

生成器源码 SHA256：`be36bb654d929076c2040ac70db68115eacb9479ddd8a56aae4c8459cfbc2310`；服务端源码 SHA256：`0bd409983a3ee97a683408c56b61f05ea5975ac9def312cca567365fd95a6019`。探针使用独立本地 8790 服务，完成后已关闭，未替换用户的 8788 后端。

Goal reviewer v4 将“challenge 的类型化来源合法”与“该来源足以保证注入认证”分开：它允许独立重放 signer-origin 知识见证，但不据此给予安全证明权限。没有线性验证方 continuation 的一消息候选不会因此获得严格成功。

新的证据支持的是有限来源选择与消息结构变化，而不是任意协议发明。transcript 成员仍为义务闭包；签名字段子集搜索、多种知识见证搜索、跨角色接收证明及完整状态 refinement 仍未完成。

本轮沿用上述六文件回归命令：125 passed（83.72 秒），`git diff --check` 通过。来源枚举、API 传递和 signer-origin 独立见证重放均先以失败测试验证缺口，再实现；旧默认 verifier-first 行为及此前反例测试继续通过。

### 2026-09-04 追加：可选签名字段子集搜索

搜索空间扩展为 challenge 来源 × 可选签名字段子集 × 已支持状态策略。必需绑定前缀仍由冻结需求约束：两个身份、agreement_fields、challenge；不允许搜索器删除它们。可选集合来自已声明但未要求 agreement 的输入，按有限子集枚举。默认 minimal-first，也支持 `signature_field_order=maximal_first`，仅改变枚举顺序，不修改需求。

设计总数记录为 `2 × 2^可选字段数`（不含内层状态策略），最多尝试 `max_candidates` 个来源/字段组合；有未访问组合时返回 budget_exhausted，不宣称不可满足。每个组合仍只取知识搜索返回的首个最小消息见证，不是完整协议图枚举或全局代价最优证明。

保真 reviewer v5 独立检查签名字段必须保留全部必需绑定，额外字段只能来自冻结输入，不允许把私钥或未声明值加入签名载荷。认证事件及引理仍只声明原需求指定的一致性，不因为签入额外字段就擅自扩大证明结论。

受控探针输入：`configs/signature-field-choice-probe-20260904.json`。同一 Goal 和四消息预算，分别采用两种探索顺序，经真实 canonical API 运行，无 LLM 调用。

| 顺序 | workflow | 签名额外字段 | 原始机器两端点 |
|---|---|---|---|
| minimal_first | `1b4bd17b446a4951a4683dbf` | 无 | 全通过 |
| maximal_first | `8920f70df6594ada9fd1b44a` | operationTag | 全通过 |

两者都是两消息，但第二种候选在响应中多传输 operationTag，并将它加入签名和本地重构 transcript。实际事件及 security_goals 完全相同，模型哈希分别为 `0c96283d8cb8f3ba85c3463799f14fe04f75e29c4c852fbf0ebf7810025afda3` 和 `5fdf30c9c1d33e16dace5152c152151d2504ec0e8e33bf53566534b220139c31`。原始 API 记录保留 awaiting_fidelity，没有回写历史成功标记。

随后将冻结候选交给 v5 reviewer，使用研究者控制的评价密钥签名，并在 `artifacts/signature-field-choice-20260904/review-r1/` 独立重跑 Rule Seal、静态检查、executability 和 injective agreement。两份候选均通过本轮有限结构化审查，新的严格三端点为 2/2，四次目标引理调用均退出码 0、唯一目标摘要 verified。`AUDIT.json` 绑定额外的知识重放检查器源码和结果文件哈希；未复制旧证明输出。

这只是同一需求下两个受控变体的功能验证，不是两个独立协议族、盲测成功率、LLM 能力提升或新增 CEGIS 成功。该 Goal 明确没有 operationTag 的保密性要求；不得据此将可选私有业务字段任意公开的策略推广到含保密目标的任务。

本轮六文件回归 133 passed（88.36 秒），包括可选字段选取、预算耗尽、API 传递、独立保真检查，以及删除必需字段、追加私钥和重复字段的拒绝测试；`git diff --check` 通过。临时 8790 服务完成后关闭，原始服务未改动。

尚未完成：签名编码搜索、多个签名或独立子 transcript 组合、含保密目标的字段选择、noninjective 高层 Goal 合成、多知识见证探索、完整 refinement 和匹配信息预算的对照实验。本轮不能替代这些原始目标。

### 2026-09-04 追加：非注入认证生成与性质强度区分

将现有 Property AST 的 noninjective_agreement 能力接通到 Requirement Semantic Plan、Semantic Action Plan 和 Signature Goal 搜索。没有新增独立的 Tamarin 引理字符串编译器。冻结 Goal 的 injective=false 对应非注入目标，injective=true 仍对应注入目标，禁止在生成或反例修复时自动降级。

非注入目标允许不生成协议 challenge；若允许 freshness，搜索先尝试无 challenge 的设计，再枚举角色来源。若显式要求 challenge 前的业务接收顺序，则不能省略 challenge。注入认证且禁止 freshness 的组合继续返回 unsatisfiable（限于当前语法）。不生成协议 nonce 不意味着禁止长期密钥初始化中的 Fr。

这一扩展暴露并修复了 lowering 的通用缺口：角色的本地推导可以交错执行，未必以网络发送作为边界。之前只在发送前保存 continuation，导致后续规则缺少先前构造的 transcript。现在角色切换也根据活跃值保存和恢复状态，仍不提供完整轨迹 refinement 的证明。

真实任务来自 `configs/signature-noninjective-probe-20260904.json`，workflow `7aff459226d24661903e3eb1`，使用同一 canonical API 和实验 runner。它生成一条消息、零协议 fresh_value 动作；Tamarin Rule Seal、可执行性与 `HostNoninjectiveAgreement` 均通过。原始 API 状态保留 awaiting_fidelity，随后 reviewer v6 独立核对并签发研究者控制的结构化证据，再重跑证明，`artifacts/signature-noninjective-20260904/run1/STRICT-REPORT.json` 中有限结构化三端点为 1/1。无 LLM 调用、无 CEGIS 激活。

另建诊断模型，只追加更强的 `DiagnosticInjectiveAgreement` 性质；程序核对追加前后的 protocol DSL transitions 完全相同，原始 Goal 和实验结果没有修改。

| 同一固定协议上的性质 | 真实 Tamarin 结果 |
|---|---|
| executability | verified |
| noninjective agreement | verified |
| injective agreement（额外诊断） | falsified，存在攻击轨迹 |

诊断结果位于 `artifacts/signature-noninjective-20260904/diagnostic/strengthening-only/result.json`，攻击轨迹规范哈希为 `c39e008a43932a0efad7ce14e0bb1178d98a16ee5f05d39732ea9394f6a0356a`。每次目标引理调用退出码均为 0、最终摘要唯一匹配相应结果。该实验表明当前实例确实区分两种性质，不是通过换标签或删除引理制造成功；不能据此宣称所有非注入协议均可合成。

本轮扩大回归范围，在原六文件之外加入 `tests/test_requirement_semantic_plan.py` 和 `tests/test_semantic_action_plan.py`，共 208 passed（90.82 秒）；`git diff --check` 通过。`AUDIT.json` 绑定五份相关源码哈希和诊断路径。临时 8790 服务已关闭，未替换原始服务。

剩余主要目标：多知识见证与更一般的动作调度搜索、多签名/子 transcript 组合、跨角色业务顺序证据、独立自然语言保真、完整 refinement，以及重新冻结同信息预算的 A/B/C/D 对照。非注入功能验证不能替代这些要求。

### 2026-09-04 追加：同一设计的替代消息历史与审查器边界修复

知识搜索新增精确见证哈希排除。存在排除项时，状态去重保留动作历史，不再仅凭最终知识集相同就合并候选。签名搜索先轮询不同来源/字段设计，再探索同一设计的替代消息历史；所有状态策略均被拒绝或精确阻断后才排除该历史。达到预算且仍有未访问历史时返回 budget_exhausted，不能报告空间无解。局部推导仍按固定闭包顺序触发，普通传输仍只增加接收方知识；这并不是任意动作图的完整枚举。

主链控制测试验证：模拟第一次反例后，canonical workflow 保留冻结目标并选取同一设计的第二条历史。该测试的验证器反馈是测试替身，不能计入真实攻击数。

另以既有 noninjective-no-challenge Goal 进行真实验证。人工排除首个候选只是为了枚举替代历史；首个候选并没有被发现攻击。两者的角色、签名内容、事件和安全目标相同，仅改变发送结构：

| 候选 | 消息字段 | Rule Seal | 可执行性 | 非注入认证 | v7 结构化三端点 |
|---|---|---|---|---|---|
| first | 一次发送签名和 transcript | 5/5 | verified | verified | 通过 |
| second | 先发送签名，再发送 transcript | 7/7 | verified | verified | 通过 |

第一次完整验证保留在 `artifacts/signature-multihistory-20260904/review-r1/`，机器两端点 2/2，但 v6 结构审查仅 1/2。失败原因是状态存活值检查把 create_state 后、同一规则内的发送也算成跨规则读取，错误要求 continuation 携带只在当前规则使用的签名。最小正反测试复现后，将检查边界改为后续规则：同规则使用不要求保存，未来规则所需值仍必须保存。审查版本升级至 v7，不修改协议或目标。

随后将逐字节相同的输入复制至 `review-r2/`，使用相同 180 秒门限，重新运行真实 Rule Seal、静态检查与全部目标证明。v7 结构化三端点为 2/2。四次目标引理调用均退出码 0，输出未截断，最终摘要唯一匹配 verified，完整良构检查成功。Tamarin 1.12.0、Maude 3.2.1。研究者控制的签名审查不是独立自然语言需求审查。

`artifacts/signature-multihistory-20260904/AUDIT.json` 绑定两轮报告、相同输入、八份相关源码、当前 Git 状态及结果哈希。未覆盖第一轮失败记录，也未将旧缓存当作新证明。

复现第二轮验证（若保留原证据，请先复制输入到新的输出目录）：

```powershell
python tools/evaluation/review_signature_operator_search_pilot.py --artifact-dir artifacts/signature-multihistory-20260904/review-r2 --private-key C:\Users\Leezx\.sylph-tr\fidelity-evaluators\signature-pilot-20260903.pem --evaluator researcher-controlled-structured-goal-reviewer/7 --rule-seal-timeout 180 --static-timeout 180 --proof-timeout 180
```

本轮八文件回归 214 passed（87.30 秒），`git diff --check` 通过。新增状态审查测试遵循先失败、后修复；不缺失未来值的正例通过，删除未来所需值的反例仍拒绝。

本轮零 LLM 调用、零真实 CEGIS 攻击修复，不是盲测，也不是两个独立协议族。支持的结论仅为：有限搜索可以在相同签名设计下产生不同消息历史，且这两个固定实例经过了本轮机器验证。仍欠缺更一般的动作调度、跨角色前置接收见证、多签名组合、完整 refinement、独立自然语言保真及匹配信息条件的 A/B/C/D 对照；完整试点目标未完成。

### 2026-09-04 追加：显式本地动作交错搜索

新增 `derivation_policy=interleaved`：可用的本地推导不再全部立即执行，而是逐个进入搜索队列，可与网络传输交错。每项推导仍须满足所在角色的知识前提，且每个声明的推导最多执行一次；消息达到上限后仍允许执行不增加消息的本地检查。节点预算、精确历史排除与确定性排序继续生效。默认 `eager_closure` 保留，历史实验未改动。

该模式已接入 Signature Goal、canonical API 的 synthesis_constraints 和实验 CLI 的 `--derivation-policy`。同一配置进入持久任务输入哈希；本阶段没有新增独立成功判定，也没有给 Web 新增调度选择控件。默认 Web 行为仍使用 eager_closure。

单元测试验证两个独立本地推导的两种顺序均可枚举，排除全部顺序才报告有限空间耗尽；达到消息上限后仍能验签；缺少私钥等输入不能通过推导获得签名。主链测试使用模拟反例验证重试控制流，不能计入真实攻击实验。

#### 受控候选枚举：3/4 结构化严格通过

输出位于 `artifacts/signature-interleaving-20260904/review-r1/`。每个 Goal 人工排除首个候选以观察第二候选，不是反例驱动修复，也不是盲测。

| 实例 | 结构变化 | executability | 安全目标 | v7 结构化三端点 |
|---|---|---|---|---|
| noninjective-no-challenge-1 | 构造→验证方重构→签名→发送→验签 | verified | noninjective verified | 通过 |
| noninjective-no-challenge-2 | 构造→签名→验证方重构→发送→验签 | verified | noninjective verified | 通过 |
| possession-1 | 验证方产生 challenge，两消息 | verified | injective verified | 通过 |
| possession-2 | 签名方产生 challenge，一消息 | verified | injective falsified | 不通过 |

前两者消息声明和安全目标相同，但本地动作顺序及 continuation 携带字段不同，证明新模式不只枚举消息拆分。后两者同时涉及原有来源搜索：第二个 possession 候选不能解释成“同设计仅调整本地顺序”。它的攻击被完整保留，未计为成功。

#### 单独的真实 canonical CEGIS 探针

使用既有 `configs/signature-goal-cegis-probe-20260904.json`，显式启用 interleaved 与 explore-state-reuse-first，在临时本地 8790 服务执行。workflow 为 `585de19ca07649979c8dec68`，后台证据位于 `artifacts/benchmark-api-interleaving-20260904/`。

1. 第一轮可复用状态候选 `454ec08a45413dbf`：Rule Seal 与可执行性通过，注入认证 falsified，存在真实攻击轨迹。
2. 主链根据真实反例阻断该精确候选；不推广为唯一根因，也不替换参考模型。
3. 第二轮线性状态候选 `a167655acba2b2a8`：Rule Seal、可执行性及注入认证均 verified。

两轮实际 Typed IR 的 security_goals 完全一致。第一轮模型 SHA256 为 `16d7915b412e4a6b897eaf780cfb920e4967c5529fecbe9705abdabc6108ac61`；第二轮为 `9485c291a6941a3856b5df30ef2c77d351d1634ead78b9043d137e68168f611f`。攻击规范哈希为 `4455346de216d10970a14293e773a5fdc133fdaba59c1b49a420fab3b76e8356`。

原始 API 保留 awaiting_fidelity：机器两端点 1/1、严格三端点 0/1，真实 CEGIS 激活一次、两轮、零模型调用、零 token、零超时。随后 v7 研究者控制的结构审查及完整证明重跑通过，单独的 `canonical-cegis/STRICT-REPORT.json` 记录最终结构化三端点 1/1，不回写原始 API 状态。

这验证的是新调度模式与已有状态修复闭环的集成，不能声称反例自动找到了更好的本地调度：本探针修复的仍是状态复用策略。它也不是 LLM 有效性实验或一般协议合成能力证明。

复现命令（需启动包含本轮代码的后端，并使用新输出目录保留历史）：

```powershell
python tools/evaluation/run_signature_operator_canonical_cegis.py --base-url http://127.0.0.1:8790 --artifact-dir artifacts/signature-interleaving-20260904/canonical-cegis --signature-goals configs/signature-goal-cegis-probe-20260904.json --derivation-policy interleaved --explore-state-reuse-first --workflow-timeout-seconds 600
```

`artifacts/signature-interleaving-20260904/AUDIT.json` 绑定输入、八份相关源码、Git 状态、全部七份验证结果及真实主链轨迹。十四次目标引理调用均退出码 0，未截断，最终摘要唯一匹配 verified 或 falsified，良构检查通过。工具链为 Tamarin 1.12.0 / Maude 3.2.1，每项证明门限 180 秒。失败候选及攻击没有删除。临时服务完成后关闭，原用户服务未替换。

尚未完成的原始要求包括：更丰富的类型化算子组合与调度约束、跨角色前置接收证据、完整 refinement、独立自然语言保真及同信息条件的 A/B/C/D 对照。当前逐个推导搜索仅适用于声明好的单次单调算子集合；消息接收仍与一次传输见证配对，非任意并发或有循环协议的合成。

本轮最终八文件回归：220 passed（92.00 秒），`git diff --check` 通过。新调度接口、Goal 接入、API 接入和 CLI 选项均先运行失败测试，再实现并验证；未修改旧 frozen 实验结果。

### 2026-09-04 追加：Goal v2 明确签名密钥可用性

对照原始负向任务发现：旧 Requirement Environment 能通过删除 signing_private key 表达缺少密钥，而简化 Signature Goal v1 只能表达默认已配置签名密钥的协议，不能表达这项能力缺失。因此新增 `sylph-tr.signature-goal/2.0`，强制提供布尔字段 `signing_key_available`，其含义是本任务是否具有可用签名密钥；false 时不允许主机自动配置新密钥或委托第三方签名。

v2 的其他字段和目标性质不变。false 是有效但在当前普通签名算子语法下不可满足的需求，生成器返回 `signature_goal.signing_key_unavailable`，不生成 Action Plan 或模型。这是必要能力检查，不是 Tamarin 安全证明或一般密码学不可能性定理。缺失字段、字符串 false、数值 0 和数组均属于非法输入，不能隐式当作可用。

v1 显式输入仍兼容，保留“已有可用签名密钥”的旧假设，不篡改旧输入及其哈希。新模型请求使用 v2 闭合 schema，必须声明能力；模型返回 v1 时拒绝降级，防止绕开新字段。v1 兼容不是对自然语言中禁止补密钥条件的豁免，独立自然语言保真审查仍然必要。

保真 reviewer 升级至 v8：独立核对冻结 Goal 的密钥可用性，并在证据中标注来源是 explicit_goal 还是 legacy_v1_assumption。测试先复现了“将合法带密钥候选重新贴上无密钥 Goal 标签，v7 仍通过”的问题，再修复；v8 拒绝该候选的 roles_and_trust_preserved。没有通过删除认证目标或修改协议证明获得通过。

#### 真实 API 配对检查

输入：`configs/signature-key-availability-probe-20260904.json` 和 `artifacts/signature-key-availability-20260904/negative-case.json`。两份 Goal 仅 signing_key_available 不同；自然语言文字明确对应能力条件，未提供消息、transcript、状态或事件结构。

| 密钥可用性 | 实际结果 | 解释 |
|---|---|---|
| false | HTTP 400，signing_key_unavailable；未创建任务/证明文件 | 正确拒绝，不计为生成成功或证明成功 |
| true | Rule Seal、executability、injective agreement 通过 | 生成正例通过机器两端点 |

负例记录于 `negative-api-result.json`，在启动正例之前核对后台 generation-workflows 与 semantic-action-workflows 均为空。正例 workflow `50e802ee0e804938a9b066cd` 的原始状态保持 awaiting_fidelity。随后 v8 结构审查签名及真实完整证明重跑通过，`positive-run1/STRICT-REPORT.json` 为结构化三端点 1/1。该配对调用均未使用 LLM；没有 CEGIS 激活，也没有超时。

本轮八文件回归为 227 passed（94.15 秒）。能力不可用、保真证据伪装和模型版本降级均有先失败后修复的测试；所有旧 v1 功能测试继续通过。

本次只补齐“无签名密钥”在简化 Goal 主链中的表达和拒绝。新版仍不支持密钥委托、硬件签名代理、动态注册协议、密钥轮换或完整妥协模型；它也不能保证 LLM 对含糊自然语言的能力提取一定正确。其他负向约束、同信息预算对照及完整 refinement 仍须继续完成。

#### 真实 5.6-sol 自然语言负例

另提交一个没有预先提供 Goal 的自然语言任务，明确要求签名认证，但禁止配备新签名密钥和委托签名。workflow 为 `e8c83c84c2e247b0b5abb5a2`，模型为 gpt-5.6-sol、low reasoning，实际调用 ID 为 `ac3099609f8446019a2ccb42`。

模型返回 v2 Goal，signing_key_available=false；没有返回协议代码或动作计划。主链随后以 `signature_goal.signing_key_unavailable` 拒绝，任务状态 failed，没有为该 workflow 创建 Tamarin evaluation。这里 failed 是符合负例预期的拒绝，不是生成了通过证明的协议，也不能计入正向成功率。

调用退出码 0，耗时 120.625082 秒，输入 15,928 tokens、输出 109 tokens，总计 16,037 tokens。原始事件记录包含四次 WebSocket 重连及最终切换 HTTPS，随后 turn.completed；并非全程无传输异常，但最终调用没有超时。原始 prompt、schema、events、last-message 和 call-record 保存在后台 generation-model-calls 目录，没有重复提交模型请求。

这一个清晰、研究者编写的负例支持“能力缺失可从自然语言传到拒绝端点”，不能支持一般自然语言保真或 LLM 生成成功率的结论。`artifacts/signature-key-availability-20260904/AUDIT.json` 绑定原始模型记录、正例证明、负例响应、源码及 Git 状态。正例本轮两次目标引理调用均退出码 0，最终摘要唯一 verified。临时 8790 服务在所有任务结束后关闭，未替换用户的原服务。

### 2026-09-04 追加：算子来源与实际编译输入的一致性校验

本轮检查发现，原 canonical pipeline 只检查 action_origins 覆盖率、operation_kind 和非空字符串字段，没有验证来源声明与主机算子目录一致。伪造 source_hash、把 sign_registered 标成具有真实 send 契约哈希的 send、改版本或声称算子具有证明权限，均能到达证明器解析阶段；整份组合哈希也未被重算核对。

新增失败测试复现后，主链现在强制：

- 组合 schema 必须是已知的签名算子搜索或旧 executable composition 版本；
- 组合内容必须匹配 composition_sha256；
- 来源记录所在组合必须绑定当前实际 Semantic Action Plan 和经编译的 Requirement Environment；
- 每个来源的 operator_id、版本与 source_hash 必须匹配主机目录，proof_authority 必须为 none；
- 签名原子算子的声明 IR operation 必须与实际动作种类一致；
- 显式传入 supported=false 的组合必须拒绝，不能静默退回普通计划验证。没有提供组合的直接生成基线仍可按原路径验证。

旧 executable operator 是较粗的复合算子，本轮核对其目录身份、版本和来源哈希，但没有把它们伪装成与每个 IR 操作一一对应的原子算子。签名原子路径才执行单项 IR operation 对应检查。

以上是声明和输入的一致性校验，不是历史执行身份认证。目录中的 source_hash 是契约内容哈希，不是实现文件字节哈希；真实源码哈希另存 AUDIT.json。公开哈希本身不能证明某个动作历史确由特定进程执行，也不能替代编译器 refinement、Tamarin 或独立保真审查。

#### 回归与真实验证

新增测试覆盖伪造契约哈希、使用真实但错误的算子契约、错误版本、伪造证明权限、错误组合摘要、未知 schema、伪装成旧组合、套用不同动作计划、套用不同需求，以及不支持组合的静默降级。核心缺口均先观察失败，再加入校验。

在 `artifacts/signature-provenance-integrity-20260904/run2/` 使用最终代码重跑两份逐字节保留的候选：

| 回归案例 | Rule Seal | executability | 认证性质 | 有限结构化三端点 |
|---|---|---|---|---|
| Goal v2 + interleaved 搜索 | 4/4 | verified | injective verified | 通过 |
| 旧固定签名骨架 | 4/4 | verified | injective verified | 通过 |

四次目标引理调用均退出码 0、输出未截断、最终目标摘要唯一 verified。使用 Tamarin 1.12.0 / Maude 3.2.1，门限 180 秒。run1 是收紧不支持组合分支之前的回归，保留不覆盖；最终结论使用 run2。

另将 Goal 候选的签名动作来源哈希改为全零，并重新计算组合内容哈希，保存为 `forged-composition.json`。最终主链即使配置了真实可用的 Tamarin，也在调用 Rule Seal/证明前以 operator.contract_mismatch 拒绝；证据位于 `negative/forged-source-final/result.json`。这是来源完整性负例，不是协议攻击轨迹。

`AUDIT.json` 绑定最终源码、输入、实际证明结果与负例。两份正例是兼容性回归，不能被计作新的协议族、LLM 成功率或 CEGIS 修复效果；本轮没有模型调用。

本轮仍未完成：把 bind_identity / bind_context 从现有绑定约束标注提升为完整可组合的类型化操作；将 host_setup 中的 derive_public_key 纳入可搜索实例；细化目录端口的机器可读类型与来源条件。这些缺口已经识别，但本次一致性校验不能冒充它们的实现。完整试点目标继续保留。

最终回归扩展至十一文件，261 passed（97.24 秒），`git diff --check` 通过。未启动或替换用户已有前后端服务。

### 2026-09-04 追加：实际身份与上下文绑定算子内核

本轮将两个名字落实为 Semantic Action 层的可执行操作：

- `bind_identity(transcript_ref, identity_ref, output_ref)`：输入分别是本地可用的 Transcript 和 Agent，输出实际二元项 `<transcript, identity>`。
- `bind_context(transcript_ref, context_ref, output_ref)`：上下文限定为本地可用的 Request、Payload 或 SessionId，输出实际二元项 `<transcript, context>`。

两者均要求新输出为 Transcript，并与主机声明的有序 semantic_relations 对应；不能原地覆盖输入、不能从未获得的字段构造、不能将私钥或验证能力冒充普通上下文。绑定本身只构造项，不产生认证权限。嵌套结构不被静默扁平化。

同步覆盖模型操作 schema、类型检查、来源依赖、跨步骤 continuation 预检、接收项与本地重构的别名冲突，以及局部生产者重排修复。新增测试首先观察 unsupported_operation；进一步观察到重排不认识新生产者、continuation 诊断遗漏新操作输入、别名冲突被归入普通重复绑定，然后补齐对应路径。测试夹具最初误用数组代替 relation 映射，已修正；该错误不计作生产缺陷。

#### 实际 Tamarin 证据

证据目录：`artifacts/signature-binding-kernel-20260904/`，包括冻结输入、每次运行的模型、逐规则检查、原始证明输出、AUDIT.json 与复现说明。

两份手写夹具都构造 `<<<alice_id, challenge>, bob_id>, context>`，由 Alice 签名，Bob 使用本地 challenge/context 重构并验签，最后消费线性 pending state。request 的 context 是 Bob 初始持有的请求；sessionid 的 context 由 Bob 新鲜生成，并在网络消息和 pending state 中传递。

| run2 夹具 | Rule Seal | executability | injective agreement | 严格三端点 |
|---|---|---|---|---|
| request | 5/5 | verified | verified | 未通过：缺保真审查 |
| sessionid | 4/4 | verified | verified | 未通过：缺保真审查 |

所有四次目标证明均退出码 0、未截断、最终摘要目标唯一 verified；逐规则检查均为本轮调用，cache_hit=false。工具链为 Tamarin 1.12.0 / Maude 3.2.1，外层门限 180 秒，derivcheck 120 秒；源码、输入输出和工具二进制摘要见 AUDIT.json。

run1 的 request 夹具错误地用 fresh_value 生成 Request，被 `type.not_fresh` 在调用 Tamarin 前拒绝。保留原始输入及失败结果；run2 改成显式角色初始知识。sessionid 输入未改，但同样重新执行了证明。不能将这个研究者修正夹具的过程称为自动反例修复，也不能将这些手写实例计入搜索器或 LLM 的生成成功率。

#### 尚未完成的原目标

本轮没有更改 Goal 搜索的平面 transcript 构造方式，没有把旧算子目录中的虚拟绑定约束改写成新操作，也没有让独立知识重放器审查新的分阶段构造。因此没有签发保真证书，两个结果均保持 `semantic_fidelity_required`、accepted=false。

下一步需要在搜索语法中枚举真实的分阶段绑定构造，同步版本化来源契约和独立重放审查，再跑实际 canonical CEGIS。derive_public_key 的可搜索实例、其余负向需求、同信息预算对照、完整 refinement 仍保留为未完成义务。此次算子内核进展不替代完整目标。

本轮十一文件回归：274 passed（98.01 秒），包括新增 13 项绑定相关测试；`git diff --check` 通过。没有创建新后台服务或调用 LLM。

### 2026-09-04 追加：分阶段绑定接入 Goal 搜索与真实主链

在上一节算子内核之上，新增 `transcript_construction_order`，可显式枚举 flat/staged 两种有限构造方式。历史默认仍为 flat，不重新解释旧实验；CLI 可用 `--transcript-construction staged`，API 接收同一构造选项。没有新建另一套证明或成功判定管线。

staged 模式先用签名者身份和 challenge（无 challenge 时用首个业务输入）构造二元种子，随后将身份、上下文逐项加入。每个绑定都是独立 KnowledgeDerivation：输入必须已知，输出是新的有类型中间 transcript，真实参与本地调度、跨规则状态携带和消息搜索。双方各自构造同构但局部引用不同的树。测试禁用了旧完整 vertical slice 和旧 challenge-response 分类器，仍能合成。

这里的种子选取、剩余字段顺序和左关联形状仍是宿主语法政策，不能称为任意树形结构搜索。新增 flat/staged 枚举改变实际项结构，但不改写被冻结的事件参数和安全性质。默认 Web 选项未切换；本轮通过共享 Web 后端/API 和 CLI 执行，尚未新增专门的前端选择控件。

实际绑定动作使用 `signature-atomic-operator/2.0` 来源契约，契约显式约束 Transcript、Agent、Request/Payload/SessionId 端口和输出关系。旧 v1 契约保留；用旧虚拟绑定契约冒充新 bind 动作会被 canonical provenance 校验拒绝。

独立保真审查更新为 v9：不调用生成器，递归解释有限 transcript 树，拒绝环、缺失项和超限展开；比较完整嵌套结构而不是只有叶集合；按“算子、角色、输出”重放重复使用的绑定原语。签名与本地重构必须具有相同结构，知识来源、动作投影、冻结目标和 continuation 检查仍保留。这仍是研究者控制的结构化检查，不是完整语义 refinement 或外部专家审查。

#### 五个需求级实例

沿用现有 `configs/signature-goal-pilot-20260904.json`，输入未加入协议拓扑或参考模型，显式选择 staged + interleaved。证据在 `artifacts/signature-staged-search-20260904/full5/`。

| 任务 | 消息数 | 实际绑定动作数 | Rule Seal | 独立审查后有限三端点 |
|---|---:|---:|---:|---|
| possession | 2 | 2 | 4/4 | 通过 |
| prior-request | 3 | 4 | 6/6 | 通过 |
| session-context | 2 | 6 | 6/6 | 通过 |
| login-notification | 3 | 4 | 6/6 | 通过 |
| bilateral-inputs | 3 | 6 | 7/7 | 通过 |

五项均第一候选通过 executability 和 injective agreement，未激活 CEGIS。原始 workflow 保持 awaiting_fidelity；单独的 v9 审查签发候选绑定证据，并重新执行 Rule Seal 与完整证明，结果为严格 5/5。没有把后来的审查证据倒填成原始 workflow 当时已通过。

这不是对平面构造的成功率优势证据，更不是 LLM 成功率实验。历史平面构造也有通过结果；本轮是有限语法能力扩展及主链接通验证，模型调用和 token 均为 0，没有 RAG。

#### 分阶段绑定下的实际反例重试

另使用 `configs/signature-staged-binding-cegis-probe-20260904.json`，显式声明可用签名密钥，并故意先探索可复用状态。workflow：`f62c2b507f0b43c9b14fa4de`。

- 首候选 `2ec351c4aad73d40`：可执行，但 HostInjectiveAgreement 被真实 Tamarin 否定。模型 SHA256 为 `bf5508c85b5e2d01904274309ac8126ca0b263d84a9d3410a5789cc644de21de`。
- 主链根据该攻击结果生成精确候选阻断，而非宣称发现普适根因。
- 后继 `3f9b428ca8b402fe` 使用线性 continuation，两项证明通过。模型 SHA256 为 `7997aeb94f456b758e4797c4895b6cb9c1e4cdf44daafc565c7c87537afff54b`。
- 两轮 typed IR 的 security_goals 和 requirement_events 完全一致。一次 CEGIS 激活、两轮验证记录；最终候选经 v9 签名审查和重新证明后严格通过。

攻击摘录 SHA256：`1a6413ae4398f6ad57336c7cec0cd587ddbda6980900092723237d2544bb386d`。保留实际失败证明输出和规则 case 序列，但不将其称为已经完整 refinement 的 Tamarin 内部攻击轨迹。

该探针是 session-context 需求的受控状态复用试验，不是第六个独立协议任务。它证明分阶段绑定与现有 CEGIS 兼容，不证明系统已从反例自动发明新的绑定修复。

#### 回归、复现与剩余工作

最终十二文件回归 292 passed（101.56 秒），JUnit 证据在 `artifacts/signature-staged-search-20260904/regression.xml`。新增覆盖真实绑定构造、禁用完整模板、两种结构共享冻结目标、v2 来源和 v1 冒用拒绝、独立树结构审查、伪造端口/输入/关系拒绝，以及 API/CLI 选项组合。复现命令和边界见该目录 README.md。

本轮仍未完成 derive_public_key 的可搜索实例、Goal 层剩余负向约束、同信息同预算 A/B/C/D 对照、完整 Python→Lean / 攻击图→Tamarin refinement，以及更广的树形和协议语法。完整试点目标继续保持未完成。

### 2026-09-04 追加：真实公钥派生、传递与身份约束验签

新增路径 `public_key_mode=derived_pinned` 已在共享 canonical API/CLI 上实测。签名方通过独立 derive_public_key 操作从所属私钥派生公钥；知识搜索将该值纳入推导、状态携带、网络传递和验签依赖。验证方实际用收到的公钥验签，并以 Eq 约束将其绑定到可信注册公钥。独立派生规则的测试确认它需要私钥，而不是仅从注册表读取公钥。

新增原子来源契约 v3、Goal 结构化审查 v10；旧版本保留。验证方不能把网络来源本身当作身份信任，签名方之外的角色不能使用该私钥派生公钥。此路径通过显式选项启用，默认仍为 registered；不声称系统自动合成 PKI、证书链或公钥信任机制。

实际证据在 `artifacts/signature-derived-key-20260904/`：

- full5：沿用五个需求级任务，staged + interleaved + derived_pinned；消息数分别 2、3、2、3、3，单轮 Rule Seal 数分别 5、6、7、7、7。原始主链五项均通过两项证明，随后单独结构化签名审查及新一轮全链验证达到有限三端点 5/5。
- pin-mutation：只从 possession 编译后 DSL 删除收到公钥与注册公钥的相等检查，Property AST 不变；真实 Tamarin 结果为 executability verified、injective agreement falsified。原始日志出现攻击者 c_sign/c_pk 构造，证实仅验签而不绑定身份会接受攻击者密钥。这是研究者控制的编译输出故障注入，不是合法 Action Plan，也不是自动发现修复。
- cegis：公钥派生路径下，受控持久状态首候选 `5040e3de66b985a6` 认证失败；真实反例触发精确候选阻断，线性候选 `c6527fd4ed508d52` 两项证明通过。两轮安全目标及需求事件不变；单独 v10 审查及重跑后严格通过。此探针不计为第六个独立任务。

全轮没有 LLM 或 RAG 调用，因此不能称为 LLM 成功率提升。五个任务的首候选均证明通过，只有另设状态复用探针激活一次 CEGIS。结构化审查由研究者控制，不是外部专家自然语言保真认证。未将后置审查倒填为原始 workflow 当时已通过。

本轮十五文件回归合计 314 passed（两次完整测试命令分别 277 / 37）；JUnit、源码和证据摘要、工具链及复现命令均保存在该目录。使用现有 Tamarin 1.12.0 / Maude 3.2.1，未重部署或重跑旧实验。

仍需完成 Goal 层其余负向约束、同信息同预算 A/B/C/D 实验、实际 LLM 能力测量、更一般的消息/状态/事件搜索及完整 refinement。此次推进解决公钥派生操作真实参与搜索与验证的问题，不代表完整自主生成目标已经完成。

### 2026-09-04 追加：Goal v3 显式负向需求与独立拒绝检查

当前模型侧需求契约更新为 signature-goal/3.0，新增必填 commit_order、anonymity_required、unavailable_verifier_fields。后者只引用 agreement_fields 中的必要输入，不是一般保密策略语言。模型必须记录矛盾需求，不允许提取时自行“修好”；人为提供的历史 v1/v2 输入仍保留原语义，但新模型响应不能降级至旧版本。

五类负向任务现在均可通过结构化 Goal 表达并得到明确结果：先 Commit 后验签、禁止 freshness 的注入认证、验证方无法获得必要 agreed 输入、无签名私钥，均返回相对于当前语法的 unsatisfiable_in_grammar；无匿名身份机制的匿名要求返回 unsupported。预算耗尽另行标记。这些是宿主契约决策，不是 Tamarin 或 Lean 的一般不可能性定理。

测试先暴露了两个实际集成缺口：三个重新贴标签并重算摘要的负向候选能通过旧审查；五个模型提取后被拒绝的 Goal 没有保存在任务输入。新增 v11 独立审查检查负向要求，任务记录保留被拒绝 Goal、摘要及完整 admission 结果。修复后相关测试通过；此处模型响应由测试夹具注入，不计为实际 LLM 测量。

实际证据在 `artifacts/signature-goal-v3-20260904/`。新 v3 正例配置复用五个既有任务，真实主链两项证明 5/5，随后独立结构化签名审查及重新运行完整证明，有限三端点 5/5。另五类负向 Goal 通过真实 HTTP 入口提交，均以预期诊断拒绝，未建立负向模型。无模型调用、无 RAG、无 CEGIS 激活，不将此结果描述为新协议或 LLM 成功率提升。

十六文件回归 336 passed（131.86 秒）；原有模型、目标和历史产物未覆盖。此轮补上了五类负向需求的结构化入口和失败审计，但自然语言提取准确性、同信息同预算基线、完整自主搜索范围与 refinement 仍待完成。

### 2026-09-04 追加：历史对照汇总纠错与比较资格限制

核查四组实验输入发现：A 只接收自然语言，B 接收完整声明拓扑，C/D 接收冻结语义。它们不能作为同信息输入、同审查条件的公平效果比较。原始研究记录保留；新的描述性汇总在 `artifacts/signature-comparison-audit-20260904/COMPARISON.md`，JSON 明确设定 effect_comparison_admissible=false。

同时复现并修复了汇总器缺陷：两项边际通过数的 min 不是同一样本两端点交集；只信 strict 标签或总数可掩盖缺失证明；重复、缺失和错位任务记录没有拒绝；报告正文及 supported_claim 写死了五项成功。现在逐 case_id 检查记录并进行布尔合取，独立审查记录还要求审查与签名验证标记以及重新证明结果。已有输出路径直接拒绝，避免覆盖历史产物和本累积研究文档。

重新读取同一批历史记录后，A 机器两端点仍为 3/5，B/C/D 仍为 5/5；后置结构化审查记录严格端点分别为 0/5、5/5、5/5、5/5。此次数字恰好不变，不代表旧公式正确。结果不能用来声称 LLM 被搜索器击败，也不能声称 CEGIS 带来成功率增益。

本轮仅汇总与核对历史证据，没有新 LLM 或 Tamarin 调用。已核对十份源报告摘要和十五份历史严格结果的端点及模型摘要；汇总器本身不是证明器或证书验签器。公平四组实验的同输入适配、总预算冻结、统一独立保真评价仍未完成。

相关专项测试 29 passed，完整十七文件回归 345 passed（122.85 秒）；JUnit 记录与本轮审计文件位于上述目录，`git diff --check` 通过。

### 2026-09-04 追加：固定模板基线改为 Goal-only 输入

新增独立 B 组适配器 compose_signature_goal_fixed_baseline，让固定模板也接收与搜索组相同的 v3 Goal，而不再提前接收目标消息拓扑。适配器只复用需求 elaborator，不调用图搜索或知识搜索；禁用这些搜索函数后仍通过五样例测试。原固定 composer 未替换，模板自身选择 verifier challenge、flat transcript、registered key、线性 pending state，按显式需求附加前置请求或最后通知。这些是基线的固定先验，不是自主发现。

固定基线 CLI 增加 --signature-goals，继续调用唯一 semantic_action_pipeline，输出公开 Goal 及其摘要，与派生模板环境分开保存；拒绝已有输出目录，未覆盖历史样本。对匿名、早 Commit、无密钥、必要输入不可得、无 freshness、超出固定消息预算或 legacy composer 不支持的 noninjective 目标，返回 unsupported，不修改需求换取通过。

实测目录 `artifacts/signature-fixed-goal-20260904/full5`：五个 Goal 与上一轮 v3 搜索输入逐项相等；五项全部通过真实 Tamarin 可执行性及注入认证证明，Rule Seal 分别 4、6、6、6、7 条。严格端点保持 0/5：尚未接入方法无关的 Goal 保真审查，没有伪造搜索 witness 或使用模板自审签发证书。

本轮零 LLM/RAG 调用，不是完整公平对照，也不证明搜索优于模板或生成成功率提升。下一步需将 Goal 保真审查与搜索 witness 审计分离，使 A/B/C/D 由同一目标评价器判定，再接入同输入 LLM 基线及统一预算。

专项回归 105 passed，完整十八文件回归 359 passed（122.57 秒）；原始十次目标证明与二十九次未命中缓存的 Rule Seal 均核对通过，源码、输入与模型摘要见该目录 AUDIT.json。

### 2026-09-04 追加：共同 Goal 评价器与两组重新验证

新增方法无关的有限结构化 Goal 评价器 signature_common_goal_review：只以冻结 Goal、实际环境和动作计划检查角色/信任、消息要求、密码绑定、状态生命周期、冻结安全目标和威胁假设，不读取搜索 witness 或调用生成器构造参考答案。原有搜索专用审查保留，不再用于给固定模板伪造搜索证据。评价器仍依赖现有编译器和有限接口约定，不是完整自然语言语义证明，也不是 Python/IR/Tamarin refinement。

审查工具新增 goal_common 模式与独立 source-dir，要求新输出目录，缺少公开 Goal 时失败关闭。审查拒绝不签名、不调用 Tamarin；成功计数要求同一样本的审查、签名、可执行性、安全性质、accepted 和 verified 状态共同满足。

本轮产物：artifacts/signature-common-review-20260904。对上一轮固定模板与 v3 搜索产物分别进行同一评价器审查和新的完整 Tamarin 验证，两组均为有限三端点 5/5。真实执行二十次目标证明、六十一条未命中缓存的 Rule Seal。核对原 Goal 两组相同、模型与源产物摘要不变、原输入清单摘要不变，重新验证十份 Ed25519 签名及报告绑定。既有实验结果未覆盖，新的后置审查结果不倒填旧 workflow。

新增共同评价器及 CLI 测试共 36 项；连同原回归合计 395 passed（368 + 27），JUnit 保存于新产物目录。工具链仍为 Tamarin 1.12.0 / Maude 3.2.1，二进制摘要重新核对。没有 LLM/RAG 调用，也没有新反例修复。

结论限于两种方法现有五样例可接受同一结构化审查。两组均通过不能证明搜索更优，研究者签名不能替代外部专家审查。同输入 LLM 适配、统一总预算、完整 A/B/C/D 前瞻性实验、更一般的事件/状态/图搜索及 refinement 仍是未完成义务。

### 2026-09-04 追加：冻结 Goal 的 LLM 设计入口与 schema 丢失修复

canonical API 新增现有 signature_goal 与 executable_operator_mode=false 的组合路径，拒绝模板 RAG，不调用签名搜索器，也不提前填充需求环境。模型先设计公共 Requirement Semantic Plan，再输出动作计划；两个初始请求均携带冻结 Goal 和公开接口命名约定，无完整目标动作计划。共同结构化 Goal 检查绑定实际候选，保留格式/类型错误原诊断；弱化目标不能成为原 Goal 的成功。API 输出共同审查结果，重试保持原模式，外部签名提交按直接动作来源重新验证。

LLM 基线运行器支持 --signature-goals，锁定公共请求与配置摘要；不同输入拒绝恢复，已终结 workflow 不重新提交。尚未实现完整四组统一总预算，这不是正式公平消融。

开发探针目录 artifacts/signature-goal-llm-adapter-20260904。live1 使用真实 gpt-5.6-sol/low，两次调用 34,601 tokens，严格 0/1，无 Tamarin 证明。实际动作输入没有传递动作 schema，模型返回自拟 transitions/actions；主机报 semantic.fields。根源为适配器将含可选字段的 schema 退回 result_json 字符串封装后，仅发送封装格式而遗漏原 schema。已通过失败测试复现并修复：字符串封装额外传递去除私有注解的 result_json_schema，不降低主机验证要求。

live2 在独立目录使用修复后的源码重跑相同 Goal。实际动作提示词包含 schema_version/protocol_id/steps，未携带 RAG 模板。前两次调用 37,497 tokens，越过格式关；首轮语义检查报 scope.receive_fresh_conflict，即同一 transcript 标识同时作为接收值与本地构造值。随后进入第三次模型修复调用。本段记录的是中间诊断，终态以 live2/REPORT.json 为准，未完成运行不可计为成功。

本轮完整回归曾通过 408 项；最后签名提交路径修正后的新增/提供者专项 13 项及现有 API 回归 52 项另行通过，原始 JUnit 均保存。PROBE-VERSIONS.json 区分两次探针实际加载的源码摘要，失败探针未覆盖。没有据单个开发探针声称成功率提升，完整试点仍未完成。

### 2026-09-04 追加：局部修复后的跨层重新分派

前一节 live2 最终为 rejected：三次真实模型调用、57,331 tokens、严格 0/1，未进入 Tamarin 证明。局部补丁将 scope.receive_fresh_conflict 改为 requirement.transcript_alias_collision，但 cross_layer_feedback 为空。旧工作流仅依次走一遍需求层、全局层和局部层，局部修改暴露出的新需求层错误没有再次分派。

现有三个修复处理器外新增重复分派，并保留各层原有预算、计数器和失败指纹。相同环境、候选、状态和诊断再次出现即停止，不通过清零计数器延长模型预算。两个测试使用真实编译器重现上述诊断链，分别验证修复后进入保真门槛及重复失败停止；模型和外部证明边界为测试替身，不计入真实生成率。完整回归 410 passed（138.21 秒），本次再次执行专项测试 2 passed（8.17 秒）。

独立开发探针目录 artifacts/signature-repair-dispatch-20260904，原 Goal、gpt-5.6-sol/low 和 180 秒单引理预算不变。前三次实际调用再次出现同一初始作用域失败，并完成局部补丁；系统随后实际进入 requirement_semantic_plan_cross_layer_repair，而非终止。该观测证明重新分派已在真实模型调用中激活，尚不证明最终协议成功。终态及后续调用以该目录 live1/REPORT.json 和原始调用记录为准。LAUNCH.json 记录本轮加载源码和输入摘要，旧失败产物未覆盖。

本探针终态为 failed、严格 0/1，未生成 Tamarin 模型或调用目标证明。第四次模型调用新增 ReaderLocalSignatureTranscript，消息、状态及 security_intents 与原候选一致，主机接受需求层补丁；第五次动作重新生成返回的 result_json 内部 JSON 不合法，主机拒绝。调度修复生效不能等同于端到端生成成功。

同时发现并复现失败调用漏计：原 live1/REPORT.json 写入 4 次、76,304 tokens，但五份原始调用记录实际合计 5 次、96,673 tokens、651.416507 调用秒。提供者在抛出解析异常前已记录第五次调用，server 仅在成功返回时同步账本，导致终态汇总遗漏失败调用。现改为 finally 同步；四类负例（非法 JSON、超时、非零退出、违规工具调用）先全部复现漏计再修正，并验证预算拒绝不增加实际调用。原探针报告未覆盖，独立 FINAL-AUDIT.json 保存成本勘误、原始记录和摘要；探针加载版本与之后的统计修复版本明确分开。

最终专项 19 passed，完整回归 414 passed（145.86 秒）。已重新核验 41 份产物和 5 份源码摘要，git diff --check 通过。本轮自建临时后端已在探针终结后关闭。下一项仍是保留失败证据和总调用预算的结构化响应错误恢复；JSON 字符串封装内的格式错误没有在本轮被修复，也没有手工修补后宣称模型成功。完整四组前瞻性比较与原始自主合成目标继续保持未完成。

### 2026-09-04 追加：受预算约束的格式恢复与直接工作流审查入口

模型提供者新增专门的响应格式异常路径。只对收到的 JSON 语法或响应封装错误最多重试一次，共享原始阶段时限与工作流总调用预算。重试保留原始请求和 schema，仅附加格式诊断，不手动补全 JSON、不提供正确动作序列、不跳过后续编译和安全检查。format_retry_of 关联失败调用；response-validation.json 绑定原始回复摘要。进程非零退出、整体超时、违规工具调用和缺失最终输出文件不触发这条重试路径。

格式恢复相关测试先出现四个预期失败；实现后连同提供者和调用记账测试 22 passed。额外测试验证恢复后的非法动作计划仍被真实主机编译器拒绝。原失败探针与其统计勘误未覆盖。

共同保真审查工具新增 --source-kind workflow，仅适用于 goal_common 模式。它读取直接 LLM 工作流实际环境、最终动作计划和独立公开 Goal，要求源工作流已冻结、两份 Goal 一致、动作计划存在；不回退读取旧搜索产物，不伪造 operator_composition。保真审查与后续签名/重新证明仍调用同一主链，性质不因来源为 LLM 而放宽。四个新增测试先复现入口缺失，修正后共同审查专项合计 40 passed；证明边界为测试替身，不能计为真实模型成功率。

最终完整回归 429 passed（144.72 秒）。新开发探针 artifacts/signature-format-recovery-20260904/live1 使用同一个 possession Goal、gpt-5.6-sol/low、7 次总调用上限和 180 秒单引理预算；真实终态以该目录最终报告为准。这些工程修复不替代正式同信息同预算盲测、独立专家审查或完整 refinement。

本探针最终进行了五次真实调用、96,634 tokens，没有激活格式重试。因此不能将本轮与前轮差异归因为格式恢复机制。新的候选已通过真实可执行性和注入认证证明，但旧共同评价器拒绝 cryptographic_bindings_preserved，原始 workflow 保持 rejected、严格 0/1；其顶层 security_goal_proved=false 是保真审查的否决，原始 evaluation-003 中两个 Tamarin 引理均为 verified。

拒绝原因是共同评价器只接受对本地 transcript 引用验签及固定比较方向。实际候选在同一条规则中先 Eq(local, received)，再验证 received 上的签名；在明确的相等守卫下，verify(sig,local,key) 与 verify(sig,received,key) 可由相等代换联系起来。官方 Tamarin 手册的 Equality restriction 说明支持这一局部论证；它不是完整轨迹 refinement。新增测试分别覆盖两个方法、两种验签输入、两种比较方向，以及自比较、缺失比较和过晚比较负例。首次修正对预先构造并通过线性状态携带的本地值过于严格，回归暴露后保留既有合法来源检查；比较和验签仍必须位于同一规则。

共同评价器更新为 1.1。原探针结果没有改写；单独在 posthoc-review 目录对原候选执行新的研究者控制结构化审查、Ed25519 签名和完整重新证明，有限三端点 1/1。模型摘要 11025c4fc32215c3b2b3d32afcf43f7bebfd1a297ea6ac6272b476d182780d13 与原始生成模型一致。四条 Rule Seal 均非缓存通过，两个引理均 exit 0 且 verified；重新构建实际候选绑定后验签通过，审查报告和原始源文件摘要也核对一致。

最终专项 57 passed，完整回归 440 passed（142.72 秒）。FINAL-AUDIT.json 记录 58 份产物及当前源码摘要，TESTS.json 记录测试证据。该后置通过结果不能回填原始生成成功率，不能证明格式重试有效，也不能作为未冻结四组实验的因果效果。其意义是实际 LLM 候选现已能经同一有限 Goal 评价器和真实 Tamarin 证明得到完整证据。广泛签名结构搜索、公平前瞻性比较、独立专家保真审查与完整 refinement 仍未完成。

### 2026-09-04 追加：canonical C/D 开关与真实配对验证

新增 operator_cegis_enabled 布尔开关，覆盖公开选项、持久化恢复与重试。C 组关闭后不再被 Tamarin 反例隐式带入下一轮搜索；D 默认保持最多四轮。CLI 的 --disable-cegis 进入冻结请求摘要，各模式均拒绝在已有输出目录更换组别或输入。八项新增测试先失败后通过，相关回归两批共 448 passed，前端类型检查通过。

独立目录 artifacts/signature-canonical-cd-ablation-20260904 保存运行前协议、源码和输入摘要、原始工作流、攻击与证明、共同 Goal 审查 1.1 及签名回归。五项既有正向任务的 C/D 均经真实重新证明取得有限三端点 5/5，反例激活均为 0，逐任务最终模型摘要相同；因此没有观察到这五项上的 CEGIS 增益。

分开的可重放状态探针中，C 保留第一轮的 HostInjectiveAgreement falsified，最终 0/1；D 根据同一攻击排除同一候选，第二轮通过，审查与签名回归后 1/1。两组首候选、composition 和攻击摘要相同，配置只差反馈开关。该探针说明闭环在这一已知失败模式下真实工作，不证明泛化的根因识别或整体成功率提升。

十二个工作流均无模型调用。记录中的生成与后置回归验证调用合计 204 次，无超时、unknown 或 tool_error；没有把原始缺少保真证据的工作流回填为成功。11 个通过审查的候选均重新构建绑定验签、确认模型未变。详细成本、审计中的派生 input 比较修正和范围边界见该目录 FINAL-RESULTS.md。完整 A/B/C/D 同版本实验、负向任务、独立专家审查和完整 refinement 仍未完成；原有 8788 服务未替换。

### 2026-09-04 追加：冻结四组新运行（进行中，非最终结果）

目录 artifacts/signature-four-arm-frozen-20260904 冻结了同一五项正向 Goal、四组预算、共同审查 1.1 和 153 份源码/输入摘要，启动 20 个新运行单元，不复用此前结果。A 明确为直接结构化 LLM 生成加既有有界诊断修复，不声称无反馈生成；B 固定模板，C 关闭反例反馈，D 开启反馈。各组实际预算不同，记录实际成本，不将系统比较解释为同成本纯算法因果实验。

运行前修复两项评分入口问题：B strict 不能只看 accepted，必须同时确认 verified 和三端点；C/D 脚本必须核对后端明确返回的反馈开关，并拒绝将存在阻断约束或多轮验证的记录标为 C。新增 12 项测试中 11 项先失败，修正后相关回归共 460 passed。原 HTTP 测试替身补齐 options 字段，生产校验保持失败关闭。

B 原始五项均通过真实两个目标证明，严格端点因缺签名保持 0/5；单独 B-review 共同审查、签名与真实重新证明后有限严格端点 5/5，已重建候选绑定并确认模型摘要未变。A 已真实调用 gpt-5.6-sol/low 并继续动作生成，C/D 后续任务与 A 共享执行锁排队。当前没有完整四组结论，运行接续与未完成项见 RUNNING.md；源码和预算在本轮完成前不得修改。

### 2026-09-04 追加：冻结实验期间的切片接口离线审计

未修改本轮运行代码。对上一轮真实重放攻击重新编译并核对模型摘要后，发现旧攻击图 API 与新编译器 Property AST 不兼容：旧接口读取 lemma_name/action，而编译器提供 id/formula_ast。直接拼接时没有识别任何受保护性质事件，文本 case 又未覆盖 Commit 规则，导致切片遗漏 witnessTransition003。

离线从实际目标公式 action 节点提取 Event_HostInjectiveAgreementRunning/Commit，建立旧接口的只读事件视图后，该规则被纳入；结合 tamarin_plan 的显式规则转换映射和原 action_origins，得到 15 个操作关联。范围覆盖所有三个协议转换，无选择性或唯一根因声明，Setup 规则单独标为主机生成，未伪造其生成动作或回滚状态。完整复现与哈希在 artifacts/signature-attack-slice-adapter-audit-20260904/REPORT.json，生产适配及 fail-closed 测试仍待冻结实验结束后实施。

同目录 NEGATIVE-GRAMMAR-AUDIT.json 保存当前搜索器对五个显式负向 Goal 的实际运行：四项 unsatisfiable_in_grammar、一项 unsupported，无候选输出、无 Goal 改写、无证明权限。未运行 Tamarin 或 LLM，不解释为全局不可能性证明，也不计入四组正向实验。

### 2026-09-04 追加：冻结四组实验的首个 A 终态

A/possession 已 failed，原始六次调用均为 codex_app_cli、gpt-5.6-sol/low，合计 117,086 tokens、777.013654 模型调用秒；工作流 790.184692 秒。前两项主机诊断为 scope.receive_fresh_conflict 与 requirement.transcript_alias_collision。跨层修复后的第五次动作生成与第六次格式重试都返回结尾不完整的内嵌 JSON，故按冻结策略终结，不增加重试或手工补全。

通过字节一致的逐案例视图，将最后保留的真实候选交给同一共同 Goal review 1.1，结果仍因 transcript_alias_collision 被拒绝，未签发证据、未调用 Tamarin。原始与后置严格端点均失败；这是生成/修复失败，不是目标引理被证伪。A-case-reviews/possession-AUDIT.json 核对六份原始调用账本、包括失败格式重试的 token、45 份源/证据摘要，以及原样复制的评分视图。A 控制器已继续 prior-request，其他样本还在运行或排队，不能给出四组整体结果。153 份冻结源码/输入摘要未变。

### 2026-09-04 追加：第二个 A 失败样本与模板调用隔离审计

A/prior-request 已因首次动作输出及一次格式重试的内嵌 JSON 非法而 failed，三次真实 gpt-5.6-sol/low 调用，59,212 tokens、413.288476 模型调用秒，工作流 430.34986 秒。没有留下动作计划，故后置评分明确记 not_reviewable_missing_candidate、review_performed=false，未补造候选、签名或 Tamarin 结果；成本与 22 份证据摘要在 A-case-reviews/prior-request-AUDIT.json。A 已继续第三项，两项已终结合计 176,298 tokens，不能作为全组总成本或密码学能力结论。

另在独立进程对两个已知完整模板代码对象建立调用守卫，两个直接调用正控制都被拒绝。保持守卫时五个正向 Goal 仍可搜索并实际编译，两次搜索摘要一致、未改 Goal，消息数 2/3/2/3/3、算子数 15/19/15/17/19，结果在 artifacts/signature-template-entrypoint-audit-20260904。该检查只证明未执行已知完整模板入口，未物理删除兼容导出、未证明无隐含协议先验或任意拓扑泛化；没有新 LLM/Tamarin 调用，不纳入四组成功率。

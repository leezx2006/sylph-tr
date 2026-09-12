# 签名认证有限算子合成试点：最终逐项验收

## 结论与范围

依据用户附件 `fa0fca3f-c15a-446f-b3f3-a7acc3eb50e3/pasted-text-1.txt` 的原始十二节要求验收，
不是依据后来生成的简化提示词。该有限签名认证试点的实现、指定任务、反例闭环、主链接入及对照报告已交付。
以下给出逐项证据和不可扩大的边界；不以测试数量代替密码学证明。

系统能在固定双角色、普通签名、可信且未妥协签名密钥、主动网络攻击者和有限搜索语法内，
搜索消息传输、挑战来源、transcript 构造、规则间状态及认证事件调度。它不是任意协议发明器。
三端点中的保真依赖研究者控制的有限结构审核和候选绑定签名，不是完整自然语言 refinement 或独立专家认证。

本轮验收发现并修复证明结论解析器的真实缺口：原实现只对 verified/falsified 行去重，
同一引理的 verified 与 analysis incomplete/unknown/timeout 混合输出可能被误判成功。
现先统计目标的全部两类轨迹量词摘要，再判定唯一结论；同时拒绝 verified_pending 等前缀匹配。
`parser-red.xml` 记录修复前 11 failed / 1 passed；`parser-green.xml` 记录针对性 28 passed；
修复后的相关完整回归为 **503 passed，121.64 秒**。不是整个仓库所有测试。

## 证据索引与版本边界

路径均相对项目根目录。新增本轮证据目录为 `artifacts/signature-final-requirement-audit-20260904/`，下称 F。

| 代号 | 证据 | 验收用途 |
|---|---|---|
| F | 本轮 INTEGRITY、COVERAGE-AND-RECLASSIFICATION、CLIENT-CEGIS-REPLAY、POST-FIX-INJECTIVITY、JUnit | 当前代码重放、签名绑定复验、原文任务覆盖、解析器修复、新工具调用 |
| V4 | `artifacts/signature-atomic-contract-v4-20260904/` | 五个 Goal 的真实 canonical 生成、规则 Seal、证明、独立阶段研究者审核及重证明 |
| WC | `artifacts/signature-v4-client-cegis-20260904/` | 实际前端客户端→代理→LLM Goal→搜索→审核回传；独立真实反例探针 |
| ABCD | `artifacts/signature-four-arm-frozen-20260904/` | 冻结的四组历史比较及逐样本成本，不是最新版本等预算比较 |
| TO | `artifacts/signature-template-absence-20260904/` | 物理移除完整 composer 的隔离源码验证及历史真实证明 |
| SO | `artifacts/signature-structure-holdout-20260904/` | 1–4 消息方向结构的信息隔离控制，非训练折交叉验证 |

本轮重新核对 V4、WC、ABCD 和 state-mainline 四批产物的清单：分别 143、69、550、174 份文件，全部匹配。
审计开始时 V4 的 120 份源码/配置全匹配；WC 的 130 份仅 `.env.local` 与运行时不同，
为其 TEARDOWN 已记录的 8790→8788 恢复。随后本轮仅修改生产代码 `verification/proofs.py` 的结论解析。
因此不能说最后工作区与原 FROZEN 逐字相同。

跨该解析器变更的证据：

- 当前搜索重新生成五例，与 V4 保存的 Action Plan、环境完全一致，模型摘要相同。
- 五份研究者审核重新执行，知识和状态见证重放通过；原签名对当前重新编译 binding 验签通过。
- WC 的自然语言例和反例最终候选也重新审核、验签；实际 RAG 载荷与当前闭合原子库重建结果一致。
- 新解析器重新解释 V4、WC、ABCD 中 90 条实际证明输出，仍为 89 verified / 1 falsified，无结论改变。
- 修复后另外执行三次真实 Tamarin 证明：固定诊断模型的可执行性 verified、noninjective verified、injective falsified。

上述重新解析、重新编译和验签不是新模型调用或新 Tamarin 证明；不重复计入生成样本分母。
这足以验证本轮结论解析修复未改变这些既存结果，不等于重跑了四组 LLM 比较。

## 一、目标中的八类结构选择与成功端点

| 原始条目 | 实际执行与覆盖 | 判定 |
|---|---|---|
| 消息轮数 | `signature_goal_search`→`search_knowledge_transfers` 按知识/交付义务搜索；V4 实际 2/3 消息，SO 有 1–4 消息 | 满足有限语法要求 |
| challenge 产生方 | 枚举双方来源；允许非注入、无协议 freshness 时可无 challenge；Goal 测试覆盖 | 满足 |
| 身份、challenge、session/context 的 transcript 组合 | flat/staged 构造与额外字段子集；必须绑定闭包由冻结需求及主机规则建立 | 满足；必需闭包属于人工先验 |
| 签名覆盖字段 | 合法签名仅使用已有本地字段；`reviewed_signature_components` 独立核对覆盖 | 满足 |
| 验证者获得字段的时点 | derive/transfer witness 及角色知识状态；必须先获得并本地重构 | 满足 |
| 状态创建、读取、消费 | `rule_state_search` 搜索规则边界存活字段；lowering 只采用所选计划；独立状态重放核对 | 满足有限状态语法 |
| Running/Commit 调度 | 显式本地派生动作，可与传输交错；验签依赖是硬约束，不由模型自证 | 满足 |
| freshness/replay/injectivity | 需求决定强度，搜索选择满足方式；Tamarin 决定攻击者语义下的最终成立，不允许降级 | 满足 |

`semantic_action_pipeline` 的 accepted 为保真、非空可执行性证明集合、非空安全证明集合的合取。
V4 原始五例机器两端点 5/5，但无审核签名所以严格 0/5；单独审核和重证明后严格 5/5。
审核签名不是模型自动获得的权限，原始 workflow 未被改写为成功。

## 二、九项禁止事项

1. 新路径不复制完整协议；2. 不按协议名称返回固定 Action Plan；6. 不读取完整目标答案：
   `test_signature_template_absence.py` 真正从隔离副本删除完整函数，启动新 Python 进程搜索和编译；
   角色、字段、上下文和消息数变体通过。代码仍含安全设计先验，并不声称消除所有人工知识。
3. 主试点 LLM 只提交闭合 Goal，不生成完整 Tamarin；4. 候选无证明权限，由主机与 Tamarin 判定。
5. 不接受 timeout、unknown、tool_error、解析/良构异常或缺失结论；本轮另封闭混合摘要漏洞。
7. 原 Goal/Property 保持冻结；8. CEGIS 排除失败候选后搜索，不拿正确参考模型替换。
9. 本报告仅声明有限语法能力，不宣称任意签名协议。

这些禁止项由主机接口、失败关闭测试、物理隔离、实际提示载荷和版本化原始产物共同支持，均已核查。

## 三、十七算子与完整声明

`signature_atomic_contract.py` v4 包含全部要求算子及 terminate。每项具有真实 IR 端口、引用域、
具体/依赖类型、角色/所有权条件、六类合法来源、前置条件、状态/知识/网络/事件效果、失败条件和 IR 操作映射。
来源与完整图上的可执行性由同一上下文编译器检查，静态单操作通过不授予执行或证明权限。

| 算子 | IR/执行落点 |
|---|---|
| fresh | fresh_value；新鲜值创建者与局部来源 |
| send / receive | send_message / receive_message；声明消息及本地字段可用性 |
| construct_transcript / reconstruct_transcript | build_transcript；有序、规范二元嵌套 tuple 与本地输入 |
| sign / verify_signature | sign_registered / verify_registered_signature；密钥所有权、消息类型、信任及验签关系 |
| create_state | 建立声明的线性或持久状态，保持 owner 和存储字段 |
| load_state / consume_state | read_persistent_state / consume_state；持久读取与线性单次消费分离 |
| emit_running / emit_commit | 冻结事件参数、执行角色、密码证据及时间前提 |
| emit_secret | 冻结 secret 事件及参数检查；存在实际编译正例，认证 Goal 不扩展成保密性合成器 |
| check_equality | compare_bound_field；实际 Equality 约束而非假定网络值正确 |
| derive_public_key | 真实 derive_public_key；公开派生不泄露私钥 |
| bind_identity / bind_context | 真实 typed IR 局部绑定操作 |

`test_signature_atomic_contract_v4.py` 对全部算子有正例、错误端口/类型/角色/状态模式反例和
静态合法但完整上下文重复消费被拒绝的测试。`test_signature_public_key.py` 覆盖注册密钥与派生后 pinning。
新生成动作携带 v4 action origins，canonical 重新核对映射和摘要；v1/v2/v3 历史摘要未改写。
没有把“所有算子有测试”夸大为“每个变体均有独立 Tamarin 安全证明”。原文要求的算子交付已满足。

## 四、搜索状态中的全部字段

| 原始字段 | 执行承载 |
|---|---|
| 角色知识、fresh 集合、长期密钥所有权 | typed KnowledgeFrontier 的 data/types/owners/sources |
| 已发送、可接收字段和消息边 | transfer witness 与状态规划的 network 包及接收匹配 |
| 活动状态、已消费状态 | ProtocolStateMemory 与规则边界 state frontier |
| 已构造 transcript、已验证证据、已发射事件 | data / verified / events 分离，事件不能作为网络数据发送 |
| 未满足 Requirement / Property 条件 | required_knowledge、required_deliveries、事件派生前提与冻结目标 |
| 代价与历史 | 优先队列代价、节点数、actions、候选/状态尝试及拒绝原因 |

initial_knowledge、freshly_generated、received_from_network、loaded_from_state、
deterministically_derived、cryptographically_derived 六来源在类型化前沿和状态恢复中处理。
缺来源候选在外部证明前被拒绝。独立重放测试会拒绝重算哈希后的伪造来源/状态快照。
其边界是单角色 continuation 及有限规划见证，不是攻击者全部闭包或任意并发状态机。

## 五、十四条约束逐项核对

1. 类型：typed domain、v4 接口及完整 IR 编译；2. 作用域：规则切换丢弃局部值并检查恢复。
3. 密钥所有权：派生/签名仅允许 owner；4. 消息生产消费：合法 sender、receiver、字段和接收来源闭合。
5. 状态次序：声明、创建、读取/消费及规则边界重放；6. 普通签名无恢复消息规则。
7. 验签需要可信密钥、签名与本地重构；8. Commit 的验证证据前提不能跳过。
9. 注入认证：冻结 Goal、freshness 和会话绑定检查，加完整注入引理；不能把在线检查单独称为注入安全证明。
10. transcript 覆盖：主机必需绑定关系及独立 Goal 审核；11. Property 来自冻结 Goal，CEGIS 不变更它。
12. Seal 前可推导性：完整编译产生 scoped derivability；sealer 在 passed 不为 true 时不调用 Tamarin。
13. 真实 Rule Seal：逐规则前缀检查、首个失败停止；V4 五例生成/重审共 58 次，WC 共 20 次。
14. 不支持需求明确拒绝，无自由文本回退；本轮五个负向配置再执行全部符合预期。

对应测试集中在 typed_frontier、knowledge_state_search、signature_state_schedule、signature_event_search、
signature_goal_negative_contract、semantic_action_server_adapter、operator_provenance_integrity 等本轮回归文件。
这些约束已实现并验证；Python→Lean 和完整 IR↔Tamarin trace refinement 并非本附件的独立必交项，仍是研究边界。

## 六、确定性有限搜索、预算及成本

知识传输为确定性有界优先搜索，结构设计按固定顺序枚举/轮转，再执行规则间状态规划。
同输入和配置候选顺序确定；预算耗尽与不支持区分；LLM 关闭仍可合成。确定性、预算和被阻断候选测试通过。
消息/字段与存储成本用于选择；原文所列其余惩罚为建议，没有声称全部优化或全空间最优。

当前五例单次实际合成调用的记账如下（不是整个服务工作流总成本）：

| 任务 | 消息数 | IR 操作数（含终止等操作） | 两阶段 expanded nodes |
|---|---:|---:|---:|
| possession | 2 | 15 | 33 |
| prior-request | 3 | 19 | 35 |
| session-context | 2 | 15 | 48 |
| login-notification | 3 | 17 | 49 |
| bilateral-inputs | 3 | 19 | 41 |

详细 search 对象保存在 F/COVERAGE-AND-RECLASSIFICATION.json，含知识/状态节点分项、候选单位和剪枝记录。
服务的 Goal admission 可能先执行一次搜索，随后候选搜索再次执行；每次调用的 cost_scope 不含其他调用。
没有将候选阶段节点数冒充全工作流总成本。若以后比较性能，应消除重复 admission 搜索或额外累计其开销。
这不是安全端点缺口，也不能忽略该边界声称等成本效率优势。

## 七、真实 CEGIS，而非模拟攻击回放

WC 的 `61731dba79904749ba239a29` 运行记录：

- a4e09765864b4fb6：持久状态候选，可执行性 verified、注入认证 falsified。
- 真实输出进入攻击适配和保守切片（15 动作），产生带证明与切片哈希的 exclude_candidate_graph。
- d924092e261ec7b1：下一候选采用线性状态，两证明 verified；再经研究者审核和重证明。

两轮全部引理块逐字一致，模型差异为同一 continuation 的产生/使用位置去除持久标记。
这完成了反例→阻断→下一候选→证明闭环。原文列举的多类语义阻断是可选示例，当前有效机制为精确候选排除。
不宣称对整类协议的排除完备性、唯一根因、精确回滚点（实际 rollback=null）或局部轨迹保持定理。
一个成功探针不证明总体修复率提升；正常五例 CEGIS 激活为 0。

## 八、原文五类正任务与五类负任务

不是只按配置长度计数。本轮重新搜索、编译、重放审核并核对实际签名字段和消息边：

| 原文正任务 | 对应候选与具体证据 |
|---|---|
| 单向签名 challenge-response | possession：Reader→Badge challenge，Badge→Reader 签名及 transcript |
| initiator/responder 身份绑定 | prior-request：双方身份进入签名和 Running/Commit 参数，另有先收 scope 的要求 |
| session/context binding | session-context：sessionLabel、deploymentContext 均进入实际签名和本地重构 |
| 三消息签名登录确认 | login-notification：挑战、签名应答、验证后通知三条消息；通知不是双向认证或已认证 key confirmation |
| 新鲜 challenge 的 injective agreement | bilateral-inputs：Authority 新鲜 challenge、请求/策略上下文、线性状态和注入引理 |

各例可能覆盖多类性质；五个配置是五个真实不同输入任务，不把交叉覆盖累加为更多样本。
本轮五例全部重放一致、原签名重新验签有效，对应 V4 真实证明实例，而非仅结构检查实例。

负例配置 `signature-goal-v3-negative-20260904.json` 的原始五项均保持输入不变、无候选计划：
早 Commit、无 freshness 的注入目标、不可得的必需字段、无签名密钥为 unsatisfiable_in_grammar；
未定义匿名机制为 unsupported。不是任意协议空间的不可满足数学定理，负例不加入正任务成功率分母。

## 九、三类答案泄露防护

1. 完整 composer 物理移除后仍可搜索/编译，当前回归包含隔离新进程测试，TO 保留真实证明。
2. 重命名、额外上下文、字段和消息数变体不按字符串返回模板；1 消息与 4 消息变体检验不同流程。
3. SO 的完整目标拓扑不在检索载荷：所有完整协议均被排除，仅返回原子契约；当前 WC 实际载荷也重新通过隔离审核。

SO 的 1–4 消息方向摘要只用于粗粒度结构区分，不是完整密码/状态图同构判定。
没有 LLM 训练阶段，不能把 all-structures-excluded 控制称为传统训练集 leave-one-out 泛化实验。
仍依赖主机原子知识和设计规则；没有关于模型预训练内容不存在的主张。

## 十、唯一主链与兼容边界

当前 Web 的 signature_goal_mode 经同源代理进入 canonical server；命令行实验入口
`run_signature_operator_canonical_cegis.py` 调用同一 API、搜索、semantic_action_pipeline 和成功判定。
WC 记录实际 SylphApi 客户端调用，并非只检查前端源码；一次 gpt-5.6-sol/low 调用输出 Goal，随后搜索、
Rule Seal、完整证明、前端回传独立阶段保真签名和重新证明均运行。
不是浏览器点击测试；浏览器交互并非本附件独立必交要求。

实际提示载荷没有目标 Action Plan、Tamarin 模型或预先记录的 EXPECTED-GOAL；主机原子 RAG 与 LLM 上下文分开记账。
冻结的预期 Goal 只用于事后比较。本轮重新审核与验签通过。
旧 composer 及独立工具仅保留为兼容/基线，主试点不内部调用。没有为本轮启动远程服务或改动用户的 8788 后端。

## 十一、全部测试类别和四组实验

| 原文测试类别 | 已执行证据 |
|---|---|
| 端口/类型 | signature_atomic_contract_v4、typed_knowledge_frontier |
| 知识来源/状态生命周期 | typed_knowledge_frontier、knowledge_state_search、signature_state_schedule |
| 签名不恢复/本地 transcript | typed frontier 的 opaque 值转移规则、signature_goal/public_key/staged_binding |
| transcript 覆盖/Commit 顺序 | signature_operator_pilot、signature_event_search、negative_contract |
| injective 与 noninjective | Goal 不降级测试；固定诊断模型修复后真实结果 verified/verified/falsified |
| 搜索确定性/无模板/不可满足 | signature_goal_search、signature_template_absence、negative_contract |
| provenance 完整性 | operator_provenance_integrity、signature_state_schedule、atomic_retrieval_isolation |
| 真实 Rule Seal/可执行性/认证 | V4 与 WC 的逐规则/逐引理原始结果，F 重解析与模型绑定核验 |

ABCD 的冻结历史结果如下。它早于当前状态/原子接口版本；保留原协议、源码摘要、输出、时间和成本，绝不改写成最新实验。

| 组 | 方法 | 原始严格成功 | 研究者共同审核后严格成功 | 模型调用 | Tamarin 调用（生成+审核） |
|---|---|---:|---:|---:|---:|
| A | LLM 直接结构化动作生成及有界修复 | 0/5 | 0/5 | 19 | 0 |
| B | 固定完整签名 vertical slice | 0/5 | 5/5 | 0 | 88 |
| C | 原子算子搜索 | 0/5 | 5/5 | 0 | 88 |
| D | 原子搜索加 CEGIS | 0/5 | 5/5 | 0 | 88 |

A 使用结构化动作，而不是要求其输出完整 Tamarin 源码，符合本试点禁止自由 Tamarin 生成的要求。
A 的 375174 tokens 用于 19 次调用，失败停在结构/动作检查，不能称 Tamarin 攻击。
原始严格均为 0 的原因必须分开：A 无合格候选；B/C/D 缺独立阶段的保真签名。
C/D 候选一致，反例迭代 0，不能得出 CEGIS 增益。四组不是等预算、盲测或统计显著性实验。
时间、消息数、操作数、旧版知识搜索节点、剪枝、Rule Seal、调用数、是否有模板等逐样本数据在
ABCD/BCD-COST-AUDIT.json、FINAL-RESULTS.json 及各组原始记录；B 无搜索字段为 null，不伪造为测量值。
旧版知识节点统计不等于当前两阶段节点。本报告既交付所要求的四组比较，也明确不把它当作当前等成本效果证明。

## 十二、最终可声称与不可声称内容

**可声称：** 在固定符号原语、有限原子算子、已声明威胁模型和安全目标范围内，系统可搜索
消息与状态结构，并经真实 Tamarin 反例排除获得通过证明的候选；已有物理模板缺失、需求变体、
原子检索隔离及实际反例迭代证据。五例和一个自然语言例经研究者有限审核达到严格三端点。

**不能声称：** 任意签名协议合成、密码原语发明、标准合规、实现安全、计算安全、完整自然语言语义证明、
独立专家认证、模型学会陌生协议，或已证明 RAG/CEGIS 的总体成功率提升。

本轮新采集的固定诊断模型不是新生成样本。三次证明调用最初因终端 GBK 无法输出逻辑量词导致采集失败，
其结果丢失，不能计为成功；修正序列化后重跑三次，解析器修复后再跑三次。共九次 proof 调用，
六次有保存的结论、三次结论未保存；不同轮次不累加成独立协议样本。
两次已保存批次各为 2 verified / 1 预期 falsified，无 timeout/unknown/tool_error。
WSL 的环境警告原样保留，不把非空 stderr 直接等同证明失败，也不抹去它。

长期边界包括有限 continuation 状态语法、主机绑定规则、单向认证通知、保真审核的信任边界，
以及精确候选排除而非一般化语义修复。这些限制已写入实现和报告，不把它们包装成任意协议能力。
完整 refinement、独立专家审查、进一步等预算陌生协议研究属于后续工作，不能倒推为本附件新增验收门槛。

## 可复现入口与工作区状态

工具链重新核对为 Tamarin 1.12.0 / Maude 3.2.1，现有 WSL 环境，未重新部署。

- Tamarin SHA-256：`9d3fcbaa65aeea244cff5b8074338d129427161cc8b02e5aee72d30ee072acc9`
- Maude SHA-256：`9eded3b48756c9a38c130fdf9616d193a4e28e1f118e066f32908353adef7698`
- Git HEAD：`40542017b67da64916caa342f77213570c0f45e4`；存在未提交修改，不声称干净发行版，不替用户提交或清理。

从项目根目录运行，始终使用新产物目录，外置研究者私钥只在独立审核阶段使用：

```powershell
$env:PYTHONPATH='src'
python -m sylph_tr benchmark serve --host 127.0.0.1 --port 8790 --artifacts-dir <新目录>/backend --tamarin tools/environment/tamarin-wsl.cmd
# 另一终端：
python tools/evaluation/run_signature_operator_canonical_cegis.py --base-url http://127.0.0.1:8790 --artifact-dir <新目录>/canonical --signature-goals configs/signature-goal-v3-positive-20260904.json --derivation-policy interleaved
python tools/evaluation/review_signature_operator_search_pilot.py --source-dir <新目录>/canonical --artifact-dir <新目录>/review --private-key <外置研究者私钥> --evaluator <已明确登记的研究者> --review-mode legacy
```

legacy 是工具历史模式名，有 public-signature-goal.json 时执行 Goal 专项审核，并不回退模板证明。
CEGIS 探针改用 `configs/signature-goal-cegis-probe-20260904.json`，加 `--explore-state-reuse-first`。
Web 客户端复现参考 WC/run-client.mjs 和 README，固定 180 秒规则/良构/单引理预算。
ABCD 的原命令、参数和版本见其 PROTOCOL.md；不要把最新重跑输出覆盖进冻结历史目录。

最终回归命令见 F/README.md。当前本轮没有后台实验或新增前端服务，用户原 8788/PID36580 保留。

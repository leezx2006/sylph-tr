# 签名自主合成：原始目标逐节审计（历史缺口快照）

最新验收见 `signature-goal-final-acceptance-20260904-zh.md`。下文保留各阶段真实历史判断，
不要将后续已关闭的 v4 接口、客户端、反例和任务覆盖缺口解释为当前仍未实现。
最终验收还修复了目标引理混合摘要可能误报成功的问题，503 项相关回归通过，
90 条实际证明输出经新解析器复查结论不变。详细版本边界与信任限制见最终报告。

审计依据：用户附件 `fa0fca3f-c15a-446f-b3f3-a7acc3eb50e3/pasted-text-1.txt`，原始十二节目标不缩减。
本文件是缺口清单，不是完成证书。以下路径均相对项目根目录。

## v4 后续实施状态

下面十二节保留 v4 实施前的审计快照，不是说其所有缺口仍未修改。
第三节已落实具体 v4 端口、依赖类型、角色及状态模式检查；新搜索、RAG 和 canonical
来源复核使用它，完整上下文校验继续由同一编译器执行。旧三版契约不改写。
全部要求算子及 terminate 有静态应用正例，emit_secret 有实际 IR 编译正例，
但认证 Goal 不因此扩展为保密性合成器。

当前版五个既有 Goal 已重跑主链，并经研究者结构审核、签名和完整重证明后 5/5；
原始无保真签名工作流保持严格 0/5。88 次真实 Tamarin 调用的详细绑定证据见
`artifacts/signature-atomic-contract-v4-20260904/VERIFICATION.json`。
该进展关闭了具体接口缺口的一部分验证义务；完整上下文谓词的全面 refinement、
新版本自然语言客户端和反例闭环仍未由本轮证明。原始目标不因此标记完成。

## 证据口径

- **当前回归**：本轮实际运行测试；只证明测试覆盖的行为，不等同密码学证明。
- **历史实测**：保留原版本及原输出；不能当作修改后版本的新证明。
- **部分/待验收**：已有实现，但契约、覆盖或当前版本集成证据不足。
- **明确缺口**：发现具体未满足项，必须继续实现或验证。

本轮源码为未提交工作区，HEAD 为 `40542017b67da64916caa342f77213570c0f45e4`，不声称干净 Git 基线。
`artifacts/signature-state-mainline-20260904/FINAL-MANIFEST.json` 所列 174 份历史文件本轮逐一重算 SHA-256，全部匹配。
这只验证历史产物未改变，不证明其生成器与当前工作区相同。本轮未调用 LLM 或 Tamarin。

## 一、目标：结构确实来自搜索

| 原始要求 | 当前证据与判断 |
|---|---|
| 替换专用 composer，新路径不内部调用它 | `test_signature_template_absence.py` 在隔离源码中物理删除完整函数，再运行新进程搜索及编译；当前回归覆盖。兼容基线保留。 |
| 消息数、方向和字段可搜索 | `signature_goal_search.py` 调用 `search_knowledge_transfers`；Goal 无消息边，按局部知识和交付要求搜索。`test_signature_goal_search.py` 覆盖消息预算、前置请求和不同知识历史。 |
| challenge 产生方 | 显式枚举两角色；允许 noninjective/no-freshness 时也枚举无 challenge。不是任意多角色。 |
| transcript 的身份/challenge/session/context 与签名字段 | 必需绑定闭包为主机规则，额外输入子集可枚举；flat/staged 形成不同构造。必需闭包是协议设计先验，不能声称从零发现安全设计原则。 |
| 验证方获知字段的时间 | 搜索 witness 有 derive/transfer 顺序；当前 typed frontier 与独立 replay 校验。 |
| pending state 创建、加载、消费 | `rule_state_search.py` 搜索规则边界上的存活字段携带，独立 `signature_state_review.py` 核对 IR 操作。当前仅单 continuation，最小/全量存活字段选项，不是任意并发状态拓扑。 |
| Running/Commit 发射时间 | 显式 derivation；`test_signature_event_search.py` 覆盖事件跨消息移动、前置条件及篡改拒绝。 |
| freshness、replay protection、injectivity | 安全目标来自冻结 Goal；有/无 freshness 选择受其限制。状态复用可以作为诊断探针，被 Tamarin 攻击排除，不视为静态安全认证。 |
| 严格三端点 | `semantic_action_pipeline.py` 使用非空目标证明集合与有效绑定保真签名的合取。历史正常五例原始严格 0/5，研究者审查后 5/5；不能抹去审查阶段。 |

**结论：部分实现且有有限实测，不等同任意签名协议自主合成。**

## 二、九项禁止事项

| 项 | 检查与边界 |
|---|---|
| 1 复制完整协议；2 按协议名返回固定计划；6 隐藏完整答案 | 物理模板缺失、重命名/额外字段测试及 atomic-only 检索审计提供有限证据；不能排除所有隐含设计先验。 |
| 3 LLM 直接生成完整 Tamarin；4 LLM 决定安全 | 主试点为闭合 Goal schema，再由主机搜索、编译和验证。A 组仅是单独对照路径，不具有证明权限。 |
| 5 timeout/unknown/tool_error/解析异常算成功 | 主链失败关闭；当前回归有拒绝测试。历史 Tamarin 结果必须按原始日志解释，不以测试替身计成功。 |
| 7 弱化安全目标；8 参考模型替换修复 | 冻结 Goal 和目标摘要；候选排除后重搜索，不读正确参考模型作为修复答案。当前测试覆盖目标不变与候选更换。 |
| 9 宣称任意协议能力 | 报告限定双角色、固定符号原语和有限语法。不得扩大结论。 |

## 三、十七个原子算子及契约——明确缺口

当前 catalog 包含全部要求的名称，另有 terminate：

| 原子项 | 执行落点/证据 | 未闭合的审计点 |
|---|---|---|
| fresh | fresh_value；typed frontier/source 检查 | catalog 通用类型描述未充分表达实际端口约束 |
| send / receive | send_message / receive_message；知识转移及规则 lowering | 端口声明应明确网络字段与局部字段的区别 |
| construct_transcript / reconstruct_transcript | build_transcript；本地重构和关系检查 | 必需绑定规则来自主机，不是搜索发现；契约还需逐端口结构化 |
| sign | sign_registered；密钥/签名关系检查 | generic owner/type 文本不等同完整机器契约 |
| verify_signature | verify_registered_signature；含 advertised key 的派生模式需 pinning | v3 检索契约与实际 registered/derived_pinned 两种模式还需完整逐模式端口核对 |
| create_state | 所选状态计划显式生成 | descriptor 输出仍写 linear_state，但诊断路径支持 persistent；必须版本化澄清 |
| load_state / consume_state | read_persistent_state / consume_state | generic 状态机与最终 IR 两种读模式的允许范围需统一说明 |
| emit_running / emit_commit | 显式搜索动作与 IR 事件操作 | 需为每个参数声明具体类型、peer/session/transcript 关系，而不是通用文本 |
| emit_secret | IR 支持，主试点认证 Goal 不选择保密性目标 | 不能以 catalog 名称存在宣称该算子已完成相同强度的搜索/证明验证 |
| check_equality | compare_bound_field | 来源和类型条件应逐端口明确 |
| derive_public_key | v3 真实密钥派生；`test_signature_public_key.py` | 旧版 host_key_derivation 保留作历史契约，不能给新检索误用 |
| bind_identity / bind_context | v2/v3 实际 typed IR 操作及关系前提 | 需保持历史 v1/v2/v3 来源哈希兼容，不能直接覆盖旧契约 |

要求中的输入、输出、类型、所有者、来源、前置条件、状态效果、知识增量、失败条件、IR、provenance、网络/事件效果，
目前虽都有通用字段，但多数算子的类型/所有者/失败条件只是概括文字。
**这不足以证明“完整机器可检查的原子契约”交付完成。下一项实施任务是版本化补齐具体契约并验证其与实际执行一致。**

本轮确认并修正：RAG 曾默认返回 v1 契约，导致公钥派生和身份/上下文绑定的操作描述落后于执行层。
现显式使用现有 v3；`test_signature_retrieval_contract_version.py` 覆盖真实检索返回的操作及 pinning 前提。
没有改写旧版本契约或重签历史 provenance。

## 四、类型化搜索状态

| 必需状态 | 实际位置/判断 |
|---|---|
| 角色知识、新鲜值、长期密钥所有权、来源 | `knowledge_frontier.py` 的 data/types/owners/sources；六种来源在初始化、派生、接收及状态恢复时检查。当前 typed frontier 测试通过。 |
| 已发送/可接收字段、消息边 | 知识 witness 与 state search network 包；只对候选构造进行重放，不是攻击者完整可推导闭包。 |
| 活动状态、已消费状态 | `knowledge_state_memory.py` 与 `rule_state_search.py`；规则边界丢弃局部值再恢复。 |
| 已构造 transcript、已验证证据、已发射事件 | data、verified、events 分离；事件不作为可发送数据，普通签名不赋予恢复消息能力。 |
| 未满足需求、Property 证据条件 | required_knowledge、required_deliveries、事件前提和冻结环境共同编码；是否每项显式可审计尚需逐字段检查。 |
| 代价、历史 | knowledge/state 搜索见证、队列代价、尝试和剪枝记录。新修正后的公开成本涵盖两个阶段和失败尝试。 |

## 五、十四条搜索约束

| 编号 | 判断 |
|---|---|
| 1 类型；2 作用域；3 密钥所有权 | 当前 typed frontier、IR 编译和公开密钥测试覆盖。仍不是 Python→Lean refinement。 |
| 4 消息生产消费闭合 | 搜索 witness、state schedule 的 network 匹配及 lowering 消息一致性检查。 |
| 5 状态顺序 | 动态状态机及独立重放；`test_signature_state_schedule.py` 覆盖计划/IR不一致及重算哈希篡改。 |
| 6 签名不恢复消息；7 验签所需本地数据 | 知识规则及真实 IR 验签关系检查；typed/signed-key 测试。 |
| 8 Commit 在验证后 | Commit derivation 明确 requires verified；负向 Goal 拒绝早 Commit。 |
| 9 injective 的 freshness/会话区分/运行唯一性 | 目标和静态前提检查，加 Tamarin 注入公式；诊断 persistent 候选允许进入 prover 并失败，不能宣称在线阶段已经保证完整注入认证。 |
| 10 transcript 覆盖；11 冻结 Property | 必需绑定闭包及目标哈希，独立 Goal reviewer；有限语法内检查，不是自然语言 refinement。 |
| 12 Seal 前本地可推导性 | 编译/规则前检查已有实现；完整工具链契约仍需最终逐层复核。 |
| 13 每条规则真实 Seal | 历史 state-mainline 有 70 次新 Seal，当前没有新 prover 运行。 |
| 14 unsupported 不退回自由生成 | 五项负向 Goal 当前测试覆盖，无候选输出、不改 Goal、无证明权限。 |

## 六、算法、预算与代价

确定性有界知识搜索之后是状态搜索；结构设计和知识历史按固定次序轮转，LLM 关闭仍可合成。
测试覆盖重复运行、角色顺序、字段枚举、消息预算和被排除见证。并不声称获得全空间最优协议。

原目标中的代价项是建议项，当前实现并非全部加权：消息/局部动作及状态存储有实际代价；
多余字段可控制枚举顺序。没有据此声称已优化“无安全用途密码操作”“大范围修复”等所有目标。

本轮发现并修正两类记账错误：

1. expanded_nodes 原只报知识阶段，漏状态阶段及外层失败尝试；现两阶段分项与总和都保存。
2. generated_candidates 原混合知识前沿节点和策略数；现指完成知识+状态设计的候选（含随后被阻断/降低拒绝者）。
   generated_knowledge_nodes / generated_state_nodes 分开报告，candidate_count_unit 明确单位。

测试对真实搜索函数做观测，不伪造返回值，覆盖首个候选、排除持久候选、候选排除后预算耗尽、状态预算耗尽。
单个例子 14 个知识节点加 4 个状态节点应为 18；排除首个状态候选后的 14+4+4 应为 22。
cost_scope 只覆盖本次调用；跨工作流多轮成本应逐轮求和，不能当作全实验累计。
历史实验不改写；旧指标必须结合旧版本定义解释。

## 七、CEGIS

canonical server 已有验证→攻击适配→保守切片→阻断候选→重搜索。历史 state-mainline 探针中
持久状态认证 falsified，线性状态随后 verified，目标引理不变。切片 15 个动作，rollback=null。

现有有效阻断是 exact candidate exclusion。原文列出的身份绑定、freshness、重构方式等是可选的
语义阻断例子，不能声称全部已经实现，也不能把大范围保守切片称为唯一根因。
本轮集成回归覆盖编译 Property 适配、来源绑定和修复分派；测试边界替身不计真实修复成功。
完整局部轨迹保持定理未完成；当前结果只能称重新搜索及性质回归。

## 八、五正五负

正向配置：`configs/signature-goal-v3-positive-20260904.json`；历史五例包括签名持有证明、前置请求、
session/context、登录通知和双方输入。显式身份绑定及注入认证可能同时出现在多个任务中；
最终验收仍需逐项对应原文的五个需求，不能只看配置长度为五。

负向配置：`configs/signature-goal-v3-negative-20260904.json`，当前 negative-contract 测试逐项检查：
早 Commit、无 freshness 的注入认证、输入不可得、无签名密钥、未定义匿名机制。
前四项只在声明语法内判矛盾，后一项 unsupported；不是普遍不可满足定理。负例不加入生成成功分母。

## 九、答案隔离

1. 物理删除完整 composer：当前隔离进程测试；历史 5 例有真实 Seal/证明。
2. 角色/字段改名、额外上下文、消息数变化：当前 template-absence/Goal 测试。
3. 结构留出：历史 structure-holdout 覆盖 1–4 条有序双角色消息，全部完整结构从检索排除。
   这检验信息隔离，不是训练折交叉验证；有序方向摘要不等于含密码/状态的完整图同构。

atomic-only 检索不加载完整协议单元；独立审计拒绝重算哈希后的答案注入。原子资料也无证明权限。
当前 RAG 契约版本更新后，不将旧版检索载荷伪装成现版载荷重新签发证据。

## 十、Web / CLI / 实验统一主链

当前 server signature_goal_mode→search→semantic_action_pipeline；实验 CLI 调用 canonical API，
旧 composer 只作 B 组兼容基线。历史 web-e2e-r2 用实际前端 SylphApi/同源代理/后端，
自然语言→一次真实 gpt-5.6-sol Goal→主机搜索→研究者审核回传→重新证明跑通。
历史报告明确不是浏览器点击验证、不是无人审查自动签发。

**待验收：最新状态搜索、RAG 契约和成本实现组合版本的真实自然语言客户端闭环还未重跑。**
当前 API 单元/集成测试不能替代这一步，也不启动或改动用户现有 8788 服务。

## 十一、测试与四组实验

本轮回归证据：`artifacts/signature-objective-audit-20260904/`。
覆盖原要求的端口/类型、来源、状态、普通签名不可恢复、transcript、事件顺序、注入区分、
确定性、无模板、负向失败关闭和 provenance；真实 Seal/引理证据仍引用历史版本。
仅有测试名称不是验收，最终还需检查每个算子实际参数变体覆盖，尤其第三节的缺口。

已有冻结 A/B/C/D 五任务各一次，结果见 `artifacts/signature-four-arm-frozen-20260904/FINAL-RESULTS.md`：
A 0/5；B/C/D 经共同研究者结构审查及重新证明各 5/5；原始严格均 0/5。
A 为结构化 LLM+有界修复，不是自由 Tamarin 源码生成。A 19 次模型调用，375174 tokens。
C/D 模型相同、CEGIS 激活 0，不能得出反馈增益。方法预算不同，不能得出等成本因果优势。

该比较早于当前 state search/RAG/成本修正。历史节点/候选统计不能不加说明地混入新版本表格；
若最终比较声称代表最新系统，必须冻结最新输入/源码后重新运行或提供严格的跨版本证据。

## 十二、最终报告与剩余门槛

当前有累积报告和多批原始证明产物，但尚无证明原始所有条目均满足的最终验收。
必须继续保留：真实能力/真实模型证明/仅结构通过/异常、固定先验、协议覆盖限制、非模板证据的区别。
不得声称任意签名协议、计算安全、标准实现安全，或以 Tamarin 代替语义保真与专家审查。

下一顺序：

1. 补齐版本化原子契约：逐端口类型、角色/来源、状态模式和前置条件与 IR 实际执行相符；增加正反测试。
2. 完成原文五正任务逐项覆盖核查，检查所有原子契约与新主链的使用/不支持边界。
3. 冻结当前版本，重跑真实自然语言客户端、正常五例和独立反例回归；保真审核不得自我授权。
4. 完成最新版本结果与历史 A/B/C/D 的版本边界及统计报告，再执行最终逐项验收。

不能仅因为本轮回归通过就把整个目标设为 complete。

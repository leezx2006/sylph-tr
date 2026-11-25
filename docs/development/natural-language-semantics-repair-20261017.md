# 自然语言解译语义修复与验证记录（2026-10-17）

本次对应 `.local/interpretation-audit-round3/findings.json` 中 A01–A07，以及
后续确认的内部变量捕获／重命名问题。检查对象是来源声明、结构化环境、动作、
实际生成规则和证据依赖之间的一致性。这里的“已修复”限定在明确支持的有限子集。
没有调用真实语言模型，不评价自然语言理解准确率，也不宣称完整 MSR 轨迹正确性。

工作区原有修改保留。任务开始时相关文件的原始副本和摘要位于
`.local/semantic-repair-baseline-20261017/`；后续符号绑定修改前的副本位于
`.local/semantic-repair-hygiene-baseline/`。没有重置工作区或提交／覆盖其他任务。

## 问题、规则与反例结果

| 项目 | 状态与实际处理 | 主要实现／回归依据 |
| --- | --- | --- |
| A01 消息覆盖 | 已修复有限静态发生位置的覆盖。每个消息方向明确声明发生位置、角色、条件和接收字段；遗漏、重复和额外方向被拒绝。明文泄露保持真实 `Out(secret)`，删除该发送被拒绝；重新计算所有公开哈希也不能通过独立来源门。 | `requirements/source_behavior.py`；`verification/canonical_source_obligations.py`；`test_source_occurrence_guards.py` |
| A02 接受条件实例绑定 | 已修复有限角色局部路径检查。比较绑定具体接收发生位置和实际值；跨步仅由明确的非初始线性状态共同传递证据。移到另一规则、去掉承载字段或重新绑定不能满足接受。已有协议也不能被同原子规则中的无关比较意外加强。 | `source_behavior.py`；独立实现的 `_source_condition_paths`；`test_source_occurrence_guards.py`、`test_source_semantics.py` |
| A03 运行时共享密钥 | 已修复明确支持的策略。`at_most_once/global` 来自显式来源选择，生成唯一注册约束；`repeatable/transition` 保留每规则可选择不同注册实例的语义。持有者相同不使 K1/K2 相等；错钥已有协议仍实际生成 K2 验证计算。缺失策略不得默认；会话实例、派生和轮换尚不支持。唯一注册仅限制次数，不保证注册存在。 | `source_semantics.py`、`semantic_action_environment.py`、`protocol_dsl.py`；`test_source_instances_secrecy.py`、`test_source_semantics.py` |
| A04 保密目标 | 已修复独立观察上下文。明确观察方、范围、会话数据、触发操作、对应数据及例外策略。生成时观察不能挪到后来解密／接受时；即使通过合法线性状态携带原值，也不能改变触发条件。支持的观察必须在同一个原子转换实现。单独初始值和复杂泄露例外明确不支持。 | 新增 `requirements/source_secrecy.py`；`source_behavior.py`；`test_source_instances_secrecy.py` |
| A05 初始状态补充 | 已修复全局显式初始化策略。重复初始化保留无前提补充规则，并报告 `runtime_replenishable=true`；显式至多一次才生成初始化限制。生命周期静态计数不再被解释为全局轨迹耗尽。每会话初始化明确阻断，不近似成全局唯一。 | `protocol_dsl.py`、`semantic_action_elaboration.py`、`acceptance/refinement_policy.py`；`test_source_instances_secrecy.py` |
| A06 已有协议准入 | 已修复模式隔离。当前来源契约下的未认证 DH 保密目标可在 `model_existing` 中原样编译，没有补认证或确认操作；同一目标切换为合成模式仍受既有安全准入检查。可编译不授予安全证明或严格片段资格。 | `semantic_action_elaboration.py`；`test_existing_unauthenticated_dh_is_not_repaired_to_authenticated_dh` |
| A07 接收模式 | 已修复显式接收绑定。公开常量匹配和 `source=received` 本地变量产生不同实际 `In` 模式；后者没有隐含身份 `Eq`、初始知识或新鲜生成权限。缺接收声明要求重新审核。 | `requirement_semantic_plan.py`、`semantic_action_plan.py`、`semantic_action_context.py`、`semantic_action_scheduling.py`；`test_source_receive_patterns.py` |
| 内部变量卫生 | 已修复实际发现的密钥和辅助变量捕获，以及后续检查器的固定前缀依赖。nonce 使用 `key_K1`、`ltk_alice_sk`、`pk_alice_sk` 或辅助变量名字时，与密钥和临时值保持分离。事件检查、独立来源门、局部 refinement 和开发导出从实际持久事实读取密钥绑定，再检查主体、数据隔离和真实计算。伪造捕获或错钥仍拒绝。 | `protocol_dsl.py`、`event_compilation.py`、`canonical_source_obligations.py`、`canonical_local_refinement.py`、`lean_block_export.py`；新增 `test_generated_symbol_hygiene.py` |
| 自动修复接收字段 | 已修复延续状态修复选择器中残留的发送字段读取。只有接收方真实获得的本地变量能成为可承载数据；发送方常量不能代替本地输入来源。修复最终仍重新执行完整来源检查。 | `semantic_repair_contract.py`；新增 `test_auto_carry_uses_actual_local_receive_binding_instead_of_sender_constant` |

此前已实现的静态 MAC 身份、独立认证主体／会话／强度、来源顺序和用户确认依赖
保持并回归验证。修改 `verified_ref` 不能改写认证目标；相同持有者不授权替换密钥。
分析模式明确的错钥、明文泄露和持久状态缺陷不会被自动安全化。

## 需求、编辑和历史兼容

- 来源契约为 `sylph-tr.source-semantics/2.0`，诊断策略为
  `sylph-tr.review-diagnostics/9.0`；继续使用现有 RequirementSemanticPlan/2.0
  的闭合 schema。旧版本可结构读取，不自动迁移为当前已确认需求。
- 当前环境保留 public/fresh/initial/received/derived 来源。derived 由确定性
  关系展开产生。缺字段没有默认语义；显式 null 仅在契约明确定义的场合表示
  无会话或无附属接受／输入条件。
- 前端提供密钥实例、状态初始化、接收字段和保密上下文的字段编辑及选择，
  不预选缺失策略。来源、用户补充和派生事实继续由现有证据与确认层区分。
- 来源、目标、密钥、消息、接收绑定、接受条件或初始化策略变化后，依赖确认
  和证据须重新校验。新增语义检查文件纳入运行契约和修复检查器的源码依赖。
- 缺少新语义但原始哈希绑定完整的旧检查点保留原始内容并显示待重新审核，
  旧通过标志清除，重试拒绝；没有补齐字段后继承原证明。
- 原始文本变化仍改变来源摘要。对同义措辞的离线测试只验证：相同明确结构声明
  的可执行语义相同、来源绑定不同；它没有测量模型能否正确解析同义原文。

## 生命周期防线

新旧测试共同验证：冻结模型不获得修复权限；状态拆分仍检查来源顺序；改变目标
不能复用确认；重试依赖受信确认；重新计算公开哈希不能伪造主机认证；回执不能
跨任务或结果复制；恢复不能继承候选自报的 `accepted` 或证明布尔值。
新旧记录恢复不会自行发起模型或证明调用。没有发现新的直接生命周期绕过路径，
也没有证明最终严格验收可被绕过。

## 实际验证

较大范围后端验证在冻结代码副本执行，以避免其他任务的并发源码修改影响来源
指纹检查。最终副本为 `.local/semantic-repair-final-validation-20261017-203440/`，
`snapshot-source.json` 记录实际文件摘要，`test-selection.json` 记录 41 个测试文件。

| 检查 | 实际结果／证据 |
| --- | --- |
| 后端、修复、审核、证据及集成回归 | **924 passed, 1 skipped, 6 deselected**；`.local/semantic-repair-final-backend-v2.xml` 与同名 `.txt`。排除项为显式 `real_lean` 项，另行运行的真实工具检查见下。跳过项为原有 opt-in Tamarin 完整链用例。 |
| 当前工作区生命周期补验 | **64 passed, 1 deselected**；`.local/semantic-repair-final-live-lifecycle.xml`。包含修复契约、旧记录恢复、冻结文档和原有生命周期攻击测试。 |
| 最新工作区恢复与重试补验 | **12 passed**；`.local/semantic-repair-final-live-recovery.xml`。在其他任务更新服务器的 RAG 存活探测分支后再次运行旧记录、错误 MAC、认证、回执、冻结模型和状态拆分检查。 |
| 前端 | TypeScript `--noEmit --incremental false` 通过；13 个审核相关 Node 测试文件 **67 passed**，涵盖局部编辑、旧恢复指针、显式模式及新语义字段无默认值。 |
| 真实 Tamarin 解析 | **9/9** 生成模型 `--parse-only` 返回 0。包含共享密钥策略、两种初始化策略、保密观察、未检查身份、符号冲突和已有错钥；`.local/semantic-repair-final-tamarin/results.json` 及对应模型和日志。 |
| Tamarin 证明运行能力 | `ready=false`，`proof.runtime_unsupported`：guest hard address-space limit was not demonstrated。**proof_calls=0**，没有绕过内存约束运行证明。 |
| 真实 Lean 4.33.0 内核 | 基准及两种密钥同名 nonce 的 **3 个正例通过**；删去实际声明事实的 **1 个反例被拒绝**。`.local/semantic-repair-final-real-lean.json` 保存报告；这些是有限内核对应检查。 |

复现后端选集：在最终副本目录，使用项目虚拟环境运行
`python -m pytest -q <test-selection.json 中的路径> -m "not real_lean"`，
并设置测试依赖 `PYTHONPATH=D:/sylph-tr/.local/test-deps`。
真实工具脚本是 `.local/semantic-repair-final-tools.py`，分别传入 `parse` 或 `lean`。
Node 检查在 `apps/benchmark-web` 使用现有依赖运行，未重新安装依赖。

验证期间其他任务继续修改 RAG 文件。冻结副本与当前树的差异另记录在
`.local/semantic-repair-completion-audit.json`；不能把此选集说成整个并发工作区的
全量测试通过。已逐文件核对本次语义实现和测试；服务器的并发差异单独检查为
`health?probe=liveness` 分支，语义接口及依赖绑定不变。完成核查按 13 组要求索引
实际通过的测试，没有缺失证据项。索引本身不构成形式化证明。

## 明确不支持的范围

- 一般动态参与者、完整主体攻陷与证书链／有效期／撤销协议。
- 任意 else、失败、超时、条件接收和仅外部接收接口。
- 会话级密钥实例传递、密钥轮换、派生 MAC 密钥和会话级初始化。
- 复杂保密泄露例外公式、没有唯一观察发生位置的单独初始值触发。
- 可选／条件消息的完整严格执行 refinement；当前独立严格来源 profile 明确阻断。
- 开发用 Lean 诚实路由在发送字段与接收变量不同的情况下缺少替换定理，
  在 `message_route_limits` 明确列出，仍保留真实接收模式。
- 全局 `after_commit` 门控不能解释为逐会话、逐密钥实例前向安全。
- 当前严格来源和具体 refinement 片段仍窄于可编译／可分析结构；MAC、DH、
  加密及扩展状态不因这些离线测试自动获得严格安全认证。

没有放宽严格验收或移除独立保真审核。解析成功、有限来源检查、局部 Lean
检查和测试通过均不等于完整协议安全性或自然语言理解正确性证明。

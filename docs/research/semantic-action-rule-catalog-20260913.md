# 当前 Semantic Action 构造规则目录（2026-09-13）

本目录依据本次读取的实际源码整理，描述的是主机如何检查并编译候选协议，不是攻击者参与下的协议运行语义。除另有标注外，公式是对 Python 规则的数学转写，不表示这些规则已经全部得到 Lean 证明。本次仅阅读代码和已有测试，不把历史测试名当成本次运行通过的记录。

## 1. 实际入口与构造顺序

当前实现分为下列阶段：

1. `runtime/workflow/stages/semantic_execution_requirements.py:35` 的 `prepare_requirements` 准备需求；模型提出的需求语义计划由主机展开成环境（同文件 `320`、`361` 行）。签名目标模式也可以进入主机搜索，不能统一描述成每个动作都由 LLM 自由生成。
2. `requirements/semantic_action_environment.py:29` 定义 `RequirementEnvironment`，`46` 行校验值、类型、角色、密钥、消息、状态、事件、目标及语义关系。合法环境是后续阶段的输入前提，不等于其内容已经准确表达自然语言。
3. `generation/planning/semantic_action_schema.py:135` 起构造动作输出契约。按角色限制密钥与值，按状态种类去掉不可能的变体；声明 `signed-authentication-v1` 时再限制为 13 个动作。一般 elaborator 的分支则支持下文 27 个动作。
4. `compiler/semantic_action_elaboration.py:37` 的 `elaborate_semantic_action_plan` 检查完整候选：先检查可选的有界签名 profile，再拆分可明确分离的前置发送、将原子状态输入移到局部使用之前、对步骤排序，并执行延续状态、消息字段、重建别名预检（`68–130` 行）。之后才遍历规范化步骤内的操作。
5. `generation/planning/semantic_action_plan.py:69` 的 `project_semantic_action_plan_to_protocol_dsl` **首先重新调用完整 elaborator**，随后把得到的规范步骤投影到旧 DSL。`compile_semantic_action_plan:521` 调用 `compiler/protocol_dsl.py:2270`，生成作用域 IR、规则 AST、性质 AST 和 Tamarin 文本。独立的作用域可推导性检查在 `protocol_dsl.py:2584` 附近执行。
6. `runtime/workflow/semantic_action_pipeline.py:733` 的 `run_semantic_action_pipeline` 在 `796–821` 行重新校验环境、编译或返回诊断；随后执行编译表面及事件对应检查，再进入规则封闭检查、静态检查和具体性质证明。
7. `verification/protocol_rule_sealer.py:78` 的 `seal_compiled_protocol_rules` 要求作用域可推导性先通过；一般路径按生成后的规则前缀调用 Tamarin，并在第一处失败后停止（`203–280` 行）。带签名导入前导的路径使用完整理论上下文检查（`135` 行起），不能概括成所有输入都逐前缀检查。

因此，当前一条正确的总关系是：

\[
\operatorname{CandidateAccept}(E,P)
\Rightarrow
\operatorname{Elaborate}(E,N_E(P))=\operatorname{ok}(I)
\land \operatorname{ProjectCompile}(E,I)=\operatorname{ok}(M)
\land \operatorname{SubsequentGates}(E,P,I,M).
\]

这里的 \(N_E\) 是依赖完整候选的确定性规范化/预检过程。不能把它省略后声称原始 LLM 输出的每个前缀都已经得到增量可补全性证明。`SubsequentGates` 也必须区分机器验证结果与独立保真审计，不能用一个布尔量掩盖尚未完成的审计。

## 2. 符号与真实状态对应

令需求环境为：

\[
E=(R,T,C,P_0,I_0,\mathcal K,\mathcal M,\mathcal S,\mathcal E,G,\mathcal R).
\]

| 符号 | 实际字段 | 含义 |
|---|---|---|
| \(R\) | `env.roles` | 声明角色 |
| \(T\) | `env.values` | 稳定值标识到 `SemanticType` 的映射 |
| \(C\) | `env.value_creators` | 新鲜值允许的创建角色 |
| \(P_0\)、\(I_0(r)\) | `env.public_values`、`env.initial_values[role]` | 公共值、角色初始可用值 |
| \(\mathcal K\) | `env.keys` | 密钥种类、身份、所有者、配对及信任来源 |
| \(\mathcal M\) | `env.messages` | 消息发送方、接收方、字段的有序列表 |
| \(\mathcal S\) | `env.states` | 状态所有者、访问角色、持久性、初始标志、字段 |
| \(\mathcal E\)、\(G\) | `env.events`、`env.security_goals` | 事件接口、凭证守卫、发射角色和目标 |
| \(\mathcal R\) | `env.semantic_relations` | transcript、Pair、哈希、认证、DH、加密的声明关系 |

动作检查配置分成跨步骤累计状态 \(H\) 和当前步骤局部状态 \(L\)，避免把所有分量误称为角色的协议知识。下式抽取会改变动作语义检查的状态；遍历索引、`seen_steps`、`normalized_steps` 和诊断观察列表另作执行控制及输出记录：

\[
H=(U,A,n_c,n_u,D,V_D,\equiv,Q,O_e,O_{er},B_{prev},Cov),
\]

\[
L=(r,\Omega,V,B,N_b,N_r,L_d,S_c,C_k,P_k,t,Ops).
\]

| 数学分量 | Python 变量 | 生命周期及用途 |
|---|---|---|
| \(U\) | `sent_messages` | 整次展开累计的已安排发送的消息 ID 集合，不是可靠网络队列 |
| \(A(s)\)、\(n_c(s)\)、\(n_u(s)\) | `state_available`、`state_create_count`、`state_consume_count` | 以声明状态 ID 为单位的可用性和构造次数；初始化 `A(s)=initial(s)`、计数为零 |
| \(D(x)\) | `value_dependencies` | 由主机记录的构造来源闭包；跨步骤保留 |
| \(V_D(v)\) | `verification_dependencies` | 某 Verified 标识实际验证的消息依赖；跨步骤保留 |
| \(\equiv\) | `equality_parent` | 显式比较形成的并查集；当前实现跨角色、跨步骤保留 |
| \(Q(r,k)\) | `session_key_peer_shares_by_role` | 会话密钥的角色局部对方 DH share 来源，跨步骤保留 |
| \(O_e\)、\(O_{er}\) | `emitted_events`、`emitted_event_roles` | 已安排事件的列表及其发射角色 |
| \(B_{prev}\) | `prior_role_bindings` | 先前步骤产生值的诊断索引；**不自动授予下步使用权** |
| \(Cov\) | `constructed_pairs`、`projected_pairs`、`encryption_coverage` | 声明关系的完整候选覆盖检查 |
| \(\Omega\) | `scope` | 当前规则中可引用的值标识 |
| \(V\) | `verified` | 当前规则拥有的可信验证能力，与类型表分开 |
| \(B\) | `bound_here` | 当前步骤中绑定过的值，防止重复产出或新鲜/接收冲突 |
| \(N_b\)、\(N_r\)、\(L_d\) | `received_or_state_bound`、`received_here`、`locally_derived_here` | 输入来源及本步局部派生来源；用于重建别名和比较诊断 |
| \(S_c\) | `step_created_states` | 本步创建的状态；用于同一步消费及终止检查 |
| \(C_k\)、\(P_k\) | `confirmed_session_keys`、`peer_confirmed_session_keys` | 显式确认标记，以及收到 Hash/MAC 与本地计算比较后记录的持有证据；后者不等于身份认证 |
| \(t\)、\(Ops\) | `terminal`、`normalized_ops` | 终止标志及成功检查的操作列表 |

源码位置：`semantic_action_elaboration.py:133–218`。每步初始值为

\[
\Omega=P_0\cup I_0(r),\quad V=B=N_b=N_r=L_d=S_c=C_k=P_k=\varnothing,
\quad t=\mathrm{false},\quad Ops=[].
\]

这说明 \(x\in\operatorname{dom}T\) 只表示声明，\(x\in\Omega\) 才表示当前规则有局部来源；上一步算出的 \(x\) 不能直接跨步使用。状态输入或消息接收可以把它重新带入本步。

## 3. 带诊断的单步关系

用

\[
E\vdash\langle H,L\rangle\xrightarrow{a}\operatorname{ok}(H',L')
\quad\text{或}\quad
E\vdash\langle H,L\rangle\xrightarrow{a}\operatorname{reject}(code,path,message)
\]

记录动作的结果。每条规则共享：动作字段必须精确符合契约；引用必须是已声明标识；如果 \(t=\mathrm{true}\) 则拒绝后续操作（`lifecycle.after_terminate`）。未知动作返回 `plan.unsupported_operation`。

简记 \(\operatorname{In}(x)\equiv x\in\Omega\)；缺失时返回 `scope.unbound_value`，若主机发现是同角色先前步骤产生的值，可能进一步给出 `lifecycle.missing_continuation_state`。`send_message` 的当前实现直接调用 `_require_scope`，不使用后者的扩展诊断函数。

简记 \(\operatorname{New}(x)\equiv x\notin\Omega\cup B\)。成功绑定 `bind_output(x)` 执行 \(\Omega:=\Omega\cup\{x\},B:=B\cup\{x\}\)。失败通常为 `scope.duplicate_binding`；收到/状态载入的 transcript 或 hash 被原标识重新构造，给出 `requirement.reconstruction_alias_collision`。

来源记录定义为：

\[
\operatorname{dep}(x)=\{x\}\cup D(x),\qquad
\operatorname{closure}(X)=\bigcup_{x\in X}\operatorname{dep}(x).
\]

`record_dependencies` 在已有记录时要求旧、新闭包按当前 \(\equiv\) 归一化后一致，否则 `type.derived_dependency_drift`；成功后保存集合并集。**来源依赖不会自动把闭包成员加入 \(\Omega\)**，所以知道签名或哈希不表示知道其消息。

下表所有调用 `bind_output` 的产出都要满足 `New`，即使某一行未重复写出。以下“合法例”指满足其余环境和全局前提的局部例子；不表示单个动作能单独组成完整合法协议。

## 4. 27 个实际操作的规则

位置均指 `src/sylph_tr/compiler/semantic_action_elaboration.py` 中 `elaborate_semantic_action_plan` 的分支首行。测试简称：`T` = `tests/unit/test_semantic_action_plan.py`；`Pair` = `tests/unit/test_semantic_pair_fields.py`；`Enc` = `tests/unit/test_semantic_asymmetric_encryption.py`；`Key` = `tests/unit/test_semantic_signature_key_identity.py`。表中测试用于定位现有验证材料，不主张其穷尽所有前提。

### 4.1 值、消息与状态（6 个）

| 动作及位置 | 数学前提与成功效果 | 关键拒绝与例子 | 现有测试 |
|---|---|---|---|
| `fresh_value(x)`，409 | \(C(x)=r\)，\(T(x)\in\{SessionId,Nonce,Challenge,DhExponent\}\)，`New(x)`；绑定 \(x\)，不记录额外依赖。实际 `Fr` 的绑定在后续编译层实现。 | A 创建归属 A 的 nonce 合法；B 创建 A 的 nonce：`capability.fresh_owner`；fresh Transcript：`type.not_fresh`。 | T:1689 `test_fresh_and_receive_conflict_is_rejected`；`tests/integration/test_lean_machine_segments.py:123` 检查实际 Fr 对应。 |
| `send_message(m)`，417 | \(sender(m)=r\)，\(fields(m)\subseteq\Omega\)；\(U:=U\cup\{m\}\)。 | A 发送可用 nonce 合法；引用仅声明而无来源的 nonce：`scope.unbound_value`；错误发送角色：`capability.message_sender`。 | T:1325 `test_unbound_value_is_rejected`；T:1146 `test_host_stably_schedules_message_send_before_receive`。 |
| `receive_message(m)`，417 | \(receiver(m)=r\)，\(m\in U\)，\(B\cap fields(m)=\varnothing\)；字段并入 \(\Omega,B,N_b,N_r\)，**不修改 \(V\)**。 | 已发送消息的正确接收者接收合法；本步先 fresh 同字段再收取：`scope.receive_fresh_conflict`；未先安排发送：`knowledge.message_not_sent`；错误接收者：`capability.message_receiver`。 | T:1511 `test_network_received_verified_shape_does_not_grant_verified_capability`；T:1689。 |
| `create_state(s)`，441 | \(r\in access(s)\)，\(\neg initial(s)\land\neg A(s)\)，\(fields(s)\subseteq\Omega\)，所有顶层 Verified 字段属于 \(V\)；\(A(s):=true,n_c(s){+}{=}1,S_c:=S_c\cup\{s\}\)。 | 保存本地 nonce 合法；把仅在 scope 的 Verified 标识存入状态：`capability.unverified_state_write`；已有或初始状态：`lifecycle.state_already_exists`；错误访问者：`capability.state_access`。 | T:1455；`tests/unit/test_verified_state_provenance.py:41` `test_unverified_marker_cannot_be_laundered_through_internal_state`。 |
| `consume_state(s)`，441 | 角色有权限，\(s\notin S_c\)，\(A(s)\)，\(\neg persistent(s)\)；字段并入 \(\Omega,B,N_b\)，其 Verified 字段并入 \(V\)，\(A(s):=false,n_u(s){+}{=}1\)。 | 后续步骤读取并消费 Await 状态合法；同一步创建再消费：`lifecycle.same_transition_linear_state`；重复消费：`lifecycle.state_unavailable`；消费持久状态：`lifecycle.persistent_consume`。 | T:1455、T:1600、T:1720 `test_linear_state_cannot_be_consumed_twice`。 |
| `read_persistent_state(s)`，441 | 角色有权限，\(A(s)\)，\(persistent(s)\)；字段及 Verified 能力的导入同消费，但不改变可用性和消费计数。 | 读取已存在的持久策略事实合法；以 read 操作读取线性状态：`lifecycle.linear_read`。 | T:814 `test_persistent_pre_state_origin_survives_scoped_ir_refinement`；T:1246 `test_model_contract_separates_linear_and_persistent_state_operations`。 |

环境入口额外禁止任何初始状态携带顶层 Verified 字段，诊断 `requirement.initial_verified_state`（`semantic_action_environment.py:224`）。因此状态恢复能力必须与前面的合法写入约束一起解释，不能只写“任何状态字段都是可信的”。

### 4.2 Transcript、元组与公钥（6 个）

| 动作及位置 | 数学前提与成功效果 | 关键拒绝与例子 | 现有测试 |
|---|---|---|---|
| `build_transcript(xs,y)`，492 | 全部 \(xs\) 已声明且在 \(\Omega\)，\(T(y)=Transcript\)，`New(y)`；若存在声明关系 \(\mathcal R.transcripts(y)\)，必须与 \(xs\) **有序完全一致**；绑定 \(y\)，记录 \(D(y)=closure(xs)\)，加入 \(L_d\)。 | 按声明 `[A,B,n]` 构造合法；漏掉 B 或交换次序：`requirement.transcript_component_mismatch`；使用未绑定 n：scope/continuation 诊断。 | T:626 `test_requirement_transcript_relation_rejects_model_selected_field_subset`；T:381 别名冲突。 |
| `bind_identity(p,i,y)`，492 | \(T(p)=Transcript,T(i)=Agent\)，\(p,i\in\Omega\)，\(T(y)=Transcript\)，关系明确存在且为 `[p,i]`；绑定并记录依赖。结果是嵌套二元对 \(\langle p,i\rangle\)，不展平，不自动认证。 | Transcript 加 Agent 合法；把 nonce 当 identity：`type.mismatch`；没有输出关系：`requirement.binding_relation_missing`。 | T:290、314、320、326。 |
| `bind_context(p,c,y)`，492 | 与上一规则相同，但 \(T(c)\in\{Request,Payload,SessionId\}\)，关系为 `[p,c]`；构造 \(\langle p,c\rangle\)。 | 绑定 Request 合法；绑定普通 Nonce：`type.mismatch`；偷用前一步未保存 Request：continuation 诊断。 | T:290、314、332、363。 |
| `build_pair(l,r',y)`，538 | 两输入在 \(\Omega\)；\(T(y)=Pair(T(l),T(r'))\)；存在关系时必须为有序 `[l,r']`；`New(y)`；绑定、记录依赖、加入 \(L_d\) 和构造覆盖。 | `[n,n]` 的允许重复字段不被去重；把相同类型的左右值交换且违背声明：`requirement.pair_relation_mismatch`；结果类型错误：`type.mismatch`。 | Pair:30、44、51、154。 |
| `project_pair(p,j,y)`，550 | \(p\in\Omega,T(p)=Pair(T_0,T_1)\)，\(j\) 是严格 Python int 且属于 \(\{0,1\}\)，\(T(y)=T_j\)；存在投影关系时必须一致；绑定 \(y\) 并加入 \(L_d\) 和投影覆盖；**不**把它等同于发送者同类型字段，不调用 `record_dependencies`。 | 对局部 Pair 取字段 0 合法；对 Signature 投影：`type.pair_operand`；索引 `true` 或 2：`type.pair_index`；改字段来源：`requirement.pair_projection_mismatch`。 | Pair:89、114、122、130、138。 |
| `derive_public_key(k,y)`，568 | \(k\) 为当前角色所有的 signing_private；\(T(y)=VerificationKey(r,optional\ key\_ref)\)，若类型给出密钥标识须与 \(k\) 一致；`New(y)`；绑定、记录 `[k]` 依赖、加入 \(L_d\)。 | 所有者从声明私钥导出公钥合法；别人导出：`capability.private_key_owner`；同所有者但另一密钥标识：`type.signature_key_identity`。 | Key:124 `test_public_key_value_binds_derived_key_identity`；Key:105。 |

`build_transcript` 在一般 elaborator 中允许没有对应的冻结 transcript 关系；此时只检查所选分量的作用域和结果类型。`bind_identity`、`bind_context` 则强制存在关系。不能把“所有 transcript 都完全由独立需求固定”作为一般动作语言的无条件性质。有界签名 profile 与需求语义计划有额外限制。

### 4.3 加密、签名和 MAC（6 个）

| 动作及位置 | 数学前提与成功效果 | 关键拒绝与例子 | 现有测试 |
|---|---|---|---|
| `encrypt_registered(k,m,c)`，582 | \(m\in\Omega\)，\(k.kind=encryption\_public\)，信任来源在 `{registered,certificate,initial}`；\(T(c)=Ciphertext(owner(k),k,T(m))\)；声明加密关系若存在则角色、明文和公钥均须一致；绑定、记录明文依赖、记录覆盖。 | 用 B 的注册加密公钥加密可用消息合法；网络声明的公钥：`trust.network_key`；把签名密钥用于加密：`type.encryption_key`；换同类型明文：`requirement.encryption_relation_mismatch`。 | Enc:102、143、175、226。 |
| `decrypt_owned(k,c,m)`，582 | \(c\in\Omega,T(c)=Ciphertext\)；\(k.kind=decryption\_private,owner(k)=r\)；密文公钥的 `paired_with` 必须精确等于 \(k\)；结果类型为密文 message_type；关系若存在则接收角色及输出标识一致；绑定并记解密覆盖，**不**记录明文构造依赖、不生成 Verified。 | 私钥所有者用精确配对私钥解密合法；同人另一私钥：`type.decryption_key_pair`；别人的私钥：`capability.private_key_owner`；普通签名：`type.ciphertext`。 | Enc:129、136、155、162、168。 |
| `sign_registered(k,m,s)`，625 | \(m\in\Omega\)，\(k\) 为当前角色的 signing_private；\(T(s)=Signature(r,T(m),optional\ key\_ref)\)，显式 key_ref 一致；声明认证关系若存在则种类、生产角色及消息等价类一致；绑定、记录消息依赖、加入 \(L_d\)，不生成 Verified。 | A 签名自己可用的 transcript 合法；B 使用 A 私钥：`capability.private_key_owner`；签名标识暗换密钥：`type.signature_key_identity`；换认证消息：`requirement.authentication_relation_mismatch`。 | T:1614、1637；Key:105、116。 |
| `compute_mac(k,m,s)`，625 | \(m\in\Omega,k.kind=shared,r\in owners(k)\)，\(T(s)=Mac(owners(k),T(m))\)；存在认证关系则同前一致；绑定、记录消息依赖、加入 \(L_d\)。 | 任一共享密钥合法所有者计算 MAC 合法；非所有者：`capability.shared_key_owner`；MAC 结果冒充 Signature：`type.mismatch`。 | T:888 `test_verified_mac_output_is_bound_when_persisted_after_verification`；`tests/unit/test_mac_comparison_compilation.py:52`。 |
| `verify_registered_signature(k,m,s,v)`，668 | \(m,s\in\Omega\)，\(k.kind=verification\_public\) 且信任来源在上述允许集合；私钥配对唯一且签名 key_ref 对应；\(T(s)=Signature(owner(k),T(m),key\_ref)\)，\(T(v)=Verified(T(m))\)，`New(v)`；可选网络 `public_key_ref` 必须在 scope 且声明类型与该私钥对应；认证关系若存在则种类、验证角色、消息等价类和签名标识一致；绑定，\(V:=V\cup\{v\}\)，\(V_D(v):=dep(m)\)，加入 \(L_d\)。 | 用注册身份公钥检查局部消息和签名合法；把网络 key 当身份：`trust.network_key`；同所有者错配钥匙：`type.signature_key_identity`；同 Verified 标识验证不同依赖：`type.verification_dependency_drift`。 | T:1631、1745；Key:70、105；T:695 显式比较的 transcript 别名。 |
| `verify_mac(k,m,s,v)`，668 | \(m,s\in\Omega,k.kind=shared,r\in owners(k)\)，\(T(s)=Mac(owners(k),T(m)),T(v)=Verified(T(m))\)；认证关系及新绑定检查同前；加入 \(V\) 并绑定 \(V_D(v)=dep(m)\)。 | 掌握共享密钥的角色验证 MAC 合法；不持有密钥：`capability.shared_key_owner`；消息类型不匹配：`type.mismatch`。 | T:888；`tests/unit/test_verified_state_provenance.py:50` `test_genuine_verification_survives_internal_state`。 |

这里的“verify 成功”是**成功编译一个受密码检查约束的规则**，不是 Python 在编译时计算真实签名真假。投影将 signature verify 输出交给后续约束，MAC 则生成计算值与收到值的 `Eq` 动作。可选网络公钥另与注册公钥生成 `Eq`，不能只凭其类型推断网络项真的相等（`semantic_action_plan.py:231`、`269` 附近）。验证保护最终能否在攻击轨迹中被绕过，仍由具体生成模型与其证明负责。

### 4.4 DH、哈希与比较（5 个）

| 动作及位置 | 数学前提与成功效果 | 关键拒绝与例子 | 现有测试 |
|---|---|---|---|
| `contribute_dh_share(x,y)`，743 | \(x\in\Omega,T(x)=DhExponent(r),T(y)=DhShare(r)\)，若 DH 关系引用该输出，其指数须一致；`New(y)`；绑定并记录 `[x]` 依赖。 | A 从本地指数产生 A 的 share 合法；用 B 所有的指数：`type.mismatch`；偏离冻结 DH 关系：`requirement.dh_relation_mismatch`。 | T:1667 `test_dh_exponent_owner_and_peer_share_types_are_checked`。 |
| `derive_session_key(x,y,k)`，772 | \(x,y\in\Omega,T(x)=DhExponent(r),T(y)=DhShare(r')\)，\(r'\ne r\)；\(T(k)=SessionKey(\{r,r'\})\)，声明 DH 关系若存在须精确符合本方指数、对方 share；绑定、加入 \(L_d\)，设置 \(Q(r,k)=y\)，已有记录不得改变；当前分支**没有**为 \(k\) 调用 `record_dependencies`。 | 用本方指数与对方 share 导出密钥合法；把本方 share 当对方：`type.peer_dh_share`；同密钥标识换 share：`type.session_key_peer_share_drift`。 | T:1667；T:535、543 覆盖后续 DH share 认证边界。 |
| `hash_value(x,y)`，825 | \(x\in\Omega,T(y)=Hash(T(x))\)，声明哈希关系若存在其输入必须为 \(x\)；`New(y)`；绑定、记录 `[x]` 依赖、加入 \(L_d\)。 | 哈希本地消息合法；由收到的 Hash 倒推未知原文：`scope.unbound_value`；偏离声明：`requirement.hash_relation_mismatch`；覆盖收到值：别名冲突。 | T:1643 `test_hash_does_not_reveal_its_input`；T:1526。 |
| `confirm_session_key(k)`，841 | \(k\in\Omega,T(k)=SessionKey(owners),r\in owners\)；\(C_k:=C_k\cup\{k\}\)。 | 对已有本方会话密钥显式标记确认合法；标记 Nonce：`capability.session_key`。本操作不读取网络确认消息，投影本身不生成 Tamarin 动作。 | T:452 `test_session_secret_event_requires_explicit_key_confirmation`；T:535。 |
| `compare_bound_field(x,y)`，848 | \(x,y\in\Omega,T(x)=T(y)\)；把 \(x,y\) 等价类合并。若一侧是本步网络收到值，另一侧是本步局部 Hash/MAC，则把其依赖内的 SessionKey 加入 \(P_k\)。DSL 生成 `Eq(x,y)`，不是无条件认定任意收到值等于本地值。 | 对同类型本地重建 transcript 与收到 transcript 比较合法；比较 Nonce 与 Transcript：`type.mismatch`；任一值无来源：scope 诊断。 | T:695、978；`tests/unit/test_mac_comparison_compilation.py:52`。 |

### 4.5 事件与完成（4 个）

| 动作及位置 | 数学前提与成功效果 | 关键拒绝与例子 | 现有测试 |
|---|---|---|---|
| `emit_running(e)`，874 | \(kind(e)=running,r\in emitters(e),args(e)\subseteq\Omega,guards(e)\subseteq V\)；追加 \(e\) 与 \((e,r)\) 到事件列表。 | 声明发射角色在参数可用时记录 Running 合法；换角色：`event.wrong_emitter_role`；错误事件种类：`type.event_kind`。 | T:1565 `test_event_can_only_be_emitted_by_host_assigned_role`；T:1751 事件次数。 |
| `emit_commit(e)`，874 | 同上但种类为 commit；环境校验要求 commit 有显式 Verified 守卫，动作时要求这些守卫属于当前 \(V\)。 | 本步已验签，或从合法内部状态恢复凭证后发射合法；只收到了 Verified 类型的数据便 Commit：`event.commit_before_verification`。 | T:1745、1455、1511；`tests/integration/test_lean_machine_segments.py:206`。 |
| `emit_secret(e)`，874 | 一般事件前提同上且 kind=secret；参数内每个 SessionKey 都在 \(C_k\)；若 \(Q(r,k)=share\) 已记录，则存在 \(v\in V\) 使 \(share\in V_D(v)\)。\(P_k\) 中的密钥持有证据**不替代**此身份绑定。成功追加事件。 | 已确认且其对方 share 由可信验证关系绑定的会话密钥可记录 Secret；缺显式标记：`event.secret_before_key_confirmation`；裸 DH share：`event.secret_without_authenticated_peer_share`。 | T:452、535、543、569。 |
| `terminate`，975 | \(\{s\in S_c\mid\neg persistent(s)\}=\varnothing\)；设置 \(t:=true\)。只禁止本步新建线性输出；完整计划的剩余线性状态还要另检。 | 发射最终事件后终止合法，也可留下本步新建持久最终状态；留下本步新建线性状态：`lifecycle.terminal_state_output`；其后再操作：`lifecycle.after_terminate`。 | T:1757、1779；T:28 确定性终止修复。 |

`EVENT_KINDS` 还声明 `key_confirmed`，但一般动作分支没有 `emit_key_confirmed`。`confirm_session_key` 不等于该事件发射接口；不能把环境枚举当成动作目录。

## 5. 序列、完成与失败边界

对规范化后的一个步骤，成功操作依次组合：

\[
\frac{E\vdash s\xrightarrow{a}\operatorname{ok}(s')\qquad
E\vdash s'\xrightarrow{as}\operatorname{ok}(s'')}
{E\vdash s\xrightarrow{a::as}\operatorname{ok}(s'')},
\qquad E\vdash s\xrightarrow{[]}\operatorname{ok}(s).
\]

任一步拒绝使完整展开返回诊断而非 IR。每步结束后输出 `scope_out`、`verified_evidence`、`terminal`；记录本步产生的旧绑定只用于下步诊断。下一步重新初始化局部状态，跨步状态路由必须显式存在。

成功遍历所有步骤后，`semantic_action_elaboration.py:1010–1066` 至少检查：

- 所有声明的 Pair 构造、投影覆盖完成；每个声明加密关系同时出现 encrypt 和 decrypt。
- 对所有线性声明状态，\(A(s)=false\land n_u(s)\le1\)。不能省略后一个约束：在构造轨迹中重新创建再消费同一状态 ID 仍会被它拒绝。
- 每个 injective/noninjective agreement 的 Running、Commit 事件均恰好出现一次。这里“次数”是候选计划中的发射点次数，不是运行轨迹中的会话次数。
- `authentication_evidence` 要求目标事件均出现；secrecy 要求存在携带目标值的 Secret，并覆盖计划中实际导出该会话密钥的角色。
- 至少存在一个终止步骤。

随后投影仍可能拒绝：一般 DSL 目前每步至多一项 receive、send、pre-state、post-state（`semantic_action_plan.py:322`，`projection.transition_cardinality`）。所以“通过动作展开”与“完成编译”是不同端点。

**失败与事务性。** 这套公式把 reject 看作不发布成功后继配置的结果；Python 实现未提供可复用的逐动作状态事务。某些分支会在后续检查失败前先修改本次调用的局部集合，例如 verify 先绑定输出并加入 `verified` 再检查依赖漂移。异常后本次调用没有返回 IR，因此外部不会获得一个成功候选，但不能据此声称内部状态逐字段回滚。可选 `_observations` 会留下 `checked=False` 的失败前观察，不提供失败后状态（`229–237`、`992–996` 行）。

**草稿与修复。** `generation/repair/semantic_action_repairs.py:28` 的 `apply_semantic_action_plan_patch` 先深复制原计划，只替换唯一指定步骤的操作，默认完整重新展开。固定点驱动可使用 `validate_complete=False`，这只表示补丁范围检查过，不表示协议合法。`runtime/workflow/stages/semantic_execution_local_repair.py:210` 应用补丁后核对其他步骤哈希，在 `256` 行执行 `evaluate(repaired,environment,operator_composition)`，再次进入完整编译/验证；补丁格式失败仍保留原候选。允许接受“消除当前错误但暴露另一错误”的进展候选，不等于 strict acceptance。

**与旧原子提交内核不同。** `formal/SylphTRFormal/DirectOnline.lean:12` 仅有 `commit(fragment)`，`directBoundaryStep:16` 调用 `commitRuleChecked`，动作是一条完整规则的原子提交；文件明确将草稿编辑排除。当前流程包含完整候选排序、细粒度动作检查、可能改写既有步骤的修复。除非建立保留关系，旧的稳定错误/安全剪枝定理不能跨这三种操作边界自动继承。

## 6. 实际语义与理想表述的差异

本节是源码边界记录，不是已完成漏洞复现或判定。需要针对具体主张进一步验证。

1. `env.values` 是声明类型表，`scope` 是局部来源表，`verified` 是经过约束的本地能力。三者不能合并成一个“已知变量集合”。网络收到 `Verified<T>` 只改变前两者中的 scope；状态写入要求能力已存在，避免借状态“洗白”。
2. 一般环境可以包含自由声明；“trusted environment” 表示当前编译器把该结构作为输入权威，不代表自然语言解译绝不会出错。独立需求审计必须另有依据。
3. `sent_messages` 的检查是构造依赖排序，不证明诚实发送者的消息必然送达、不被替换或只接收一次。主动网络语义属于 Tamarin 模型。
4. `state_available` 是每个声明 ID 的布尔量，不是运行时事实多重集；编译期最多消费一次不能单独证明并发协议的抗重放或注入认证。
5. `confirm_session_key` 只记录显式标志，投影为 no-op；实际 key-possession 比较、对方 share 的可信绑定和最终性质证明是不同机制。不能把该动作名解释成“完成了一个已证明的密钥确认协议”。
6. 当前 `equality_parent` 在整个展开过程中保留，而 `scope`/`verified` 每步重置。依赖等价化利用跨步累计的显式比较。要证明它对应真实运行条件，需说明在哪些路由/前提下过去的 `Eq` 可由后继规则继承；单看并查集合并不构成这个证明。
7. 大多数构造器记录内容依赖，但 `project_pair`、`decrypt_owned` 刻意把输出视为新局部观察，`derive_session_key` 则单独记录对方 share 来源。这不是统一的“所有产出都等于全部输入闭包”规则。
8. 一般语言的认证关系检查很多是“声明了该关系才核对”。某个有限 profile 可以收紧它；不能把 profile 的假设推广成所有 27 个动作的结论。
9. 收到一个类型为 Signature/Hash/Ciphertext 的值，不会把内部消息加入 scope。Pair/解密析构需要明确动作；Pair 及加密等扩展有独立编译边界与测试，不应凭新增动作存在就宣称全部获得了同一证明等级。
10. 本次源码还包含 `test_semantic_action_construction_export`、`test_lean_block_export`、`test_lean_machine_segments`、`test_lean_state_routes`、`test_encrypted_surface_trace`、`test_encrypted_state_bridge` 等对应检查。它们说明目前并非“完全没有实现桥接”，但每项的支持片段、反射检查范围和未证明的出口应逐模块核对，不能将有限导出/实例检查升级为任意 Python 运行的普遍 refinement theorem。

## 7. 推荐首先深入形式化的有限片段

可选择签名认证的动作骨架：fresh、receive/send、transcript/bind、sign/verify、线性状态创建/消费、Running/Commit、terminate。它已足以覆盖“生成挑战→保存等待状态→对方签名→恢复等待状态→验证→提交事件”。优先验证类型正确的值来源、Verified 的不可伪造导入路径和一步状态消费。

如果直接复用 `signed-authentication-v1`，必须保留它真实的限制：恰好两角色、一组无歧义且未泄露的签名密钥、显式线性状态、单个 noninjective agreement、固定身份和 transcript 关系；该 profile 不允许持久状态或在状态里存 Verified。需要研究“跨状态携带验证能力”时，应明确作为另一个受限状态片段，不能声称它已包含在此 profile。

证明工作应复用已有动作/状态/规则桥接模块，给出每一出口的支持与不支持清单。目标是证明一个与实际实现对应的有限结论，而不是声称自然语言、全部 27 动作、所有编译扩展、Tamarin 运行与修复策略已经端到端等价。

## 8. 可直接定位的源码与测试

- [动作展开器](C:/Users/Leezx/Documents/ChatGPT/论文B/sylph-tr-paper-b/src/sylph_tr/compiler/semantic_action_elaboration.py:37)
- [需求环境](C:/Users/Leezx/Documents/ChatGPT/论文B/sylph-tr-paper-b/src/sylph_tr/requirements/semantic_action_environment.py:29)
- [语义类型与共享检查](C:/Users/Leezx/Documents/ChatGPT/论文B/sylph-tr-paper-b/src/sylph_tr/generation/planning/semantic_action_types.py:130)
- [动作投影与编译](C:/Users/Leezx/Documents/ChatGPT/论文B/sylph-tr-paper-b/src/sylph_tr/generation/planning/semantic_action_plan.py:69)
- [调度和原子性转换](C:/Users/Leezx/Documents/ChatGPT/论文B/sylph-tr-paper-b/src/sylph_tr/compiler/semantic_action_scheduling.py:21)
- [统一候选流水线](C:/Users/Leezx/Documents/ChatGPT/论文B/sylph-tr-paper-b/src/sylph_tr/runtime/workflow/semantic_action_pipeline.py:733)
- [规则封闭检查](C:/Users/Leezx/Documents/ChatGPT/论文B/sylph-tr-paper-b/src/sylph_tr/verification/protocol_rule_sealer.py:78)
- [局部修复边界](C:/Users/Leezx/Documents/ChatGPT/论文B/sylph-tr-paper-b/src/sylph_tr/generation/repair/semantic_action_repairs.py:28)
- [现有签名有限片段](C:/Users/Leezx/Documents/ChatGPT/论文B/sylph-tr-paper-b/src/sylph_tr/generation/bounded_signature.py:18)
- [一般动作测试](C:/Users/Leezx/Documents/ChatGPT/论文B/sylph-tr-paper-b/tests/unit/test_semantic_action_plan.py:617)
- [Pair 测试](C:/Users/Leezx/Documents/ChatGPT/论文B/sylph-tr-paper-b/tests/unit/test_semantic_pair_fields.py:30)
- [加密测试](C:/Users/Leezx/Documents/ChatGPT/论文B/sylph-tr-paper-b/tests/unit/test_semantic_asymmetric_encryption.py:102)
- [密钥身份测试](C:/Users/Leezx/Documents/ChatGPT/论文B/sylph-tr-paper-b/tests/unit/test_semantic_signature_key_identity.py:59)
- [状态凭证来源测试](C:/Users/Leezx/Documents/ChatGPT/论文B/sylph-tr-paper-b/tests/unit/test_verified_state_provenance.py:41)
- [构造观察导出测试](C:/Users/Leezx/Documents/ChatGPT/论文B/sylph-tr-paper-b/tests/integration/test_semantic_action_construction_export.py:29)
- [实际机器片段对应测试](C:/Users/Leezx/Documents/ChatGPT/论文B/sylph-tr-paper-b/tests/integration/test_lean_machine_segments.py:123)
- [旧规则原子提交内核](C:/Users/Leezx/Documents/ChatGPT/论文B/sylph-tr-paper-b/formal/SylphTRFormal/DirectOnline.lean:12)

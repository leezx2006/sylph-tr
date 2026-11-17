# 当前协议构造过程的数学定义与实现对应

日期：2026-09-13。研究对象为当前 `semantic_action` 主链。本报告解释系统怎样检查模型提出的动作、怎样积累构造信息、怎样形成 Tamarin 模型，以及这些步骤目前能获得哪些形式化保证。

本轮新增的是**构造时作用域、认证凭证与状态资源的有限可执行投影**，并用真实 Python 检查器产生的轨迹检验对应实例。它不替代已有 `DirectOnline` 的原子规则提交模型，也不替代 `formal/experimental` 中的密码项、状态及目标轨迹桥接。没有把这些不同层次的结果合并称为完整 Python refinement。

## 1 实际执行的三个层次

```mermaid
flowchart TD
  A[结构化需求环境] --> B[模型提出 Semantic Action Plan]
  B --> C[配置检查与确定性预处理]
  C --> D[按步骤和动作逐项检查]
  D --> E[Typed Action IR]
  E --> F[主机投影到 Protocol DSL]
  F --> G[既有编译器生成规则与性质]
  G --> H[Tamarin 规则检查和目标分析]
  H --> I[分别报告机器性质与保真审核]
```

1. **需求与计划层。** `RequirementEnvironment` 声明角色、值、类型、密钥、消息、状态、事件、目标和内容绑定关系。输入经过结构校验，并不因此自动成为对自然语言的正确理解。计划只引用声明的标识符和动作，不自行声明底层变量、密码项或性质公式。
2. **构造检查层。** `elaborate_semantic_action_plan` 先检查可选的有限协议配置，然后展开阶段、规范化状态输入顺序、调度步骤并预检跨步骤依赖，再逐动作更新检查状态。成功返回 Typed Action IR；失败抛出带代码和位置的诊断。
3. **编译与分析层。** `project_semantic_action_plan_to_protocol_dsl` 使用已接受的动作重新构造底层项和规则；`compile_semantic_action_plan` 调用既有 DSL 编译器。运行管线随后执行逐规则检查、完整检查及性质证明。动作检查通过、成功生成源码、Tamarin 性质通过和严格接受是四种不同结果。

主要入口：`requirements/semantic_action_environment.py`、`compiler/semantic_action_scheduling.py`、`compiler/semantic_action_elaboration.py`、`generation/planning/semantic_action_plan.py`、`verification/protocol_rule_sealer.py`。完整动作及链路定位见[规则目录](semantic-action-rule-catalog-20260913.md)。

## 2 对象和符号

定义固定环境：

\[
E=(R,V,\tau,\operatorname{creator},U,I,\mathcal K,\mathcal M,\mathcal S,\mathcal E,\mathcal G,\mathcal R).
\]

| 符号 | 含义 | 实际来源 |
|---|---|---|
| \(R,V\) | 角色和值标识符集合 | `roles`、`values` |
| \(\tau(v)\) | 声明的递归语义类型 | `SemanticType`，含 key 身份及消息类型等参数 |
| \(\operatorname{creator}(v)\) | 被允许生成新鲜值的角色 | `value_creators` |
| \(U,I(r)\) | 公开值、角色初始值 | `public_values`、`initial_values` |
| \(\mathcal K\) | 密钥种类、所有者、信任来源和配对关系 | `keys` |
| \(\mathcal M\) | 消息发送方、接收方及字段 | `messages` |
| \(\mathcal S\) | 状态字段、访问者、持久性及初始标记 | `states` |
| \(\mathcal E,\mathcal G\) | 事件参数、凭证门槛、发射角色与安全目标 | `events`、`security_goals` |
| \(\mathcal R\) | transcript、认证、等式、加密及密钥关系 | `semantic_relations` |

计划是步骤序列 \(P=[(id_i,r_i,[a_{i1},\ldots,a_{im_i}])]\)。源计划先由预处理函数 \(N_E\) 转成被检查的步骤序列。**源码列出的顺序与最终检查顺序可能不同**，不能直接对原始 JSON 下标宣称构造轨迹成立。

### 2.1 完整检查器的状态族

完整 Python 检查状态可按生命周期分组，不能用一个含义不清的“知识集合”全部代替：

| 生命周期 | 实际状态 | 数学含义 |
|---|---|---|
| 每步骤重置 | `scope`、`bound_here` | 可引用的值集合 \(L\)，本步骤绑定集合 \(B\) |
| 每步骤重置 | `verified`、`terminal` | 本步骤可使用的认证凭证 \(A\)，是否已终止 \(t\) |
| 每步骤重置 | `step_created_states` | 本步骤创建的状态 \(C\) |
| 每步骤重置 | `received_here`、`received_or_state_bound`、`locally_derived_here` | 来源分类，用于别名与真实性判断 |
| 跨步骤保留 | `state_available`、创建及消费计数 | 构造生命周期 \(D,c^+,c^-\) |
| 跨步骤保留 | `sent_messages`、`emitted_events`、`emitted_event_roles` | 已声明发送及事件覆盖记录 |
| 跨步骤保留 | `prior_role_bindings` | 先前步骤的局部绑定位置，用于要求显式延续状态 |
| 跨步骤保留 | `value_dependencies`、`verification_dependencies`、`equality_parent` | 值依赖、认证覆盖和等价类 |
| 混合生命周期 | 配对构造、加密覆盖、DH 与密钥确认记录 | 当前一般动作集的专用检查状态，见规则目录 |

进入角色 \(r\) 的新步骤时：

\[
L:=U\cup I(r),\qquad A:=\varnothing,\quad B:=\varnothing,\quad C:=\varnothing,\quad t:=\mathrm{false}.
\]

上一条规则里“知道”的值不会自动留在下一条规则的局部作用域。需要消息、状态或环境明确提供。\(v\in V\) 仅表示存在声明，不能推出 \(v\in L\)。同样，\(\tau(v)=\mathrm{Verified}(T)\) 不能推出 \(v\in A\)。

### 2.2 新 Lean 模块的精确投影

`SemanticActionConstruction.Config` 采用以下分量：

\[
Q=(L,A,B,D,C,C_{lin},N,J,t,T).
\]

其中 \(D\) 为当前可用状态标识符集合，\(C_{lin}\) 为本步骤新建的线性状态集合，\(N\) 是保留重复项的消费历史，\(J\) 是已发送消息集合，\(T\) 表示是否曾出现终止步骤。其余符号与上表一致。

`scope`、`verified`、`available` 等列表按集合解释；`consumed` 必须保留多重性。\(C_{lin}\)、\(N\)、\(T\) 是从代码计数和终止记录得到的派生投影，并非假装 Python 存在同名变量。

投影覆盖 fresh、receive、send、三种 transcript 构造、sign、verify、状态创建/消费/读取、running/commit 事件和 terminate 共 14 个实际动作名称，外加一个表示步骤切换的 `enter`。它不形式化密码项结构、密钥真实性、完整类型检查、内容绑定、调度正确性或自然语言解释。`construct` 及 `verify` 的输入来自固定环境和具体动作，不能将任意列表自行当成已经验证的签名关系。

## 3 单步规则及诊断

定义带诊断的部分函数：

\[
\delta_E(Q,a)=
\begin{cases}
\operatorname{error}(d),&\text{投影检查产生首个诊断 }d,\\
\operatorname{ok}(\operatorname{update}_E(Q,a)),&\text{检查通过}.
\end{cases}
\]

Lean 中分别实现 `localDiagnostic`、`diagnose`、`applyAction` 和 `runAction`。`step` 将成功结果投影为 `Option Config`，复用已有 `Incremental.Runs` 定义连续执行。

完整 Python 比这个投影检查更多前提。下述规则中“环境合法”包括实际角色、类型、字段及密钥约束；它们的详细实现列于规则目录，不能由新 Lean 模块自动推出。

### 3.1 新鲜值和构造

\[
\frac{\operatorname{creator}(v)=r\quad\tau(v)\text{允许 fresh}\quad v\notin L\cup B}
{(L,A,B,\ldots)\xrightarrow{\mathrm{fresh}(v)}(L\cup\{v\},A,B\cup\{v\},\ldots)}.
\]

对于 transcript，输入必须在作用域内、与环境声明的组件关系一致，输出未绑定；成功后加入输出作用域并记录依赖。签名也需消息在作用域内、角色拥有正确的签名私钥、输出类型及 key 身份匹配。二者都不产生 `verified` 凭证。

Lean 投影证明的是这些操作不会凭空增加 \(A\)，而不是签名不可伪造。无密钥所有权的签名负例由完整 Python 拒绝；导出器会报告该诊断不在当前投影内，不用合成错误结果伪装成 Lean 已覆盖。

### 3.2 接收和发送

\[
\frac{m\in J\quad\operatorname{receiver}(m)=r\quad\operatorname{fields}(m)\cap B=\varnothing}
{Q\xrightarrow{\mathrm{receive}(m)}Q[L:=L\cup\operatorname{fields}(m),\ B:=B\cup\operatorname{fields}(m)]}.
\]

特别地，接收前后 \(A'=A\)。发送要求角色匹配、消息字段全部在 \(L\)，并将消息编号加入 \(J\)。这里的“已经发送”是诚实构造计划的顺序检查，不表示网络运行时只能接收诚实消息；Tamarin 的攻击者网络模型是另一层语义。

### 3.3 验签与事件

完整检查要求消息与签名均可引用、验证密钥合法且来源受支持、密钥配对正确、输出类型和环境认证关系一致。检查通过后，在构造层引入符号凭证 \(w\)：

如果动作另有 `public_key_ref`，该值也必须在作用域中，并符合实际密钥配对与类型约束。有限投影保留它的作用域要求；密钥类型和身份判断仍由完整主机检查承担。

\[
L'=L\cup\{w\},\qquad A'=A\cup\{w\}.
\]

这表示生成模型包含受约束的验签操作，不是 Python 已经验证某个运行时签名。目标模型使用实际 `verify` 项及等式 restriction，运行路径是否存在仍由模型分析决定。

受保护事件满足：

\[
\frac{\operatorname{args}(e)\subseteq L\quad\operatorname{guards}(e)\subseteq A\quad\operatorname{emitter}(e)=r}
{Q\xrightarrow{\mathrm{emit}(e)}Q}.
\]

完整检查器另记录事件覆盖；新投影的 `emit` 不保存事件序列，证明重点仅是门槛不能绕过。没有凭证时产生 `event.commit_before_verification`，即使同名值已经在 \(L\) 中。

### 3.4 状态与跨步骤延续

写状态 \(s\) 时，字段必须可引用，所有声明为 Verified 的字段还必须属于 \(A\)，且状态尚不可用、不是初始状态。成功后加入 \(D,C\)，线性状态另加入 \(C_{lin}\)。

诊断顺序也属于定义：实现按声明字段顺序，先检查当前字段作用域，再检查它是否缺少 Verified 凭证，然后处理下一个字段。新 Lean 内核使用 `stateFieldsDiagnostic` 保留这个顺序；不能先对所有字段检查作用域再统一检查凭证，否则多种错误共存时会报告不同的第一处错误。

读或消费状态时，从固定环境取得字段 \(F_s\) 及其 Verified 子集 \(W_s\)：

\[
L'=L\cup F_s,\qquad A'=A\cup W_s.
\]

消费还要求状态可用、非持久、非本步骤刚创建，然后删除 \(D\) 中该状态并在 \(N\) 中记录一次。持久读取保留 \(D\)。环境校验禁止初始状态预装 Verified 字段；可信状态的凭证不能由网络值直接写入。

新内核的状态动作由导出器提供固定字段。这一投影本身没有证明“同一状态 ID 的所有操作永远使用同一字段列表”；有限实例由环境绑定导出保证，普遍证明属于后续桥接义务。现有 `experimental/VerifiedStateFlow.lean` 对另一套固定保存/恢复模型证明来源不变量，不能不经映射就直接移植其结论。

### 3.5 结束与失败

`terminate` 禁止本步骤同时留下新建线性输出。完整计划还检查线性状态是否最终被消费、消费次数、事件及角色覆盖、内容关系覆盖和至少一个终止步骤。

新内核的 `finish` 只覆盖三项：无可用线性状态、消费列表无重复、曾有终止步骤。这是完整结束条件的子集。

Python 发生诊断时不返回合法 IR，但某些分支可能已经修改本次调用内部的临时集合。新内核返回 `Except.error`，只表达“对调用者不返回下一合法状态”，**不证明 Python 在失败前进行了事务回滚**。导出器保留失败操作的前态和诊断，不伪造其后态。

修复是改动计划后重新调度、检查与编译；它不是在旧规则封闭关系内追加内容。旧 `Extends` 的稳定错误定理不能用于宣称任意改写修复都不存在解。

## 4 一个完整构造实例

使用公开开发例 `examples/bounded-signature-v1/normal`，不是模型新生成结果，也不是盲测。签名消息为：

\[
m=\langle\mathrm{alice\_id},\mathrm{bob\_id},\mathrm{challenge}\rangle,
\qquad \sigma=\operatorname{sign}(m,sk_A).
\]

| 调度后的步骤 | 动作 | 作用域或状态的关键变化 |
|---|---|---|
| BobChallenge | fresh challenge | Bob 局部得到 challenge |
| 同上 | create PendingChallenge | challenge 保存到线性延续状态 |
| 同上 | send ChallengeMessage | 消息编号进入已发送集合 |
| AliceResponse | receive ChallengeMessage | Alice 新步骤从公开值起步，再收到 challenge |
| 同上 | build transcript | 由两个身份和 challenge 构造 m |
| 同上 | sign | 生成签名表达式，没有产生认证凭证 |
| 同上 | emit running；send authentication | 记录发送方事件并发送签名 |
| BobAccept | receive authentication | 接收签名；此时本步骤仍没有 challenge |
| 同上 | consume PendingChallenge | 恢复 challenge，并消费线性状态 |
| 同上 | build transcript | 重建本地期望的 m |
| 同上 | verify | 在构造状态中加入 verified_auth 凭证 |
| 同上 | emit commit；terminate | 凭证门槛通过，结束该步骤 |

共 14 个操作。原始 BobAccept 把 consume 放在 receive 之前，实际预处理改为先 receive 再 consume；导出的 Lean 见证跟随真实观测顺序。

成功编译得到初始化规则及三个协议规则。接收方规则包含 `State_PendingChallenge`、`In(alice_signature)` 和受信公钥前提，并同时生成 `Eq(verify(...), true)` 与 Commit 事件。Tamarin 的规则是原子多重集重写，不能把动作列表里的先后顺序直接解释为目标规则内部的时间步骤。

本轮生成的源码、逐操作观测与绑定身份保存在 `artifacts/semantic-action-formalization-20260913/`。本轮没有启动新的 Tamarin 证明，生成模型不能在报告中被记成新证明成功。

### 4.1 拒绝实例

把 BobAccept 的 Commit 移到 verify 前面，其余输入保持不变。检查器在 Commit 处得到：

\[
\operatorname{guards}(\mathrm{BobCommit})=\{\mathrm{verified\_auth}\},
\qquad A=\varnothing.
\]

因此抛出 `event.commit_before_verification`。导出见证从同一初态重放所有此前操作，并要求 Lean 得到同一诊断，而不是把“失败”当作任意异常。

另有通用动作检查器的开发负例：让 Verified 外形的值成为公开数据并通过消息接收，删除真正的 verify。该值可以进入 \(L\)，仍不会进入 \(A\)，Commit 被拒绝。它**不属于 signed-authentication-v1 配置内样本**；该配置更早就以 `profile.type` 拒绝公开 Verified。测试分别覆盖通用检查规则与配置规则，不在导出器中移除配置。

可信状态延续的开发正例则先验签、把凭证保存到新状态、进入下一步骤，再消费状态并发出 Commit。这展示作用域重置与凭证恢复的差别，同样明确作为通用动作片段，而非扩大 v1 配置的保证。

## 5 定理和保证层级

新内核定义：

\[
\operatorname{Inv}(Q)\equiv(A\subseteq L)\land(B\subseteq L).
\]

`applyAction_preserves` 对每类具体更新做分类证明；状态操作另验证其凭证字段属于状态字段。`step_preserves_invariant` 从实际检查成功推得更新保持不变量，再用既有 `Runs` 归纳到序列。它没有把“每步保持”作为未证明的接口假设。

此外，证据来源分类证明说明：新出现的凭证只能由 verify 的输出或明确状态读取/消费提供。receive、fresh、construct 和 sign 都不能新授予凭证。这里仍须区分“定位到状态恢复操作”与“普遍追溯到最初验签”：后者需要固定环境和存储历史的对应证明。

线性相关结论针对构造中的状态标识符和消费记录；不能由此直接推出无限并发会话下的抗重放。最终性结论只覆盖 `finish` 明确检查的子条件。

| 层级 | 本轮材料 | 可以声称 |
|---|---|---|
| 数学系统内 | 新 Lean 定义及定理 | 对该有限投影的具体状态更新建立性质 |
| 有限实例对应 | 真实 Python 观测 → 独立 Lean 重放 → 逐步比较 | 本次样本的 scope、verified、available 前后态及诊断与投影一致；不是完整 Config 全字段对应 |
| 普遍实现符合性 | 尚未完成 | 不能声称任意 Python 执行都等价于 Lean |
| 目标模型安全 | 本轮未新运行 Tamarin | 不能由构造轨迹见证代替安全性质证明 |
| 自然语言保真 | 未由本轮建立 | 不能把需求校验或模型证明提升为原文语义等价 |

具体定理名和当次构建证据同时记录在 `formal/CLAIMS.md` 及本轮验证摘要。

## 6 对应表与复现

| 数学规则 | Lean | Python | 验证位置 |
|---|---|---|---|
| 步骤局部重置 | `Action.enter` | elaborator 每步初始化 scope、verified 等 | 完整样本、可信状态延续样本 |
| 值绑定与构造 | `fresh/construct/sign` | fresh、transcript、sign 分支和 bind_output | 完整样本逐操作前后态 |
| 接收不授权 | `receive_never_authorizes` | receive 只更新 scope 及来源分类 | 网络 Verified 外形负例 |
| 凭证来源分类 | `action_evidence_source`、`runs_evidence_sources` | verify 与可信状态读取 | 完整样本、跨步凭证样本 |
| 事件门槛 | `emit` 的诊断规则 | missing_guards 检查 | 提前 Commit 负例 |
| 状态消费和结束 | `consume`、`finish` | state_available、consume_count、终止检查 | Lean 正负见证及真实构造样本 |
| 全序列范围不变量 | `runs_preserve_scope` 证明 verified/boundHere 属于 scope | 实例观测只比较 scope、verified、available，未直接观测 bound_here | 连续 Lean 状态重放 |
| 规则原子提交 | 既有 `DirectOnline` | 旧 direct 边界适配器 | 已有机制，非本轮动作投影的实现等价结论 |
| 目标项与运行桥接 | `formal/experimental` 既有模块 | lean_block_export 等 | 原有独立开发桥，不能自动扩展本轮保证 |

导出器为 `src/sylph_tr/verification/semantic_action_construction_export.py`，仅供主动调用的开发验证，不接入生产准入。它重新调用真实 elaborator，使用实际 `_observations` 获取预期投影；Lean 从单一初态执行自己的更新函数。预期输出不会被复制为 Lean 的下一状态。

实际比较的是三个集合投影：作用域、认证凭证、可用状态。`boundHere`、发送记录、消费历史及终止记录在 Lean 中由动作连续计算，但没有逐项从 Python 导出并比较；它们的普遍实现对应仍未建立。

导出器只接受当前投影覆盖的动作和失败诊断，未建模的密钥或配置错误不能伪装成已覆盖见证。状态、消息和凭证字段取自经过实际校验的环境；计划及环境均绑定摘要。摘要用于识别输入，不证明语义。

复现命令及新鲜输出见 `artifacts/semantic-action-formalization-20260913/SUMMARY.md`。对应测试文件为 `tests/integration/test_semantic_action_construction_export.py`。保留最初失败测试记录；不得把导出成功当成 Lean 已经执行。

## 7 尚未完成的义务

1. 将全部 27 类动作的类型、密钥身份、内容依赖、等式及别名约束统一到可执行数学内核；当前新投影只覆盖其中 14 个动作名称的部分状态语义。
2. 证明完整环境到 Lean 参数的映射保持字段身份、角色权限与状态凭证对应；本轮只对具体输入生成检查见证。
3. 证明预处理、调度、阶段展开和局部作用域之间的普遍对应关系；当前使用真实调度结果对齐实例。
4. 将构造期凭证来源、既有保存恢复来源模型和目标项/轨迹桥接建立明确连接。它们现在是互补结果，不能直接串成全链定理。
5. 证明当前 Python 编译与目标 Tamarin 语义的普遍对应，并覆盖实际攻击者、等式理论与并发范围。
6. 为改写、回退和重新编译建立与原子提交不同的修复语义。旧稳定证书的扩展条件继续保留，不能随改写失效后仍沿用。
7. 独立解决需求与自然语言的保真问题；本轮没有给出任意自然语言输入的充分性保证。

本轮的进展是把“逐动作构造”的一部分从代码规则提升为可执行数学对象、证明其局部及序列性质，并与真实构造轨迹建立可重放实例对应。其适用范围随源文件和证据明确记录，不扩大现有产品的安全承诺。

# 论文 C：从 Tamarin 模型到可验证实现的可追踪 Refinement

## 1. 论文定位

候选题目：

> **Proof-Carrying Refinement from Generated Protocol Models to Verified Implementations**

系统安全版本：

> **From Generated Security Models to Interoperable Implementations with Trace-Linked Assurance**

首选投稿方向：

- supported fragment、真实工具闭环和 artifact 是主体：TACAS；
- trace refinement 与组合定理强：CAV / CSF；
- 有真实协议、运行实现、互操作和实质安全后果：USENIX Security / CCS / NDSS。

## 2. 核心问题

Tamarin proof 只针对符号模型；I/O specification generator 成功不代表实现验证成功；实现 verifier 成功仍依赖消息编码、密码学库、网络、并发和运行环境假设。

论文要建立一条有明确边界、来源和证据的 refinement chain：

```text
requirement / independent contract
    -> canonical Protocol DSL
    -> deterministic Tamarin model
    -> symbolic proof
    -> generated I/O specification
    -> concrete implementation and adapters
    -> implementation verification
    -> hash-bound proof-carrying artifact
```

创新不能只是调用 Tamigloo。已有工作已经研究安全协议从设计到互操作实现的验证。Sylph-TR 的差异应落在：

- 输入模型由不可信生成器产生；
- requirement contract 到实现 observation 的可追踪性；
- DSL/compiler/refinement/implementation 全链 provenance；
- backend 不兼容时显式拒绝；
- 生成式错误、模型接口漂移和实现编码错误的联合检测。

## 3. 理论设想

定义各层轨迹：

- \(Tr_D(P)\)：Protocol DSL 的轨迹；
- \(Tr_T(C(P))\)：编译后 Tamarin 模型轨迹；
- \(Tr_I(S)\)：I/O specification 允许的交互；
- \(Tr_E(E)\)：具体实现的外部执行。

通过明确的观察投影 \(\pi\) 建立关系：

\[
\pi_T(Tr_T(C(P)))\approx\pi_D(Tr_D(P)),
\]

\[
\pi_I(Tr_I(S))\preceq\pi_T(Tr_T(C(P))),
\]

\[
\pi_E(Tr_E(E))\preceq\pi_I(Tr_I(S)).
\]

最终只能给条件结论：在声明的 DSL/Tamarin fragment、symbolic threat model、compiler、generator、implementation verifier、crypto library、serialization 和 runtime assumptions 下，指定 trace property 被传递。

最低理论结果：

1. DSL→Tamarin 核心 fragment 的 observable forward simulation；
2. Tamarin→I/O specification 的 profile adequacy 和来源映射；
3. I/O obligation→implementation verifier obligation correspondence；
4. hash/provenance binding 的完整性命题；
5. 各阶段组合成条件 end-to-end trace refinement 的定理；
6. unsupported constructs、equational theories、state patterns 和 effects 的明确边界。

## 4. 研究问题

- RQ1：生成且验证通过的模型中，有多少属于可 refinement fragment？
- RQ2：required/forbidden observations 跨 DSL、Tamarin、I/O spec 和实现是否保持？
- RQ3：链式检查能发现多少 encoding、mapping、binding 和 crypto adapter 错误？
- RQ4：相对人工 I/O specification 和 annotations，减少多少工作量？
- RQ5：独立角色或不同语言实现能否互操作并保持声明性质？
- RQ6：最终结论依赖哪些库、runtime、network 和 symbolic abstraction？

## 5. 当前入口与真实边界

现有入口：

- `src/sylph_tr/refinement/artifact.py`
- `src/sylph_tr/refinement/__init__.py`
- `docs/protocol-refinement-artifact-integration.md`
- `tests/test_refinement_artifact.py`
- `third_party/protocol-verification-refinement/`

目前只能称为 artifact integration：固定版本下载、SHA-256、解压树 hash、Tamigloo profile 预检、job preparation 和上游 generator 调用。

上游并非任意 Tamarin 的通用后端，依赖特定 role/state/rule pattern。preflight 只是保守词法检查，真正兼容性以上游 generator 为准。生成 I/O spec 也不等于 implementation verified。

## 6. 系统实现设想

1. 定义 machine-readable `RefinementProfile`，枚举支持的 rule、state、action、term 和 equational fragment。
2. 实现 profile-specific lowering；只影响可选 backend，不能削弱 Protocol DSL 全局语义。
3. 建立 `DSL node -> Tamarin span -> I/O obligation -> implementation annotation/result` source map。
4. 建立 manifest，记录 input/output hashes、tool versions、commands、proof output 和 assumptions。
5. 解析 Gobra 或 VeriFast 的真实结果，区分 success、failure、timeout、unknown 和 tool error。
6. 接入具体消息编码、tagging、serialization、parser 和 crypto API adapter。
7. 生成 end-to-end certificate，但每个阶段的证据仍保持独立。
8. 先选上游真实支持的最小协议闭环，再增加第二、第三个协议。

`access_roles`、`terminal=true`、actionless transition 等 DSL 语义不能因为 backend 不支持就被全局禁止；应输出 profile incompatibility。

## 7. 实验方案

实例选择：

- 先用官方 artifact 自带且可复现的 DH 等案例建立基线；
- 再选择 2–3 个经过 compatibility audit 的认证或密钥交换协议；
- 至少一个案例包含 compromise、state 或重要 binding；
- 不先承诺大型真实协议，以实际工具能力为准。

对照：

- 官方上游原始流程；
- Sylph-TR hash-bound automated refinement；
- 无 source map 的普通生成；
- 人工 I/O specification/annotations；
- 只做 Tamarin proof、不做 implementation verification。

错误注入：

- message field swap/drop；
- domain-separation tag 缺失；
- identity/session/payload binding omission；
- role/state mapping error；
- parser ambiguity、trailing data；
- crypto operand/key type mismatch；
- nonce reuse/freshness replacement；
- compromise boundary 错误；
- implementation branch 与模型 action 不一致。

指标：

- backend-compatible coverage；
- complete refinement success；
- injected bug detection；
- gold false rejection；
- manual annotation effort；
- proof/check time；
- source-map completeness；
- reproducibility；
- interoperability；
- TCB 和未证明代码规模。

## 8. 可发表门槛与风险

TACAS 最低版本：明确 supported fragment、真实 generator/verifier 闭环、source map、可复现 artifact、多个协议和错误注入。

CAV/CSF 增强版：形式化 observable trace refinement、组合定理和严格 assumptions。

安全顶会版本还必须具备：真实非玩具协议、可运行和最好互操作的实现、实质安全后果或新发现，以及为什么现有 Tamarin→implementation 工作不能替代本系统。

若 backend 很窄，就定位为 checked compatibility + proof-carrying provenance；无法证明上游 generator 时将其列为 TCB；一次只先闭环一个 verifier，不同时铺开 Gobra 和 VeriFast。

## 9. 可直接交给 Codex 的主提示词

```text
你正在 D:\sylph-tr 仓库中负责论文 C：从生成的 Tamarin 协议模型到可验证实现的可追踪 refinement。

目标：在当前 Tamigloo/Gobra/VeriFast artifact integration 上建立一条有明确 supported fragment、观察语义、source map、工具版本、hash 和 assumptions 的链：Protocol DSL -> deterministic Tamarin -> symbolic proof -> I/O specification -> concrete implementation -> implementation verification。目标是 proof-carrying、trace-linked assurance，不是把多个工具成功误写成无条件端到端安全。

先读：
- docs/protocol-refinement-artifact-integration.md
- src/sylph_tr/refinement/
- tests/test_refinement_artifact.py
- src/sylph_tr/generation/deterministic_codegen.py
- src/sylph_tr/generation/protocol_dsl.py
- third_party/protocol-verification-refinement 中实际使用的上游文档和代码

强制约束：
1. 区分上游已有贡献、Sylph-TR 当前 integration 和论文新增贡献。
2. 不得声称任意 Tamarin 模型都能生成实现；先定义 RefinementProfile。
3. backend 局限不能反向削弱 DSL，不得撤销 access_roles、terminal 或 actionless transition。
4. Tamarin proof、generator success、implementation verifier success 和部署安全是不同证据层。
5. 下载固定不可变版本并验证 SHA；所有 artifact 记录 hash；missing、unknown 或 source-map 断裂时 fail closed。
6. 只对明确 threat model、equational theory、crypto、serialization、network 和 runtime assumptions 给条件结论。
7. 不把测试冒充上游 generator 的形式证明；无法证明的组件进入 TCB。
8. 保留用户未相关改动；搜索优先 rg，编辑使用 apply_patch，不执行破坏性操作。

工作包：
A. 只读审计上游支持的 rule/state/term patterns、当前 preflight、真实 generator/verifier 缺口，形成 upstream-vs-local contribution table。
B. 定义 machine-readable RefinementProfile、supported fragment 和 compatibility diagnostics；诊断包含 code、path/span、actual、expected、backend impact。
C. 实现 profile-specific lowering/adapter，不改变 canonical DSL 全局语义。
D. 建立 DSL node -> Tamarin source span -> I/O obligation -> implementation annotation/check result 的 source map。
E. 设计 RefinementManifest/Certificate，绑定 contract、DSL、compiler、Tamarin、proof、generator、I/O specs、implementation、verifier、versions、commands、hashes 和 assumptions。
F. 实际运行上游 generator 和一个 implementation verifier；准确解析 success/failure/timeout/unknown/tool error。
G. 为一个语言和 crypto library 明确消息编码、tag、parser、freshness、key type 和 network assumptions。
H. 选择经 compatibility audit 的 2-3 个协议，建立 gold pipeline、interoperability checks 和 bug injection。
I. 定义各层 observable traces 和 refinement relations，完成核心 fragment 的 DSL->Tamarin、Tamarin->I/O、implementation conformance 组合论证。
J. 写清 TCB、unsupported constructs、counterexamples 和 proof gaps。

必要测试：
- 固定版本、SHA、tree hash、防目录穿越、offline cache 和 manifest replay；
- supported case 通过、unsupported rule/state/term 清晰拒绝；
- 每个 contract observation 可跨阶段追踪，断链 fail closed；
- verifier success/failure/timeout/unknown/tool error 分层；
- field swap/drop、tag omission、binding omission、role mapping、parser ambiguity、crypto operand、nonce reuse mutation；
- canonical input 的可复现生成和 hash；
- 真实 generator + implementation verifier + interoperability smoke；
- 只有 Tamarin proof 或 generator success 时，最终状态不得显示 implementation verified。

验收：
- 至少一个协议从 DSL 到真实 implementation verifier 完整闭环；
- supported/unsupported fragment 可机器检查；
- missing/unknown/hash mismatch 无法得到最终 verified；
- source map 把 contract observation 追踪到实现检查；
- 至少一组 gold implementation 和系统化 bug mutants；
- 不重复声称 Tamigloo 上游已有贡献；
- 给出组合定理的精确假设、TCB 和反例边界；
- 交付代码、测试、artifact、formal notes、experiment report 和 claim-evidence matrix。

执行顺序：先做只读 upstream/local audit；选择最小协议和单一 verifier 跑通真实闭环；再增加 source map、manifest 和 mutation；最后扩展协议并建立形式论证。逐阶段保存命令、环境、stdout/stderr、版本和 hash，并运行相关与完整测试。
```

## 10. 通用研究纪律

- 相关工作必须查阅论文和官方 artifact，禁止虚构引用或忽略重叠贡献。
- 测试和差分实验是实现证据，不是 refinement theorem。
- 每层证据独立保存，不把多个绿色状态合并成无条件安全。
- 每项 claim 建立 `Claim / Assumptions / Evidence / Artifact / Status / Limitations` 矩阵。


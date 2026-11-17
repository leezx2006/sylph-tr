# 论文 A：相关模型—性质漂移与候选独立认证

## 1. 论文定位

候选题目：

> **When Verified Is Wrong: Detecting Correlated Semantic Drift in LLM-Generated Security-Protocol Specifications**

形式方法版本：

> **Candidate-Independent Certification of Correlated Model–Property Drift in Generated Protocol Specifications**

首选投稿方向：

- 工程、生成质量和大规模实证占主导：ASE / ICSE / FSE；
- 不可区分性、契约语义和 evaluator soundness 占主导：TACAS / CAV；
- 只有出现真实协议安全后果、自然漂移规模证据和端到端 intervention，才考虑 USENIX Security / CCS / NDSS。

## 2. 核心问题

LLM 同时生成协议模型 \(M\) 和性质 \(\Phi\) 时，可能在两侧删除或改变同一个需求元素。例如模型不再认证 payload \(d\)，性质也同时删除对 \(d\) 的约束。此时类型、action interface 和 Tamarin proof 都可能通过：

\[
M'\models\Phi',
\]

但相对于原始需求 \(R\)：

\[
\neg Adeq_R(M',\Phi').
\]

论文要研究的不是笼统的“规格也可能有 bug”，而是以下窄组合：

1. 模型和性质由同一生成流程联合产生；
2. 两侧产生匹配的相关错误；
3. 错误保持内部接口或 verifier result；
4. 只有候选生成过程之外的需求锚点才能可靠区分。

## 3. 理论设想

定义 artifact：

\[
A=(M,\Phi).
\]

定义需求无关的内生观察：

\[
E(A)=(Schema(A),Types(A),Interface(A),Verify(A)).
\]

定义 \(A_1\equiv_E A_2\iff E(A_1)=E(A_2)\)。如果存在 \(A_1,A_2\) 满足：

\[
A_1\equiv_E A_2
\quad\land\quad
Adeq_R(A_1)\ne Adeq_R(A_2),
\]

那么任何只能写成 \(G(A)=g(E(A))\) 的确定性 gate 都无法同时正确分类二者。

该定理必须限定观察抽象 \(E\)，不能写成“joint drift 可以绕过所有 internal gate”。

联合变异定义为：

\[
\mu=(\mu_M,\mu_\Phi).
\]

需要形成协议专用 mutation algebra：

- model-only / property-only / joint；
- interface-preserving / verifier-preserving；
- payload、identity、session 和 freshness binding erasure；
- authentication-strength weakening；
- compromise-boundary weakening；
- attacker-model drift；
- requirement-breaking mutation。

候选独立契约：

\[
C_R=(T^+,T^-,B,X),
\]

其中：

- \(T^+\)：required observable traces；
- \(T^-\)：forbidden traces；
- \(B\)：identity/session/payload/freshness bindings；
- \(X\)：compromise exceptions 和适用边界。

最低理论结果：

1. 指定 \(E\) 下的不可区分性定理；
2. mutation family 的 preserved observations 与 violated requirements 分类；
3. 核心 evaluator 对轨迹谓词的 soundness；
4. bounded certificate 的 contract-relative acceptance soundness；
5. 证书覆盖范围和不可检测边界。

## 4. 研究问题

- RQ1：自然生成且 verifier-successful 的候选中，contract-inadequate 的比例是多少？
- RQ2：joint drift 是否比匹配的单边 drift 更容易绕过内生 gate？
- RQ3：各 certificate component 在固定 gold false-rejection 下贡献多少 recall？
- RQ4：是否泛化到未见协议族、密码原语、威胁模型和第二形式语言？
- RQ5：adequacy feedback 能否提高 frozen/OOD strict success，而不只是拒绝更多候选？

## 5. 实现入口与工作包

重点审计：

- `src/sylph_tr/adequacy/contracts.py`
- `src/sylph_tr/adequacy/certificate.py`
- `src/sylph_tr/adequacy/gate.py`
- `src/sylph_tr/adequacy/mutations.py`
- `src/sylph_tr/adequacy/annotation.py`
- `src/sylph_tr/adequacy/experiment.py`
- `src/sylph_tr/adequacy/source_certificate.py`
- `tests/test_semantic_adequacy.py`
- `tests/test_natural_drift_audit.py`

需要补齐：

1. candidate-blind 双人标注、冲突裁决和 agreement；
2. requirement、contract、candidate、compiler、Tamarin 和 verdict 的 hash binding；
3. model-only/property-only/joint 的 2×2 factorial runner；
4. 冻结初始候选和等预算 intervention；
5. protocol-family clustered bootstrap 和 paired exact tests；
6. natural errors 与 synthetic mutations 的覆盖映射；
7. missing evidence、unknown 和 provenance error 的 fail-closed 处理。

## 6. 实验方案

协议族至少覆盖：对称传输、公钥传输、签名认证、challenge-response、认证 DH、密钥泄露、三方密钥分发、重放防御和一个 stateful/group protocol。按完整协议族划分 train/dev/test/OOD，不能只改名后跨集合。

模型至少包括：一个 frontier proprietary model、一个强 open model、一个代码/形式化模型和当前生产模型。冻结模型版本、prompt、seed、预算和 Tamarin 版本。

基线：

- schema/Typed DSL only；
- Tamarin + exists-trace；
- vacuity check；
- generic mutation testing；
- round-trip comparison；
- same-model/cross-model LLM judge；
- independent contract；
- contract + protocol mutation discrimination。

指标：

- parse、compile、Tamarin pass；
- prover-pass-but-inadequate rate；
- strict semantic success；
- mutation recall；
- gold false rejection；
- natural-error coverage；
- latency、cost 和 Tamarin calls；
- protocol-family clustered confidence interval。

关键消融：

- model mutation × property mutation 2×2；
- 分别移除 \(T^+,T^-,B,X\)；
- candidate-visible 与 candidate-blind contract；
- proof-only feedback 与 adequacy-aware feedback；
- natural candidates 与 synthetic mutants 分开报告。

## 7. 可发表门槛与风险

ASE/ICSE 版本至少要有：清晰 fault model、候选盲契约、自然案例、受控 mutation、冻结实证和可复现 artifact。

TACAS/CAV 版本还要有：不可区分性定理、契约轨迹语义、evaluator soundness 和严格的证明边界。

如果自然 prevalence 很低，定位为 assurance/adversarial robustness；如果 intervention 不提升 strict success，只保留 measurement/detection 主张；如果理论未闭合，不把测试包装成证明。

## 8. 可直接交给 Codex 的主提示词

```text
你正在 D:\sylph-tr 仓库中负责论文 A：相关模型—性质漂移与候选独立认证。

目标：研究 LLM 联合生成协议模型 M 与安全性质 Phi 时产生的 correlated model–property drift。重点是模型和性质出现匹配错误后，Schema、类型、接口和 Tamarin verifier result 仍可能保持不变。建立 candidate-independent requirement contract 和可审计 certificate，在声明的有限 obligation 与 mutation family 上检测这种 false assurance。

先读：
- docs/research/semantic-adequacy-paper-outline.md
- docs/research/formal-results.md
- docs/research/global-literature-methodology-validation-report.md
- src/sylph_tr/adequacy/
- tests/test_semantic_adequacy.py
- tests/test_natural_drift_audit.py

强制约束：
1. 不把文档、pilot 数字或测试当成已发表事实；从代码和原始 artifact 验证。
2. 区分已实现、测试支持、经验假设、条件定理、待证明和待实验。
3. 不得声称所有 joint drift 都绕过所有 internal gates；定理必须限定 E(A)。
4. mutation score 不能代表自然错误完备性；Tamarin proof 不能代表需求或实现安全。
5. contract 必须 candidate-blind，有 provenance 和 hash binding；不得让生成候选的同一上下文看到 private oracle。
6. 不得过滤 violation、吞掉 unknown、跳过失败候选或调整冻结集来美化结果。
7. 保留变量作用域、类型、arity、crypto operand、receive destructor 和未声明引用等硬错误。
8. 保留用户已有未相关改动，编辑使用 apply_patch，搜索优先 rg。

工作包：
A. 定义 A=(M,Phi)、R、E、E-equivalence、joint mutation、verifier-preserving、requirement-breaking、C_R=(T+,T-,B,X) 和 Adeq_R。
B. 给出不可区分性定理的精确假设、证明、最小反例和失效边界。
C. 把每个 adequacy evaluator 映射到 trace predicate；能证明 sound 的给证明，不能证明的标 heuristic。
D. 完善候选盲双标注、adjudication、hash-bound certificate、fail-closed gate 和 2×2 factorial runner。
E. 冻结 protocol families、models、prompts、seeds、budgets 和初始 candidates，执行自然生成与 OOD 实验。
F. 实现 prover-pass-but-inadequate、strict success、recall、false rejection、clustered bootstrap、paired exact tests 和成本分析。
G. 增加 candidate independence、consistent renaming、single/joint control、missing evidence、replay 和 counterfactual tests。
H. 更新论文 abstract、RQs、contributions、methods、limitations、artifact instructions 和 claim-evidence matrix。

验收：
- 至少一个可复现的 E-equivalent / adequacy-different 反例族；
- 2×2 factorial 正确区分 model-only、property-only 和 joint drift；
- private oracle 对生成器不可见且可由 provenance 审计；
- certificate 诊断包含 code、path、actual、expected 和 semantic impact；
- missing/unknown 一律 fail closed；
- development、retrospective、confirmatory 和 OOD 数据分开；
- 每个论文数字可追溯到机器可读 artifact、版本和 hash；
- 报告所有测试命令、通过/失败/跳过数量和剩余限制。

执行顺序：先做只读 current-state audit 和 gap map；再闭合定义与反例；然后修改 evaluator/runner；逐包运行定向测试；最后运行完整测试。不要在缺乏原始证据时替我编造结果。
```

## 9. 通用研究纪律

- 时效性文献、novelty 和会议 scope 使用一手来源核实；禁止虚构引用。
- 测试通过不是数学证明，条件定理不是无条件系统保证。
- 所有实验保存 prompt、model/version、seed、budget、environment、raw output 和 hash。
- 每项 claim 建立 `Claim / Assumptions / Evidence / Artifact / Status / Limitations` 矩阵。


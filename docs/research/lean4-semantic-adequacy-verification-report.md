# 论文 A：语义漂移与候选独立认证 Lean 4 验证报告

> 验证日期：2026-08-23  
> 仓库：`D:\sylph-tr`  
> Lean：4.33.0，commit `d8b18978322de05a8f3dba51ef03cf5461676c17`  
> Lake：5.0.0  
> 依赖：Lean 随附的 `Std`，未引入 Mathlib  
> 原始打包结果：干净构建 16 个目标通过；审计 73 个结果；工程回归测试 37/37 通过；真实 Tamarin-to-firewall 测试 1/1 通过。原生观察器接入后当前构建为 17 个目标、76 个审计结果；最新证据见 `artifact/results/native-pilot-verification.json`。

面向审稿与 artifact evaluation 的统一证明包位于
`formal/semantic_adequacy/artifact/`。其中包含 T1--T9 数学附录、claim/evidence
矩阵、可信计算基账本、全新环境 smoke/full 验证入口以及确定性发布归档工具。

## 1. 客观结论

论文 A 的核心理论已经在**明确声明的有限范围**内完成机器检查：

1. 指定观察抽象 `E` 下的不可区分性和无完美内生分类器定理成立；
2. 2×2 model-only/property-only/joint payload-erasure 反例成立；
3. fail-closed、符号 hash binding、有限契约编译和 exception containment 成立；
4. 小型 native-Tamarin 参考片段的单步执行与正轨迹见证重放健全；
5. identity、session、payload 与 freshness 四类字段的 proof-carrying binding
   checker 健全；并证明生成规则中线性 `Fr(n)` 到 `FreshOrigin(n)` 的跨规则桥；
6. 一致双射重命名保持相应轨迹谓词；
7. 对候选独立的有限 witness alphabet 与声明步数，完整枚举 universal checker
   和端到端 certificate 已无条件证明；对 unrestricted Tamarin，另有保留显式
   `universalSound` 前提的条件定理；
8. 对声明 mutation family 中适用且 requirement-breaking 的 correlated drift，
   sound adequacy checker 必须拒绝。

这不等于“所有 Tamarin、安全协议和自然语言需求都已经被证明”。以下结论仍然不能
从当前 Lean 工件推出：自然语言 `R` 已被契约完整表达、任意 `.spthy` 已被无损解析
到参考模型、Tamarin 本身对所有后端行为健全、签名者来源与全局 freshness 已经由
局部字段桥证明、符号模型精化到真实实现，以及自然错误 prevalence 或 intervention
效果。它们分别属于外部假设、需额外 Tamarin lemma、工程转换验证或实证研究。

## 2. 已验证的数学陈述

### 2.1 观察相对不可区分性

令 artifact 为 `A=(M,Φ)`，声明观察函数 `E : A → O`，并定义：

\[
A_1 \equiv_E A_2 \iff E(A_1)=E(A_2).
\]

若 gate 只通过 `E` 读取候选：

\[
\exists g.\ \forall A.\ G(A)=g(E(A)),
\]

则 `E`-等价的两个 artifact 必须得到相同 gate 输出。若同一等价类中存在
`Adeq_R(A_g)` 与 `¬Adeq_R(A_d)`，则不存在在所有 artifact 上完全正确、同时又
factor through `E` 的 Boolean gate。Lean 定理为：

- `no_factorized_perfect_classifier`；
- `factorized_randomized_gate_same_distribution`；
- `no_requirement_blind_perfect_gate`。

定理没有声称“所有 internal gate 都会失败”。读取候选外独立需求锚点的 gate
不必 factor through 此 `E`，因此不受该不可能性结论约束。

### 2.2 相关漂移与 2×2 反例

变异是带适用域的类型化变换：

\[
\mu=(side_\mu,D_\mu,f_\mu),
\quad
Applies(\mu,A,A') := D_\mu(A)\land A'=f_\mu(A).
\]

相关漂移成员要求 joint、observation-preserving、verifier-preserving 和
requirement-breaking。Lean 中的最小 payload witness 为：

| 变异 | model arity | property arity | interface | verifier | payload adequate |
|---|---:|---:|---|---|---|
| none | 3 | 3 | pass | pass | yes |
| model-only | 2 | 3 | fail | pass | no |
| property-only | 3 | 2 | fail | pass | no |
| joint | 2 | 2 | pass | pass | no |

`factorial_control`、`joint_erasure_preserves_coarse_observation`、
`joint_payload_mutation_is_correlated_drift` 和
`witness_defeats_every_coarse_perfect_gate` 已检查。这里的 `E` 故意只包含 schema、
type、接口一致和 verifier result；若 `E` 加入独立 payload binding 观察，gold 与
joint mutant 不再等价。

### 2.3 候选独立有限契约与 fail-closed

契约为：

\[
C_R=(T^+,T^-,B,X).
\]

抽象接受要求 required、forbidden、binding、exception 和 artifact binding 五项
verdict 全部为 `pass`。`fail`、`unknown`、`missing` 和 `provenanceError` 任一出现
都不能接受。`bounded_certificate_soundness` 证明 component soundness 的合取可推出
contract-relative adequacy；五个 `*_nonpass_rejected` 定理证明 fail-closed。

有限 Boolean contract AST 的编译保持求值：

\[
eval(compile(C),v)=eval(C,v).
\]

`compile_contract_preserves` 由结构归纳证明。Exception checker 对 DNF 做 sound、
但有意不追求 complete 的包含判断；检查通过推出候选 exception valuation 集合包含于
独立契约允许集合。删除 `beforeCommit` 的扩大例外被可执行 witness 拒绝。

### 2.4 native-Tamarin 参考片段和正见证重放

`TamarinCore.lean` 定义一阶 term、线性/持久 fact、rule、substitution、state 和
action trace。它是 certificate checker 的参考语义，不是 unrestricted Tamarin
的完整再形式化。

`perform_step_sound` 证明每个 `performStep = some result` 都对应关系语义中的合法
rule step。`replay_sound` 进一步证明每个接受的 witness list 都构成合法
`ValidExecution`：

\[
replayFrom(M,s,w)=some(r)
\Rightarrow ValidExecution(M,s,w,r.state,r.actions).
\]

`positive_witness_sound` 与 `positive_check_sound` 因而把可执行正谓词成功连接到一个
存在的合法参考轨迹。篡改 rule index 和缺失 premise 的实例均被拒绝。

### 2.5 T7：四类语义槽 binding

`BindingBridge.lean` 用 constructor path 选择 receive premise 内的签名容器、签名
body 内的字段，以及 Commit action argument。核心检查要求二者是同一 rule term。

已证明：

1. term path resolution 与 substitution 交换；
2. bridge 接受产生具体的签名体字段/Commit 参数相等 witness；
3. 接受的 rule step 实例化后，发出的 Commit 参数仍等于该签名体字段的实例化值。

`SemanticSlots.lean` 将同一机制扩展为 identity、session、payload 和 freshness
四类槽。`semantic_bindings_check_sound` 证明四项检查全部通过时，每个槽都具有对应
结构 witness。Freshness 不是仅检查字段名称：`freshness_bridge_check_sound` 要求
Commit 参数、签名体 freshness 字段和指定线性 fresh premise 参数三者相等；
`resolved_fresh_premise_has_declared_origin` 进一步证明该 premise 的 tag 与声明的
fresh tag 相同且不是 persistent fact。

因此 T7 已在参考片段内覆盖四类结构绑定，并可检测“性质与模型同时把 payload slot
改成 session slot”这一论文 A 特有漂移。Raw `.spthy` 转换器仍必须验证该 tag
确实对应 Tamarin built-in `Fr`。局部结构定理仍不会偷换成“该签名确由声称 peer
产生”“密钥此前未泄露”或“无界执行中 fresh 值全局唯一”；这些是另外的 universal
trace obligations。

工程连接采用更现实的跨规则形式：生成规则由 `Fr(n)` 发出
`FreshOrigin(n)`，接受规则把签名字段绑定到 `Commit(...,n)`，再由候选独立契约
要求并由 Tamarin 验证 `Commit(...,n)@i ==> Ex j. FreshOrigin(n)@j & j<i`。
`fresh_generator_check_sound`、`fresh_generator_execution_sound` 和
`cross_rule_semantic_bindings_check_sound` 已由 Lean 检查。

### 2.6 重命名不变性

`NameBijection` 给出 symbolic name 的双射。Lean 证明 term renaming 可逆、单射，
并与 substitution 交换。对逆向重命名的 contract predicate：

\[
RenamedPredicate(\rho,P)(renameTrace(\rho,t))\leftrightarrow P(t).
\]

这排除了依赖具体 principal/nonce 拼写的语义结论。Event/fact tag 与变量编号保留为
结构 ABI，不属于该定理的重命名对象。

### 2.7 T8：闭合的有界 certificate 与条件无界 certificate

首先证明执行器的反向完备性：每个关系语义中的 `ValidStep` 都可由 `performStep`
复现，每个 `ValidExecution` 都可由 `replayFrom` 复现。随后
`boundedUniversalCheck` 枚举候选独立的有限 witness alphabet 在声明步数内的所有
witness words；失败 replay 不是合法执行，成功 replay 必须满足 `safe` predicate。
Lean 已证明：

\[
boundedUniversalCheck=true \Rightarrow
\forall t\in BoundedExecution.\ safe(t)=true.
\]

`complete_bounded_certificate_sound` 将正见证、四槽 binding、exception containment、
有界 universal check 和 artifact hash equality 合成。在该有限 alphabet/bound
语义中，定理**没有外部 verifier soundness 前提**。

另外，`certificateCheck` 仍提供 unrestricted Tamarin 的组合接口。其
`executable_certificate_sound` 唯一逻辑前提是：

\[
universalVerified=true\Rightarrow forbiddenTracesExcluded.
\]

在此前提下，接受推出 `CertifiedAdequacy`。这条条件定理明确暴露真实 Tamarin 的
TCB；它与已经闭合的有界定理是两个不同强度、不同覆盖范围的结果。

最后，`covered_correlated_drift_rejected` 证明：若 checker 对声明 adequacy sound，
且某个 mutation 适用、source adequate、mutation requirement-breaking，则 mutant
不能被接受，即使该 mutation 同时保持内生观察和 verifier result。该结果不声称
mutation family 对自然错误完备。

## 3. 机器检查结果

执行：

```powershell
Set-Location 'D:\sylph-tr\formal\semantic_adequacy'
& 'D:\Lean4\lean\bin\lake.exe' clean
& 'D:\Lean4\lean\bin\lake.exe' build
& 'D:\Lean4\lean\bin\lean.exe' '.\SemanticAdequacy.lean'
& 'D:\Lean4\lean\bin\lake.exe' env lean '.\SemanticAdequacyAudit.lean'
```

结果：Lake 干净构建 `Build completed successfully (16 jobs)`；直接核心文件检查
退出码 0；audit 文件通过 Lake 环境检查成功。

`SemanticAdequacyAudit.lean` 当前对 76 个关键结果执行 `#print axioms`：

- 42 个结果报告 `does not depend on any axioms`；
- 29 个 binding/可执行实例相关结果只报告 Lean 标准 `propext`；
- 4 个有限 word 枚举/组合结果报告 `propext` 与 `Quot.sound`；
- 1 个 timed exception specialization 报告 `propext`、`Classical.choice`、
  `Quot.sound`；
- 自定义公理、`sorry`、`admit`、`unsafe` 数量均为 0。

这些是 Lean 标准逻辑环境的依赖，不是未证明的协议假设。本报告因此不再使用“全部
定理均无公理依赖”这一不准确表述。

实现侧执行：

```powershell
$env:PYTHONPATH='src'
python -m unittest -v tests.test_semantic_adequacy tests.test_natural_drift_audit
```

结果：相关确定性测试共 36 个通过，0 失败，0 error，0 skip。另以
`RUN_REAL_TAMARIN_BRIDGE=1` 执行真实 Tamarin-to-firewall 测试 1 个并通过。测试支持 Python workflow
未回归，但不构成 Lean 定理或 Tamarin soundness 证明。

## 4. 可执行反例结果

`ProofExamples.lean` 已由 `decide` 归约并由内核检查：

- gold payload bridge：接受；
- model/property 同步改为 session 的 joint drift：binding bridge 拒绝；
- gold positive witness：接受；
- 篡改 rule index：拒绝；
- 缺失 premise：拒绝；
- gold full certificate：接受；
- drifted full certificate：拒绝；
- hash mismatch：拒绝；
- widened exception：拒绝。

`CompleteProofExamples.lean` 进一步检查：

- identity/session/payload/freshness 四槽 gold certificate：接受；
- payload 同步漂移到 session：四槽 checker 拒绝；
- fresh-source tag 错误：拒绝；
- 有界 universal gold property：接受；
- 不允许任何 Commit 的错误 universal property：拒绝；
- 闭合 T7/T8 certificate：接受；
- joint-drifted 完整 certificate：拒绝。

这些实例展示 checker 对声明 fault family 的行为，不是自然错误 prevalence 数据。

## 5. Claim / Assumptions / Evidence / Status / Limitations

| Claim | Assumptions | Evidence | Status | Limitations |
|---|---|---|---|---|
| `E`-等价候选无法由 factorized gate 区分 | `G=g∘E` | Lean T1 | 已证明 | 只相对声明的 `E` |
| joint payload drift 可保持 coarse `E` | 最小 arity 模型 | Lean 2×2 witness | 已证明 | 不代表自然错误分布 |
| 非 pass verdict fail closed | 封闭 verdict 枚举 | Lean T2 | 已证明 | Python 精化仅测试支持 |
| contract 编译保持求值 | 有限 Boolean atoms | Lean T3 | 已证明 | 非任意量化逻辑 |
| exception 检查通过推出语义包含 | 声明 DNF atoms | Lean T5 | 已证明 | sound but incomplete |
| 接受 replay 是合法参考执行 | 有限 term/rule fragment | Lean T6 | 已证明 | 非 unrestricted Tamarin |
| 四类 Commit 槽绑定到签名体字段 | bridge path 与接受 rule step | Lean T7 | 有限片段内已证明 | 不单独推出 authentic signer |
| freshness 槽同时来自线性 fresh premise | 声明 fresh tag | Lean T7 | 有限片段内已证明 | raw bridge 必须验证 tag 对应 built-in `Fr` |
| 一致 symbolic renaming 保持谓词 | 显式双射、逆向重命名谓词 | Lean T4 | 已证明 | tag/variable ABI 不重命名 |
| 有界 certificate 接受推出有限 adequacy | 有限 alphabet 和 bound | Lean T8a | 无条件已证明 | 只覆盖声明的有界执行宇宙 |
| unrestricted Tamarin certificate composition | universal verifier soundness | Lean T8b | 条件已证明 | raw parser bridge 未证明 |
| covered drift 被 sound checker 拒绝 | applicable + requirement-breaking | Lean T9 | 已证明 | 不证明 mutation 完备性 |
| candidate-blind oracle 不读取 candidate 参数 | 类型接口 | Lean theorem | 类型层面已证明 | 人工/外部状态需审计 |
| 自然语言 `R` 被完整忠实编码 | 独立标注与语义判断 | 无 Lean 证据 | 不主张 | 需要双盲标注和裁决 |
| `.spthy` 到参考模型保持语义 | parser/normalizer correctness | 无 | 待完成/TCB | 可用 translation validation 收口 |
| Tamarin universal proof sound | Tamarin 实现与理论 | 显式 theorem premise | 外部 TCB | 不作为 Lean 已证明事实 |
| SHA-256 无碰撞 | 密码学假设 | 符号 equality theorem | 外部假设 | Lean 只证明 mismatch rejection |
| symbolic model 保障真实实现 | refinement/crypto correctness | 无 | 范围外 | 需另一条研究线 |

机器可读版本见 `formal/semantic_adequacy/proof-manifest.json`。

## 6. 可信基与剩余证明工作

当前可信边界为：Lean kernel 与上述标准逻辑原则、Tamarin universal verifier
soundness premise、raw `.spthy` parser/normalizer、候选盲需求标注流程、具体 hash
算法，以及运行环境。

剩余工作不是继续把未声明范围写成更强公式，而是逐个缩小边界：

1. 对实际 `.spthy` 做 parser/normalizer translation validation，并将不支持的
   equational theory/destructor 明确返回 `unknown`；
2. 为无界 peer origin、identity/session agreement、freshness uniqueness、replay
   和 compromise boundary 提供独立 Tamarin universal lemmas；有界枚举版本已经闭合；
3. 把 production evaluator 输出绑定到 Lean 中的 witness/bridge/certificate schema；
4. 用 provenance hash 绑定 requirement、contract、candidate、compiler、Tamarin
   版本、证据与 verdict；
5. 单独执行冻结自然候选、2×2 synthetic mutation、intervention 和 OOD 实验。

如果没有完成第 1–3 项，论文只能主张“有限参考片段上的 machine-checked assurance
core”，不能主张“完整 Tamarin pipeline 已端到端形式验证”。

## 7. 验证输入哈希

| 文件 | SHA-256 |
|---|---|
| `SemanticAdequacy.lean` | `63CB941285CE21778C2DCF5033506707BDBCD58E6B98A96D650A2354347713AB` |
| `ContractSemantics.lean` | `F5D451A2C385375DA33DCF64461EB4C5E80652C40792566C246DC1E67C2DB966` |
| `TamarinCore.lean` | `C52929B6A77073F7837A787120FE7A03F09966919CB7C594B0AC47DA7F01E7A2` |
| `WitnessReplay.lean` | `5CEF7BFC42D72E5256A7E3C11E0C9FE6BDA52B050251E351B190AEB08405F3E0` |
| `BindingBridge.lean` | `28B2F189374391EF5558816C1C3CBE090A8528692B9BA7466107CD6DFD6D57F3` |
| `SemanticSlots.lean` | `82D3EC025E10D9B76A85238D8AA2F032DF3F205E82451D625F05A0D7DC34541E` |
| `Renaming.lean` | `4AAF9507CBBF65C1AF97EA555ED85F628122775B281FCEF1B74D3C12C851AE0F` |
| `BoundedUniversal.lean` | `5876C0F21169EB1D6B8E7941ADF99CF1F906629E86363D871A4C88F7067B8CEF` |
| `CertificateSoundness.lean` | `E25071C8B259F0906FD6D262E5E6C7144DF0F6D865A669067BC80C7198A1800B` |
| `CompleteCertificate.lean` | `C998F48A2E25B921858FDF158F4B5EE715420056CCF6B45C1AC719F4CA0B1435` |
| `TraceExceptionSemantics.lean` | `FA8B2FFDED8C82FC96FDCD39186C3B8711AB2AEA4E7827749DDD19DC245123F4` |
| `ProofExamples.lean` | `05729A50EE5158AF658A8F669D934F123B82554E667E3C26F56CF369B574DADB` |
| `CompleteProofExamples.lean` | `11E27294AA861E543B0BEBB47E82C028FB74AFEA804EB1CC887C9E8440BB0D11` |
| `SemanticAdequacyAudit.lean` | `83784269B65B18106B8FC418A8900ED70CC4331B761906E17AD7CFACAFF127A9` |
| `lakefile.lean` | `15DE08654872498563BD98EF8BA43C0749513F5ADF9BCB6234C621AF0379D066` |
| `lean-toolchain` | `302CD63C54178885B89E669F33B38F12F4DD7AE7E5CAC537B3203E3768D8FB2B` |

哈希绑定的是本次检查的 Lean 输入与工具链文件。报告和 manifest 不做自哈希，避免
循环依赖。

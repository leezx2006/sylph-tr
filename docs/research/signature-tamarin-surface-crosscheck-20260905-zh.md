# 签名协议最终 Tamarin 表层交叉核对（2026-09-05）

## 结论

本批补上了 `codegen_units` 与最终 `model_spthy` 之间可被静默分叉的工程缺口。
Lean 导出主路径现在先用独立实现的有限 `.spthy` 表层解析器读取每条规则的：

- 规则名和 `let` 绑定；
- premises、actions、conclusions；
- 事实的 persistent 标记、名称、参数和顺序；
- 每个事实在最终模型文本中的精确字符跨度。

解析结果必须与 `codegen_units` 的全部规则投影逐项相等；任一规则、事实、参数、顺序或绑定不同均失败关闭。
随后还对解析后的项执行有限变量来源审计：premise 中出现的变量形成初始来源，`let` 只能依赖已有来源，
actions 和 conclusions 只能使用 premise 或合法 `let` 产生的变量。因此，即便最终文本和 codegen 同时错误地
使用一个未绑定 `sid`，也会被拒绝。
签名试点的两条完整消息路由又分别绑定了最终文本中的实际 `Out` 与 `In`：

| 消息 | 最终发送事实 | 最终接收事实 |
|---|---|---|
| ChallengeMessage | `Out(~challenge)` | `In(challenge)` |
| AuthenticationMessage | `Out(alice_signature)` | `In(alice_signature)` |

这证明了当前工程证据没有只读取编译器自报 JSON 而忽略最终 Tamarin 文本；它仍不是
Python 解析器到 Tamarin 官方解析 AST 或多集重写语义的形式化 refinement 证明。

本批随后把这 5 条实际规则的项树和 premise 环境导入新的有限 Lean substitution 语义。每条规则都用
premise 变量构造显式初始替换，按顺序实例化 `let` 绑定，再实例化 action 和 conclusion；
`instantiate_rule_sound` 证明，只要该有限实例化返回成功，就确实存在实例化后的 action 与 conclusion。
导出器为每条真实规则生成一个具体 theorem，并对每条规则加入“在 conclusion 追加无绑定变量”的负控。
这比纯词法 scope 检查多验证了实际项树上的替换是否可完成，但仍没有声称等价于 Tamarin 的匹配、统一、
等式理论、premise 消耗或多集重写执行语义。

在 substitution 之上又新增有限 fact-pool 规则执行层。它从独立解析结果保留事实名、persistent 标记、
参数边界和完整项树，执行时要求：事实头和元数精确相同、重复变量匹配同一 ground 项、线性事实恰好消费一次、
持久事实匹配后保留；只有全部 premise 与顺序 `let` 绑定成功，才一次性返回 actions 并把 conclusions 加入池。
Lean 已证明成功匹配保持事实头与参数长度、persistent premise 保持池长度、linear premise 使池长度减一；
对 `executeRule.isSome=true` 给出具体执行结果。该层的实际规则 Witness 是逐规则独立 ground 池，尚未组成
五条规则共享的跨规则轨迹，也未包含 Tamarin 内建 Fr/In/Out、restriction 或等式理论语义。

本批继续把 5 条实际规则放入同一个有限 `TraceState`。初始池只含两个不同的 ground `Fr` witness；
规则依次执行 `SetupLtk_alice_sk`、`Step_BobChallenge`、`Step_AliceResponse`、`Step_BobVerify`、
`Step_BobCommitLater`。两条实际消息均要求先消费精确 `Out(message)` 入队，再从队列选择并插入
`In(message)`，不能跳过交付。`BobVerify` 的实际 `Eq` action 由窄化签名归约
`verify(sign(m,sk),m,pk(sk)) = true` 检查，只有 guard 成功才提交 Verified 状态。
最终同一轨迹观察到 `Event_AliceRunning` 和 `Event_BobCommit`。

三个完整轨迹负控分别删除第一条交付、替换第一条预期 Out 消息，以及让 Alice 用合法私钥签错误 transcript
并照常交付；三者均被 Lean 拒绝。第三个负控证明当前 Commit 不是仅靠“有签名”触发，而确实依赖 Bob 对
要求 transcript 的验签。这里的签名归约只覆盖本试点的一条方程，不能解释为通用 Tamarin 等式理论。

后续增量见 [Tamarin 表层签名项到类型化签名块的有限桥接](signature-tamarin-typed-bridge-20260905-zh.md)：
共享轨迹中的实际 transcript/signature/pk 已通过显式 atom/key 投影与既有 `Target` 项、实际发送块和实际
`verifyBind` 块核对。该增量没有改写本报告下列历史产物和哈希，也没有把有限终态对应提升为完整前向模拟。

## 失败关闭测试

测试先于实现加入，最初因模块不存在而收集失败。实现后验证了：

1. 正常签名模型解析出固定的 5 条规则，并能从字符跨度还原实际事实；
2. 只把最终 `Out(alice_signature)` 改为 `Out(challenge)` 时，交叉核对拒绝；
3. 不平衡的事实列表拒绝；
4. 旧测试只篡改 `codegen_units` 中的 Fr、Eq 或状态事实时，即使模拟上游检查器错误，也在新核对层提前拒绝。

第一次广泛回归结果为 333 passed、4 failed；4 项均是旧状态负控仍期待进入后续提取器，实际已被新门更早拒绝。
测试期望改为断言这一更早拒绝后，中间全量回归为 337 passed。加入“最终文本与 codegen 同时使用
未绑定变量”的新负控和来源审计后，339 项回归通过。最后将表层门接入唯一 canonical workflow，让
Lean 路由目标项直接从解析后的原始 `.spthy` 参数构造，并把实际规则依赖图交给 Lean scope checker；
加入 scope 层后，包含主链的阶段性全量回归为：

- 350 passed；
- 0 failed；
- 0 errors；
- 0 skipped；
- 498.64 秒；
- JUnit：`artifacts/signature-lean-surface-scope-regression-20260905.xml`。

加入有限 substitution 层后的第一次广泛回归为 347 passed、3 failed；三项均是外层 Python 测试仍使用
60 秒整段 runner 门限，而新增的五个 substitution 负控使整段 runner 超过该门限，未出现 Lean 定理失败。
只把测试外层等待门限提高到 120 秒后，三个原失败用例 3/3 通过；生产 runner 内部每个 Lean 检查的
60 秒门限没有改变。当前源码的最终 23 文件回归为：

- 350 passed；
- 0 failed；
- 0 errors；
- 0 skipped；
- 590.04 秒；
- JUnit：`artifacts/signature-lean-surface-substitution-final-20260905.xml`。

加入有限 fact-pool 规则执行后，30 项聚焦回归为 30 passed（148.40 秒），最终同一 23 文件回归为：

- 350 passed；
- 0 failed；
- 0 errors；
- 0 skipped；
- 593.13 秒；
- JUnit：`artifacts/signature-lean-surface-rule-execution-regression-20260905.xml`。

首次接入共享轨迹后的广泛回归为 340 passed、10 failed（533.49 秒）。共同根因是：若旧开发夹具具有签名
符号和消息路由、但缺少把发送项完全 ground 所需的 fresh／binding 链，可选共享轨迹构建器抛出异常，进而
破坏原有局部证明。修复后，该附加能力明确返回 `unsupported` 及缺失变量诊断，既不生成空轨迹，也不阻断
原有逐规则证据。受影响的 17 个纯导出用例和 5 个真实 Lean runner 用例分别全部通过。失败 JUnit 保留为
`artifacts/signature-lean-shared-trace-regression-20260905.xml`。最终广泛回归为：

- 350 passed；
- 0 failed；
- 0 errors；
- 0 skipped；
- 622.30 秒；
- JUnit：`artifacts/signature-lean-shared-trace-final-20260905.xml`。

## 隔离证据桥

最终产物：`artifacts/lean-bridge-rw7avf49/`。此前同日前缀的中间产物均保留，
但不作为本批最终代码证据。

| 检查 | 结果 |
|---|---:|
| Lean 依赖构建失败 | 0（11 个模块） |
| 10 组正式 Lean 测试（含 scope、substitution、rule execution 与 trace） | 全部返回码 0 |
| 正向 Witness | 返回码 0 |
| 解析规则数 | 5 |
| 表层模型 SHA 与导出模型 SHA | 相等 |
| `candidate_raw_tamarin_surface_checked` | true |
| 有限变量来源审计 | true |
| 实际规则 Lean scope theorem | 5/5 |
| scope 不可用变量负控 | 5/5 拒绝 |
| 实际规则 Lean substitution theorem | 5/5 |
| substitution 未绑定变量负控 | 5/5 拒绝 |
| 实际规则 Lean fact-pool execution theorem | 5/5 |
| 缺失 premise 负控 | 5/5 拒绝 |
| 共享 fact-pool 完整有限轨迹 | 1/1，Running 与 Commit 均出现 |
| 共享轨迹网络／错误 transcript 负控 | 3/3 拒绝 |
| 原始路由参数 | `~challenge => challenge`; `alice_signature => alice_signature` |
| `candidate_finite_adversary_checked` | true |
| 结构负控（含 shared trace） | 45/45 拒绝 |
| Verified 来源删除负控 | 拒绝 |
| `full_refinement_proved` | false |
| `certification_unlocked` | false |
| 模型调用 | 0 |
| Tamarin 调用 | 0 |

最终 `.spthy` 文本、独立解析报告和既有编译检查共同绑定的模型 SHA-256 为：
`77088dfe159156fdf1a169b53d2d1d173506a4a4a3a7e17669c16b590737d45a`。

## 文件与证据哈希

| 文件 | SHA-256 |
|---|---|
| `TamarinSurfaceScope.lean` | `b39a3a4272b998eacc01b254f6b9bc3b19984e08982c6cb8d678c2f72f1f15af` |
| `TamarinSurfaceScopeTests.lean` | `e0d5ae4b2d612785db21eea972e44618d0230c6ac9f42894c25be9cb8aa6b75a` |
| `TamarinSurfaceSubstitution.lean` | `7e58efee6f39dcd3b14c367faaa7e7f373622965f52cdc0803f4049edeabde53` |
| `TamarinSurfaceSubstitutionTests.lean` | `602fad463f93f988b64a14464c76456c4b046c8473f226c8002175620fbfc81d` |
| `TamarinSurfaceRuleExecution.lean` | `c0b2eb0e8204461185ac87e92115b2a0553bcdc325736007423b962c43d6aba8` |
| `TamarinSurfaceRuleExecutionTests.lean` | `48fcb9ff32970c555a7bd0a717be12e49f0bf8ca7604bd9f750c4ebfd8655ea4` |
| `TamarinSurfaceTrace.lean` | `bdd4fa45a0d6d2920b7d1eb232d1a1bb772826298715b4e281824e46f0017688` |
| `TamarinSurfaceTraceTests.lean` | `c0435f8c2e7880d9ae87564f4cdbcb67203be7af6cff2352e33bf5f599bed5cc` |
| `tamarin_surface_parser.py` | `af0447a67c95e880c32a41cb143048f72a90317bb1ad26b27d37c4a94727bb3f` |
| `lean_block_export.py` | `858b39ad3e2af36f8da31ff845f06e3eb96f1a9adcfdb9f812c2f33729d97aea` |
| `semantic_action_pipeline.py` | `5ce401745039fa1604a816a832428d3a04a6294a5195317d2f65305e0afe8a77` |
| `run_lean_block_bridge.py` | `47e8bb45e842664cdea51f81af4ec6bc5ea4cef3c4002647a6704bbe8d3c3976` |
| `test_tamarin_surface_parser.py` | `534c9351f5aafbfa1d2f64d423b908a90e6e8d24cf8d08c07690ae3c0877069d` |
| `test_lean_block_export.py` | `d8f38e74ee18010db2ca3bdbf4a87b50596c822f3cedcffc73ef1ab1007155a1` |
| `test_lean_machine_segments.py` | `b60630e97e16007ef7594546be94c947cf3879d97081394eb168dea13d4a7214` |
| `test_lean_transcript_blocks.py` | `5d58c3cf21905995aa9c663b1ad358ff63640c8a2b307570185475d056fb4551` |
| `test_lean_state_routes.py` | `faa1c0ec3b35f8423029533c97b5100c34f063e7529b6e7c8d8207da6166bb7b` |
| `test_semantic_action_pipeline.py` | `6d5921e795774a4f7fb2bfc26da2196e20a69c9defb4b8ec2366e78cdc97456c` |
| 失败 JUnit | `6c6bfe8647e8e92daba9611a6917025cedb628b4837a2fd6806f9a116ae627cb` |
| 最终 JUnit | `148569fa8b22fc338e1d403a78d5697c766aafaa54ce600ce96bb064c8fa57e5` |
| artifact summary | `cd13e577b99ce37a71711c487c741bd9048f9da3c50e0de41fdcb5335ac56e04` |
| positive Witness | `53f222eb667f31ccc52cc5d22b65cfa832a809eaddb207145064fbef2e3258d6` |

## 严格边界与下一步

当前可以声称的是“Sylph-TR 生成的有限规则表层已被第二个解析实现逐项核对”，不能声称：

- 与 Tamarin 官方 parser AST 等价；
- 与 Tamarin substitution、Fr、In/Out 或 MSR 原子执行语义等价；
- 有限队列和有界攻击者就是完整 Dolev-Yao 网络；
- 协议语义保真或完整认证已经成立。

Lean 的 `scope_check_sound` 证明：若导出的有限 checker 接受，就存在完成全部依赖闭合的可用槽位集合。
它和变量来源审计只证明导出依赖图中的词法来源条件：不证明某项在密码等式理论下可推导，不证明
Python 导出依赖图正确，也不证明 Tamarin 对变量、substitution 或 let 的内部处理与本实现完全等价。

Lean 的 `instantiate_rule_sound` 进一步证明：对当前有限的 `atom/app0/app1/app2/app3` 项语法，成功的
顺序绑定实例化会给出 ground actions 与 conclusions。签名试点的直接函数最大元数为 3；更长 tuple 由导出器
右结合编码成二元 pair，其他元数大于 3 的直接函数失败关闭而不是截断。这个定理没有包含 premise fact
匹配、变量统一、密码等式归一化、线性／持久 premise 消耗、规则原子性和 trace scheduling。

新的 `TamarinSurfaceRuleExecution` 已在该有限项语法上具体实现 premise fact matching、重复变量一致性、
线性／持久池更新及结论原子插入，并证明成功匹配的事实头／元数和两类池长度变化。它使用确定性的首个匹配，
不会在后续 premise 失败时回溯到更早的其他候选；因此既不声称完备，也不声称与 Tamarin 的统一器和 MSR
调度相同。每条真实规则目前从为自身 premise 单独构造的 ground 池执行，不能据此推导完整五规则轨迹。

新的 `TamarinSurfaceTrace` 已把上述五条规则组成一个共享池的具体诚实轨迹，并把两条实际 Out/In 对接到
显式有限队列；`execute_rule_with_guards_sound` 保证受保护规则成功时，其实例化 action 的有限 Eq 检查确实为真。
但 `Fr` 仍由预置的不同 atom 模拟，Out/In 仅表示本次诚实交付，没有攻击者知识闭包、截获、复制或无界重放；
Eq 只实现单条签名方程，未解释通用 restriction。该轨迹证明的是存在一条有限诚实执行，不是认证安全性质。

后续类型化桥已完成共享轨迹签名项到实际 typed sign/verify 块的有限终态与 guard 对应。
下一步仍需把它扩展为与 `SignatureStateMachine`／`SignatureHonestRouting`／`VerifiedStateFlow`
组合轨迹的逐操作前向模拟，并把有限网络从单次诚实交付扩展到带持久攻击者知识的截获、复制和重放；随后再处理
官方 Tamarin parser、等式统一、restriction 与 MSR 调度的可信边界或更强集成证明。

## Canonical workflow 接入

`run_semantic_action_pipeline` 在确定性编译成功后、Rule Seal 和任何 Tamarin 子进程启动前，无条件运行
同一个 `crosscheck_codegen_surface`。正例将完整报告写入该运行目录的
`tamarin-surface-check.json`；失败结果使用独立状态 `compilation_evidence_rejected` 和诊断码
`compiler.tamarin_surface`。管线负控确认，即使 codegen 与最终文本共同携带未绑定变量，也不会进入
`rule_seal_report`。

这使 Web、CLI 和实验只要调用 canonical workflow 就共享该门；仍需另行审计是否存在绕过 canonical
workflow 的旧入口，不能仅凭本次接入断言所有历史 API 已被物理删除。

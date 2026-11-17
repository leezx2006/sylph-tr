# 六模块提取当前审计：2026-09-27

本次是当前工作区代码审计，不是准确率评测或修复交付。确认 7 个条目，归为检查漏检、来源筛查遗漏、修正范围和界面续接 4 个方面。其中 A06 是现有补丁合同的能力限制，其他条目是可复现的漏检、误挡或界面集成问题。未更改生产代码、正式测试、历史运行记录；真实模型与证明器调用均为 0。

复现使用新的英文签名/密钥场景，以及一份冻结 TOTP 候选的摘要变体。英文样例是用于暴露代码行为的合成反例，不是完整协议标准答案。模拟提供方只返回固定候选和补丁，不代表模型能够成功生成这些补丁。

## 结论与处理顺序

| ID | 优先级 | 当前问题 | 直接后果 |
|---|---|---|---|
| A01 | P1 | 网页丢失失败记录 ID，恢复入口拒绝 working_candidate | 后端已保存的失败候选，用户无法从现有网页继续修订 |
| A02 | P2 | 六栏目摘要未进入自动来源筛查 | 摘要可以与原文/结构事实相反，而筛查模型看不到该摘要 |
| A03 | P2 | 同一密钥的完整初始知晓者声明不相互比较 | 相互排斥的声明被合并，检查器仍报告无结构冲突 |
| A04 | P2 | 操作密钥前提在可用性判断中漏检 | 缺少密钥依据，或签名的 key 错标不适用时，仍可能显示 available |
| A05 | P2 | 修正授权依赖引用片段重叠 | 有跨句原文依据和已声明合法密钥，也可能不进入修正 |
| A06 | P2 / 能力限制 | 陈述映射或关系端点错误使整个候选停止自动修正 | 独立、已授权的字段修正也不会被尝试 |
| A07 | P2 | 界面固定 120 秒超时短于后端多阶段流程 | 合法长请求可能在后台尚未结束时丢失界面结果，且缺少运行 ID 续接 |

优先补齐 A01、A02 和 A03/A04：它们分别影响用户能否接着处理失败、筛查是否看全内容、结构诊断是否可信。随后处理 A05/A06 的受限修正覆盖，并与 A07 一起完善长任务续接。自动补丁仍需原文依据、版本绑定和重新检查；本审计不建议取消这些约束。

## A01：网页无法续接失败候选

后端 `runtime/api/server.py:3765` 在提取失败时返回 `clarification_id` 和 `candidate_url`。浏览器 `apps/benchmark-web/app/lib/api.ts:81` 将响应转换成 `ApiError` 时只保留错误、状态和 blockers，丢弃这两个字段；提取页面只展示错误文字。

即使手工知道 ID，`ProtocolRequirementReview.tsx:183` 仍要求返回记录具有 `review_kind=protocol_requirement_outline`。后端 `runtime_clarification.py:3320` 返回的工作候选使用 `layer1-working-candidate/1.0`，没有这个字段，因此同一原文、同一协议、同一模式的真实工作候选也会被拒绝为“不属于当前原文和协议 ID”。

仅绕过这个条件仍不完整：工作候选在 `revision_editor.candidate` 中携带提案，没有顶层 `structure`；页面 `ProtocolRequirementReview.tsx:308` 以 `draft.structure` 控制人工修订按钮，按钮仍不出现。

复现运行了真实 API 客户端和组件事件处理函数，模拟 HTTP 400 与后端工作候选返回。结果：ID 丢失、恢复失败、强行注入工作候选也无人工修订按钮。这是组件级复现，没有宣称完成真实浏览器端到端测试。

建议：保留结构化错误信息；把失败工作候选作为明确的界面状态，展示诊断、修正历史和主机返回的可用动作；按 `revision_editor` 能力开放修订，不能把它伪装成可确认草稿。

## A02：摘要没有进入自动来源筛查

`requirements/source_agreement.py:140` 构造的实体探针包含对象、关系、逻辑组和陈述，未包括 `sections.*.text/question`。`runtime_clarification.py:739` 发送给筛查模型的内容只有这份探针请求。相应 finding 合同也没有 section 类型或摘要路径。

只将冻结候选摘要改成“验证成功后必须接受同一 OTP 再次使用”，其他结构、引用和原文不变，当前代码可以生成结构有效草稿。除哈希外，自动来源筛查输入与修改前完全相同；实际捕获的筛查消息没有这句话。

模拟“无疑点”和模拟审核操作后，该摘要仍进入交接的 sections。该操作只是说明数据传播路径，不是实际独立审核，`semantic_fidelity_passed` 仍为 false。人工提交新候选能够修改摘要，因此不能说摘要无法修订。

建议：将摘要加入来源筛查和矛盾报告范围，或从已审核结构事实产生展示摘要，避免长期保留两份可独立漂移的协议表述。

## A03：完整密钥知晓者集合互相矛盾却无诊断

新英文样例声明 Alice、Bob 是不同角色，同一密钥 sk 有两份初始 key 事实，二者 `knowers_complete=true`，知晓者分别为 `[Alice]` 和 `[Bob]`。当前返回：`consistent=true`、`diagnostics=[]`。

`requirements/layer1_checks.py:171` 只比较 knowledge 事实与 key 声明，没有两份 key 声明之间的比较。184–190 行随后把双方都加入初始知识集合。对照样例仅保留一份声明时应无冲突，当前行为正常。

建议：按同一对象和适用语境核对完整知晓者声明，保留“不完整列表不等于排他列表”的区别。不能用自动合并消除明确的排他冲突。

## A04：密钥前提在可用性判断中漏检

第一份新英文反例把 `sign` 的 key 标为 `not_applicable`。`layer1_checks.py:273` 因此跳过密钥前提；生成的 sig 被用于后续 hash，两者均报告 `available`，没有诊断。合法无密钥 hash 对照正常。

另一份反例给 sign 指定合法 key 对象，却没有任何该密钥的知晓/获得依据。192–196 行按密钥声明遍历的循环为空；297 行最终消费者的可用性又只检查普通 inputs，sign 本身仍报告 `available`。这类情况应报告前提未知，不能直接判定协议不可能执行，也不能自动制造密钥知识。

建议：对已支持的密码操作执行明确的密钥需求合同；消费者判断也包括需要的密钥；无法识别的原语或缺少来源依据保留 unknown。不能仅凭 `not_applicable` 免除已知有密钥操作的前提。

这两项反例均保持 `semantic_fidelity_passed=false`。它们证明结构检查器漏检及可用性过于乐观，没有证明绕过了全部后续语义或安全门槛。

## A05：跨句有依据的引用修正被误挡

新原文先写 `Alice owns a signing key SK.`，下一段写 `Alice signs nonce N using this key to produce signature SIG.`。SK 对象引用第一段，操作与 nonce 引用第二段。将操作 key 错填为 nonce 后，检查器正确发现类型错误，但 `layer1_source_repair.py:722` 以错误对象共享引用、合法 key 不共享同一片段为条件，将问题降为不能自动修正的信息不足。

仅给同一个 key 对象补上第二段引用，原文和错误字段不变，修正权限即变为 true。另一个控制组只是将 key ID 拼错为 missing_key，则生产入口模拟能调用修正并形成草稿。

建议：保留相关定义和指代的跨段证据，允许提出受限引用修正供主机复核，不把相同片段 ID 当作原文支持的必要条件。新增引用本身也必须有依据，不能由主机随意补引用来获得权限。

## A06：陈述和关系问题导致全局停止修正

同一签名样例，只有 missing_key 错误时，模拟生产流程运行“提取→局部修正”，形成草稿。再增加一个 `status=mapped, fact_ids=[]`，或将关系端点 `fact_check` 拼错成 `fact_chekc`，流程就只运行提取，返回 `layer1.repair.unscoped`。

原因在 `layer1_source_repair.py:582` 起的分派：陈述和关系错误进入人工范围与 `nonlocal_error_paths`；`runtime_clarification.py:1274` 在任何自动内容修正前整体拒绝。

这是明确实现的补丁合同限制，不是异常崩溃，也不能据此说原文不充分。其结果是依赖图虽然能定位节点，修正器仍无法处理这类常见模型输出错误。陈述误用字段状态 `specified` 也有类似限制，未另列一个缺陷。

建议：为有来源依据的关系/陈述修改制定独立原子范围；或者允许在不交接工作候选的前提下保存严格改善的局部修订。最终仍从头执行完整检查，不能把缺失映射一律改成“已映射”或删除事实。

## A07：界面超时与多阶段流程不匹配

`apps/benchmark-web/app/lib/api.ts:117` 的提取接口复用默认 120000 ms 超时。后端来源筛查等单阶段允许 180 秒，完整提取还可能包含对象提议、对象修正、内容修正和筛查。组件级模拟触发定时器后得到 `request_timeout`，没有可续接的候选 ID。

这不是本次真实 API 调用发生了超时，而是直接验证当前客户端超时设置与错误行为。后端是否在浏览器断开后仍完成处理需要具体运行观察；现有界面本身也提示“后端可能仍在处理”。

建议：先返回稳定的运行身份，再查询/订阅结果与可恢复状态；明确取消和超时语义。单纯延长等待不能解决丢失身份和重复点击的风险。

## 验证与证据

本次新执行的既有回归：

- 后端：`test_layer1_bundle.py`、`test_layer1_source_coverage.py`、`test_layer1_mapped_statement_coverage.py`、`test_layer1_source_fact_alignment.py`，共 **51 passed**。
- 界面：`tests/requirement-outline.test.mjs`，共 **15 passed**。
- 新增审计反例分别独立重跑并检查结果，未修改已有测试来获得通过。既有回归通过恰恰不能覆盖上述新反例。

复现入口（从仓库根目录执行）：

```powershell
node artifacts/layer1-current-audit-20260927/ui-probe.mjs
python artifacts/layer1-current-audit-20260927/extraction/reproduce.py
python artifacts/layer1-current-audit-20260927/review/reproduce.py
python artifacts/layer1-current-audit-20260927/repair/reproduce.py --runtime
```

证据目录：[layer1-current-audit-20260927](../../artifacts/layer1-current-audit-20260927/)。主要文件为 `ui-evidence.json`、`extraction/results.json`、`review/evidence.json`、`repair/results.json`、`repair/runtime-results.json` 和 `targeted-regression.xml`。

此外，网页初始选项仍为 `structured_v1`，增强对象表和来源筛查需选择实验格式 `structured_v2_3`。这是当前显式的兼容性默认值，未单独列作缺陷；使用时不能以增强路径的验收结论代替默认路径的实际行为。

本次未评估真实模型新的准确率，未穷举所有多文档、并发、超长协议和恢复组合，也没有重跑此前一小时的全部后端套件。发现均为当前源代码下的确定观测或注明的合同限制，不应理解为已发现全部潜在问题。此前修复的哈希绑定、原始响应保留、禁止越权删除等措施仍有价值；本次发现不等同于这些措施失效。

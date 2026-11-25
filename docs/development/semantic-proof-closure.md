# 实际候选语义证明连接与剩余义务

本轮扩展保留同一 canonical 主链，不新增生成器或验收捷径。
`VerificationOriginV6` 的结论是受支持核心中的验签来源。后续认证推进见
[认证证明专项](authentication-proof-closure.md)：实际公开候选的自定义核心认证
已有闭合证明，完整协议语义证明链仍未闭合。
实际运行结果、工具身份、公理列表和失败日志属于对应 artifact 快照，本文不授予历史结果复用资格。

## 公开协议与明确范围

输入复用 `examples/lora-v7/request.json` 的完整当前 v3 SignedChallenge，不修改原文、
需求、计划或目标。Alice/Bob 两个角色；Bob 分配 fresh challenge 并保存 owner-only
线性状态；Alice 对双方身份和 challenge 构成的载荷签名并发送载荷与签名；Bob 消费状态、
重建载荷、比较、验签，再产生 Commit。Alice 的 Running 与 Bob 的 Commit 带全部声明参数。
角色常量与载荷身份值是不同源对象；它们的声明对应仍经过 Python 源检查，不能称为已证明的
自然语言身份映射。密钥通过配对 Ltk/Pk 的可重复登记规则产生，公钥公开，私钥无泄露。

采用现有主动 Dolev–Yao 核心；没有新增单会话、顺序执行或最大轨迹长度限制。泛型定理量化
任意有限核心运行。具体非空见证只展示四步正常运行，不代表所有运行只有四步。
输入检查拒绝或记录不支持的泄露、额外密码操作、未覆盖初始化/状态能力和语义边界。
这些边界不会删除源行为或修改实际 `.spthy`；未覆盖时保留 blocker。

## 新增的真实证明

`IntruderExposureV6` 的输入投影只允许实际输入本身及其递归 pair 子项，不能从签名或
公钥中取出私钥。`KeySecrecyV6.outputB` 在原充分条件之外允许重发这些已可推导值。
暴露归纳区分本步新 fresh 与旧知识已有值，两条分支分别使用 fresh ledger 和旧保密不变量。
直接或嵌套泄露未见过的私钥仍拒绝；不是按变量名称放宽检查。

`VerificationOriginV6.checkB` 独立核对同一实际规则中的输入投影、成功验签守卫和精确登记
公钥前提。`target_verification_has_prior_signature` 使用同一个替换，结合初态到前态的运行、
完整登记/保密检查和实际规则的输入/守卫/持久前提，推出：存在登记私钥 fresh 名称，验签
公钥对应此私钥，并且相同消息/私钥的签名已出现在前态知识的可见签名中。

Python 只从实际目标规则定位候选位置；闭合 Lean 实例再次核对该位置。该定理没有假定
签名来源结论，也没有假定最终认证性质。它尚未把该签名关联到正确 Running 事件，亦未
证明 Commit 的单射性、先后及所有身份参数。后续 `AuthenticationOriginV6`、
`ChallengeUniquenessV6` 和 `AuthenticationFormulaV6` 补齐了该公开实例在自定义
核心中的这些命题；它们仍不能关闭 typed-key 全部义务。

## 原始 JSON 与闭合实例复核

HTTP 与证明导出入口严格拒绝重复键、非有限数字、异常 Unicode、超限字节或嵌套；
导出封套必须恰含 `environment`、`plan`、`projection`。原始字节、解码对象和各字段摘要
分别保存。内部已有 schema 校验继续执行。解析器及命名到索引的翻译仍属于可信计算基。

```powershell
$env:PYTHONPATH='src'
.\.venv\Scripts\python.exe -B -X utf8 tools/evaluation/export_source_stateful_v6.py INPUTS.json --output NEW-BUNDLE
.\.venv\Scripts\python.exe -B -X utf8 tools/evaluation/check_source_proof_bundle.py INPUTS.json --bundle NEW-BUNDLE --output NEW-CHECK --timeout 120
```

第二个入口从独立保留的实际输入重建整份见证和 Lean 文件，比较实际模型字节，再在隔离
目录运行已有固定 Lean。检查期间核对源码、工具和候选身份，核验完整有序公理输出。
重算哈希、布尔替换整数、修改证明源、旧请求或跨候选材料不能继承资格。失败、取消、超时
和异常都保存为失败状态；保存的报告不构成可直接导入生产的证明授权。

结果 `kernel_checked_scoped_instance` 仅指文件中的具体命题通过内核检查。
`accepted` 始终为 false，`discharged_blockers` 为空。生产 V6 清单记录实际验签位置及
`closed_check_required`，不根据保存的成功标志推定已经编译。严格验收重新计算清单与 blocker。

复核对象是调用者独立提供的解码后输入、实际模型、见证请求和证明源。导出 CLI 附带的
原始字节 sidecar 是来源记录，当前复核器不为该 sidecar 授予真实性或用户确认资格。
实际运行适配器 `lean_development.py` 也纳入检查器身份；它与任一其他绑定源码变化时，
旧 bundle 必须重新导出。当前 `--timeout` 约束编译阶段，工具发现另有 60 秒上限，尚未
接入同一取消回调；不能将它描述为端到端总时限或发现阶段的即时取消。

## 尚未闭合的命题

| 义务 | 仍缺的真实连接 |
| --- | --- |
| JSON/命名翻译正确性 | 原始字节、schema、默认值和命名声明到形式输入的语义保持；严格解码测试不证明它 |
| `actual_surface_decode_sound` | 官方解析/展开产物与实际有限 AST 逐声明对应，无额外或遗漏规则、内建理论、限制及目标 |
| `admitted_equational_semantics_adequate` | 官方受支持签名/pair 方程、sorts、ground 替换与核心规范形双向对应 |
| `official_core_run_coverage` | 官方 DY/Fr/In/Out 辅助步骤与核心执行之间的行为覆盖，保留 fresh 与线性重数 |
| `equality_restriction_guard_equivalence` | 官方轨迹 restriction 与核心局部等式守卫的对应；现有定理仅覆盖核心运行 |
| `official_formula_satisfaction_preserved` | 隐藏内部步骤后量词域、事件参数和严格时间关系的性质保持 |
| 实际认证 `TargetSafe` | 后续已完成特定公开实例的自定义核心公式证明；官方目标语义和实际 Tamarin 验证仍缺失 |
| 独立保真与用户确认 | 不能由形式化生成器、测试夹具或助手替用户授予 |

目标安全推出源安全需要源行为被目标语义覆盖，且性质解释对应。现有自定义核心的双向
运行与公式对应不自动满足上述官方连接。真实 Tamarin 目标证明也不能独自填补它们。

官方语义参照固定 1.12.0 的
[消息理论](https://github.com/tamarin-prover/tamarin-prover/blob/1.12.0/manual/src/004_cryptographic-messages.md)、
[规则说明](https://github.com/tamarin-prover/tamarin-prover/blob/1.12.0/manual/src/005_protocol-specification-rules.md)、
[性质说明](https://github.com/tamarin-prover/tamarin-prover/blob/1.12.0/manual/src/007_property-specification.md)。
这些说明用于定位待证对应关系，不构成已验证 Tamarin 实现的证据。

可信计算基包括 Python 解析/编码/检查及源码清单、Lean 内核与工具运行时、操作系统及
工件读写、Tamarin/Maude 与结果适配。逐定理公理审计区分 `propext`、`Quot.sound` 与
部分既有 V6 定理使用的 `Classical.choice`。`#eval`、进程回执、摘要与内核证明分别报告。

后续[输入执行合同对应](input-semantics-bridge.md)已将实际解码后的命名操作、
声明与完整源程序连接为双向执行定理；此结论的可信边界不包括原始 JSON 提取。
[实际表面连接](actual-surface-connection.md)记录完整有限解析覆盖和公式结合性
修复，五项官方数学语义义务仍全部开放，完整语义链尚未闭合。

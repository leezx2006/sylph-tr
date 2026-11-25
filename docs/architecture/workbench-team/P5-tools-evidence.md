# P5 任务书：形式工具、证据资格与裁决适配

状态：**待执行任务书**；公共合同版本 `workbench-interface/0.1.0`；日期：2026-11-03。

你负责把真实工具结果可靠地接入现有严格裁决，并让替身、回放、超时和缺失证明保持正确身份。本任务书不是已经完成验证的报告，也不授权立即运行真实模型或 Tamarin 实验。

先阅读 [六人总入口](README.md)、[公共接口文档](../six-person-workbench-interface-v1.md)、[OpenAPI](../contracts/workbench-v1.openapi.json) 和 [交互样例](../contracts/workbench-v1.examples.json)。字段以公共合同为准，不另建一套证据格式。

## 1. 你的完成目标

- M0：向 P6 提交工具能力表、证据资格映射和裁决输入要求，使其他人可以使用明确标注的替身联调。
- M1：固定 canonical 候选能够经过工具替身、证据核验和现有严格入口；替身结果必须阻断严格接受。
- 后续 M2：执行获准、资源受控的真实 Lean/Tamarin 检查，逐项保存真实证据；没有闭合的研究义务继续阻断。
- 独立保真审核到达时，核验签名、候选和精确证明报告绑定后重算裁决，不重新启动终态执行。

## 2. 文件所有权与不负责范围

以下源码路径均相对仓库根 `D:\sylph-tr`；开工时重新核对当前文件与工作区修改。

| 你维护 | 协作边界 |
| --- | --- |
| `src/sylph_tr/verification/proofs.py`、`resumable_proofs.py`、`environment.py` | 工具调用、结果解释、工具身份；进程租约由 P6 提供 |
| `src/sylph_tr/verification/lean_kernel_client.py` 及已有 Lean transport | Lean 执行证据，不新建第二个资源调度器 |
| `src/sylph_tr/verification/canonical_kernel_bridge.py` | 你主责；涉及源/目标见证由 P4 必须评审 |
| `src/sylph_tr/acceptance/strict_verdict.py` 与相关资格适配 | 保留唯一严格裁决入口及原成功定义 |
| `src/sylph_tr/runtime/workflow/runtime_proof_control.py` 的证明语义变更 | 先交 P6 合并；不能与 P6 同时改运行时文件 |
| 新增证据/工具测试和本模块说明 | 测试登记到 `tools/testing/test-groups.json` 由 P6 合并 |

P4 维护 `verification/canonical_source_obligations.py`、`event_compilation.py`、源/目标检查和修复差异检查。你不能因同在 `verification/` 就修改其整个目录。公共 `domain/`、哈希和 DTO 变更提交给 P6，由相关人会签。

你不负责模型生成、需求澄清、用户确认、前端成功推断或修复提案；不代替独立审核者签名；不重写编译器给独立检查器提供“期望答案”。

## 3. 接收、输出与端口

| 接收 | 必须核对 | 输出 |
| --- | --- | --- |
| P4/P6 的 `Candidate`、`CheckReport` | 完整 binding、实际目标 bytes、冻结性质、支持范围 | `ToolResult`、逐条 `PropertyResult` |
| P6 的 tool profile、`ctx`、工件库 | 固定二进制与配置、预算 reservation、截止时间、取消、资源租约 | 原始日志工件、实测资源与调用记录 |
| host 证据上下文及已存证据 | 可信来源、依赖身份、原执行回执、当前适用性 | `EvidenceRecord`、`AcceptanceDecision` |
| 受信审核传输送来的签名审核 | 候选、Property AST、精确 proof report、审核者信任配置 | 审核回执和重新计算的裁决 |

拟新增端口由 P6 注册，名称不是现成生产 API：

```python
VerificationPort.verify(candidate, frozen_properties, tool_profile_id, ctx) -> ToolResult
VerificationPort.decide(candidate, host_evidence_context, ctx) -> AcceptanceDecision
FidelityPort.request_review(candidate, evidence_bundle, ctx) -> ReviewRequest
FidelityPort.ingest_signed_review(review_ref, trusted_transport, ctx) -> ReviewReceipt
```

`ToolResult` 必含 run/candidate/binding、tool_identity、execution_state、exit_code、property_results、metrics、log_refs。`PropertyResult` 必含 property_id、formula_sha256、trace_quantifier、outcome、evidence_refs；必须覆盖冻结性质全集。

`EvidenceRecord` 的 qualification 由 host 核验，上传者自报无权授予资格。工件 manifest 的摘要正确也不代表证明正确。`AcceptanceDecision` 为只读输出，不接受客户端传入的 accepted/passed 标志。

## 4. 编号任务与先后顺序

### P5-01：基线与 M0 合同

记录 HEAD、未提交修改、候选及工具文件摘要；阅读 `formal/TRUST_MODEL.md`、研究声明、复现指南和原严格裁决。核实旧工具状态到新 DTO 的一一映射；unknown、timeout、cancelled、tool_error、falsified 不得合并。

把工具可用、内存门控、真实运行资格、信任审核者配置分别报告给 P6。没有安装/配置的资源写缺项，不自动下载、启动停租服务器或迁移系统。

### P5-02：M1 替身与真实日志适配

建立轻量替身：正常完成、缺目标、退出 0 但无证明、反例、unknown、超时、取消和异常退出。替身只验证执行合同，固定 `qualification=test_double`；已有日志回放固定 `historical_replay`，保留原版本身份。

读取实际工具输出时，绑定被验证 lemma、量词、公式、目标模型、二进制和命令；不能仅凭字符串 verified 或退出码 0 判断通过。parse-only 只产生解析结果，不生成安全性质证据。

### P5-03：证据与严格裁决

复用当前 `evaluate_strict_verdict`/`finalize_result_acceptance`。核查 source、requirement、plan、IR、model、properties、checker、semantics、backend 及工具依赖；旧证据失效后保留原记录，当前资格标 stale。

首版保持完整重验，不承诺局部证明复用。原始 JSON、官方语义、保真或实际目标验证未闭合时，不移除 `typed_signature_key_identity.concrete_refinement_unproved` 或其他适用 blocker。

### P5-04：审核与状态解释

canonical 审核通过 host 创建的新旧 workflow/task 映射接已有 `/semantic-fidelity` 处理器；绑定签名、原执行回执及当前 proof report。SAPIC+ 尚无适用映射则阻断；没有信任配置时保持 awaiting_fidelity/blocked。

`model_existing` 可以忠实建模后发现攻击；这时可“分析完成”，但不是严格安全接受。执行性目标失败不等于发现攻击；全部 all-traces 通过但缺执行见证也不能宣布 verified。

### P5-05：资源与 M2 真实检查准备

只借用 P6 的取消令牌、deadline、reservation 和进程租约。超时/取消必须通知并等待进程树回收；不能自己启动脱离任务的后台证明。恢复必须核对 host checkpoint，不给剩余预算补满。

先交固定模型、工具身份、命令、调用上限、内存/时间限制、停止条件和验收标准，再按本轮授权运行真实工具。已有 Lean 可按仓库约束编译及公理审计；不以替身结果替代真实工具检查。

## 5. 独立开工与交接

- 未等到 P3 真实模型输出时，使用公共合成样例和已冻结 canonical 候选开发；来源必须显式标注。
- 交 P4：工具前提、所需冻结性质、见证字段、不能证明的语义范围；共同检查实际目标绑定。
- 交 P6：端口实现、工具 profile、状态映射、证据资格、取消/恢复合同和资源上限；P6 才是任务状态写入者。
- 交 P1：解析通过、性质通过、反例、未决、严格阻断的样例；不让前端重新计算资格。
- 交独立审核者：精确候选与证明报告的可审核材料；只请求审核，不自动签发结论。

## 6. 必须通过的断言

| 用例 | 断言 |
| --- | --- |
| C07：异常/unknown/超时/取消 | 分别保留原因；无 accepted；确认资源已回收 |
| C08：缺执行见证 | 全称性质成功不能补足执行性，聚合不是 verified |
| C09：真实安全反例 | attack_found 仅来自有效安全反例；严格接受不通过 |
| C10：换模型/公式后重算摘要 | 旧工具、审核或 Lean 证据拒绝，不靠哈希重新授权 |
| C13：取消后迟到结果、旧 checkpoint | 不覆盖取消；身份变化拒绝恢复 |
| C14/C16：替身、回放、未适配 SAPIC+ | UI 可展示，严格资格保持阻断 |
| 审核竞态与伪造 | 旧 proof report 签名、跨候选签名、客户端 passed 均拒绝 |

## 7. 已核实的命令入口

以下脚本与本机 Python 路径已核实存在；命令是未来实施后的检查步骤，本任务书编写未运行这些测试。先定向验证新增测试，再由 P6 在共同冻结快照运行正式分组，避免六人同时跑全库。

`D:\sylph-tr` 是示例根，个人验证替换为自己的冻结 worktree；工具身份、输入和日志必须绑定同一源码快照。虚拟环境按实际配置引用，新日志写新目录，不覆盖历史证据。

```powershell
Set-Location D:\sylph-tr
.\.venv\Scripts\python.exe tools/testing/run_test_group.py check
.\.venv\Scripts\python.exe tools/testing/run_test_group.py core
.\.venv\Scripts\python.exe tools/testing/run_test_group.py api
.\.venv\Scripts\python.exe tools/testing/run_test_group.py search
$p5Evidence = "artifacts/workbench-p5-$(Get-Date -Format yyyyMMdd-HHmmss)"
.\.venv\Scripts\python.exe tools/reproducibility/reproduce.py formal --output "$p5Evidence/formal"
```

formal 命令仅使用已配置的 Lake/审查过的适配器；缺工具就记录阻断，不自动安装。保留实际公理审计与失败日志，不使用 sorry/admit、新不明公理或删除断言。

## 8. 交付清单

交付端口代码与兼容说明、工具/状态/资格矩阵、正负样例、测试登记、精确命令与日志、源码/输入/输出摘要、真实工具准备方案及未关闭 blocker。区分已实现、替身已测、真实工具已验证、未执行和仍未证明；不继承历史通过数。

只在自己的 worktree 改分配文件，保留当前用户成果；发现并行修改先与 P6 核对冻结点。不得为了绿色结果更改协议、目标、攻击者、用户确认或独立审核要求。

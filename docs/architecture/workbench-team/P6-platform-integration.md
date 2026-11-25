# P6 任务书：平台、统一调度与集成负责人

状态：**待执行任务书**；公共合同版本 `workbench-interface/0.1.0`；日期：2026-11-03。

你负责让六个人交付的模块组合成同一条可取消、可追踪、身份一致的主链。先向另外五人交付 M0 公共合同，再组织离线纵切；不要等全部模块完成后才开始联调。

先阅读 [六人总入口](README.md)、[公共接口文档](../six-person-workbench-interface-v1.md)、[OpenAPI](../contracts/workbench-v1.openapi.json) 和 [交互样例](../contracts/workbench-v1.examples.json)。新 `/api/workbench/v1` 是待实现设计，现有接口继续兼容。

## 1. 你的完成目标

- M0：冻结唯一 schema、DTO、错误码、示例、文件所有权和旧接口映射，发给 P1–P5 同时开工。
- M1：创建原文→结构审核→用户确认→固定计划→真实 canonical 编译/检查→替身工具→阻断报告，经过一条 HTTP 主链。
- 后续：在存储隔离、取消回收和预算门控通过后接真实提供器/工具；保持能力与研究边界可见。
- 每轮集成记录源码身份和实测结果；状态完成、分析完成和严格接受分别呈现。

## 2. 文件所有权与不负责范围

以下路径相对 `D:\sylph-tr`；目录所有权不允许覆盖用户或其他人的未提交成果。

| 你维护/集成 | 必须会签 |
| --- | --- |
| `docs/architecture/six-person-workbench-interface-v1.md`、`contracts/workbench-v1.*` | 变更字段含义由对应 P2/P4/P5 审核；P1/P3确认调用影响 |
| `src/sylph_tr/runtime/api/server.py`、新 HTTP 适配和安全配置 | 需求绑定请 P2，工具/保真处理请 P5 |
| `src/sylph_tr/runtime/storage/`、工作流组合及 `task_runtime.py` | 状态/证据变动请 P5；任务阶段请各端口负责人 |
| `src/sylph_tr/execution/`、公共 `domain/`、哈希边界 | 相关领域负责人审核，不借重构改变语义 |
| `tools/testing/test-groups.json`、公共契约测试与集成脚本 | 各人提供测试模块和断言，避免重复/遗漏登记 |
| 前端代理与客户端接口变更 | P1 维护实际前端文件；你提供后端合同与必要头，不同时修改 |

你不实现第二套需求校验、编译器或严格裁决，不自行设计修复内容，不替用户确认或独立审核。`verification/` 的文件交叉按公共合同分配；不要把整目录发给两人同时修改。

## 3. 接收与输出

| 对接人 | 接收 | 你提供 |
| --- | --- | --- |
| P1 | 页面操作、客户端和代理需求 | 唯一 HTTP 合同、错误码、状态/事件、可授权工件下载 |
| P2 | `DraftProduct`、`Review`、支持/确认前置条件 | 不变原文、修订 CAS、host 确认记录、异步任务身份 |
| P3 | `GenerationProduct`、`RepairProposal`、来源与用量 | 已确认快照、profile、剩余预算、取消/资源 ctx |
| P4 | `CandidateDraft`、`CheckReport`、实际修复差异结论 | 实际工件 bytes、候选绑定、父子关系和冻结要求 |
| P5 | `ToolResult`、`EvidenceRecord`、`AcceptanceDecision` | host 上下文、进程租约、可信存储、完整依赖和审核传输 |

你产生 `Protocol`、`Confirmation`、`Task`、`Workflow`、`ArtifactRef`、`EventPage` 和报告；候选身份从实际产物重算，严格裁决仅转发 P5 对现有权威入口的结果。

`ctx` 由你唯一创建：request/task/workflow ID、绝对 deadline、取消令牌、资源租约、持久预算、工件库和事件接收器。端口借用 ctx，不得自行加预算或启动平行调度主链。

## 4. 编号任务与先后顺序

### P6-01：保护基线，先交 M0

阅读适用仓库约束；记录 HEAD、未提交修改与关键文件 SHA-256。每人独立 worktree，建议分支 `codex/workbench-p1-ui` 至 `codex/workbench-p6-platform`；旧成果须提交或制作核验快照后再建立基线，不 reset。

冻结 OpenAPI、样例及业务不变量，给五人统一下载位置与合同摘要。确认每人要交的端口、mock和测试。公共 DTO 不分叉；接口变更由你合并后通知调用双方，不让每人维护一份“近似格式”。

### P6-02：工件、存储、幂等和身份

ArtifactStore 按受控 ID存取并重算 bytes SHA；JSON 语义哈希另记算法，保留原字段来源。严禁客户端路径、任意 URL 下载、shell命令或任意二进制；模型/工具/索引使用 host profile。

为有副作用 POST 实现持久幂等：作用域操作者＋方法＋路径，同键同体复用结果，同键异体409，并发只创建一次，重启仍有效。业务写入与幂等记录必须有一致提交方案，不能先扣费再丢reservation。

新 API 要求服务端鉴权和工件访问控制；旧本地单 Console token 不等于多人账户/RBAC。先做受控单部署身份边界，未实现多人隔离前不得宣传支持多租户。浏览器不取得工具回调、签名或模型凭据。

### P6-03：修订、审核、提取竞态

原始英文文档在 Protocol 内不可变；改原文创建新 protocol。结构修订携带 expected_revision，事务 CAS 后形成新 revision；旧确认不沿用。需求 revision 与 Workflow 资源 revision分别管理。

创建/修订后调 P2 纯审核，不能立即完成则登记 review任务；GET review只读。提取启动记录源、expected_revision和确认状态；结束发布再CAS，冲突则保存 STALE_PROPOSAL，不覆盖较新草案或确认，需用户显式采用。

确认只接受精确 source、requirement、review、revision和明确用户操作，host生成 Confirmation。引用旧确认、客户端伪造confirmed或修改确认后输入必须拒绝；确认不产生自然语言保真资格。

### P6-04：M1组合与单一状态写入

注册公共 Requirement/Generation/Model/Verification/Fidelity端口，旧canonical适配显式workflow_kind=semantic_action。阶段只返回结果，不自行启动下一阶段；你串起准入、生成、编译、独立检查、工具、审核与裁决。

执行状态、分析结果、modeling_verdict、strict_acceptance分别存储和投影。unknown旧状态映射blocked并保留诊断，绝不默认成功。逐性质结果保留完整分母；真实安全反例可analysis complete，但不是strict accepted。

事件单调seq、分页上限100；快照revision/seq拒绝旧响应。游标过期返回410，前端重新读取快照；事件不是证明。导出报告是只读脱敏快照，不触发模型或重新验证。

### P6-05：预算、修复子工作流与取消

修复只接受 completed/blocked 父工作流当前候选；创建 child workflow和子候选，记录parent_workflow_id、parent_candidate_id，原工作流不改终态或当前候选。

子工作流共享budget_owner_id，只申请原账本剩余额度并受RepairRequest子限额约束；失败、重试照样计数，不“新建即补满”。P4根据真实差异确认允许模板，P5对新候选完整重验。

取消覆盖queued/running/pausing/paused/interrupted：先持久cancelling，阻止新阶段，通知并回收自有进程树，清租约后cancelled。终态重复cancel返回原终态；迟到成功只存隔离日志，不恢复执行或接受。

取消作用于指定workflow及其活动任务；取消后不能repair/resume。明确的新工作流需重新检查有效确认、host授权和新预算，不能自动发起。请求断开不免除回收责任，超时使用同一清理路径。

### P6-06：恢复、受信审核与集成冻结

重启后未完成任务标interrupted；只有paused/interrupted且有host生成resume_checkpoint_ref才可恢复。核对Workflow.revision、checkpoint_sha256、候选、工具、配置与剩余账本，缺失或变化拒绝。

状态未知的外部调用保留reservation/run_id并等待核实，不盲目重复收费。初始model/proof各最多1并发，总量仍受CPU/内存门控；隔离和回收测试未完成前不启用并行。

保存新旧host workflow/task一一映射，由P5复用已有受信审核处理。有效审核到达只CAS更新同候选证据并重算裁决，不重启终态执行。缺审核者/SAPIC+资格映射则明确blocked。

## 5. 独立开工与交接次序

1. 先交P1–P5：M0合同、样例、错误码、ctx接口、文件分配和固定离线输入。
2. 可独立完成内存/文件存储适配、幂等/CAS、任务状态机、契约替身和HTTP测试，不等待真实模型。
3. 接P2审核/确认；接P4固定计划编译和独立检查；接P5替身证据；最后接P3生成，逐条替换同一主链的端口。
4. P1联调代理幂等头及状态轮询；已透传Retry-After不必重写，Idempotency-Key要明确加入允许头。
5. 每次合并先定向，集成freeze后统一core/api/search；其他人不要同时跑同一全量环境或覆盖日志。

## 6. 必须通过的断言

| 用例 | 断言 |
| --- | --- |
| C03/C04：旧确认、并发重放、重启重放 | 冲突409；单任务/单调用；不覆盖确认 |
| 提取迟到与并行修订 | 只存STALE_PROPOSAL；当前revision和确认不变 |
| C07/C13：取消、超时、晚回包、恢复 | 租约/进程释放；不复活终态；checkpoint变化拒绝 |
| C10：跨候选/工具变化/伪造passed | 当前证据失效；最终判定仍由原严格入口重算 |
| C12：修复子工作流 | 父不变、共享预算、子限额生效、不重复收费 |
| C14/C16：替身、回放、SAPIC+缺映射 | 可演示真实工程阶段，但严格接受blocked |
| C15：越权工件、路径、日志导出 | 拒绝访问；无凭据、私人路径、隐藏评测答案 |

## 7. 已核实的命令入口

以下脚本与Python路径已核实存在；这里列后续实施的复核命令，不代表编写任务书时已经运行。你负责把每人的新增测试登记到正式分组，保留失败日志，不用skip/xfail换通过。

`D:\sylph-tr` 是示例根，实施时替换为本轮集成的冻结 worktree。公共合同检查应复用已有核验逻辑，在新工件目录记录本轮源码摘要、格式/引用/样例结果；不能覆盖上一轮 `interface-design` 报告，也不能改写旧摘要使漂移断言通过。

```powershell
Set-Location D:\sylph-tr
.\.venv\Scripts\python.exe tools/testing/run_test_group.py check
.\.venv\Scripts\python.exe tools/testing/run_test_group.py core
.\.venv\Scripts\python.exe tools/testing/run_test_group.py api
.\.venv\Scripts\python.exe tools/testing/run_test_group.py search
```

真实Lean构建/公理审计由P5提供日志；前端修改由P1执行仓库正式类型/lint/测试/构建，并由你核对属于本次源码快照。公共合同验证只证明格式及引用一致，不证明已上线或协议安全。

## 8. 交付与不可突破的边界

交付M0合同包、端口注册/兼容表、HTTP与存储实现、状态/预算/失效规则、固定离线纵切、契约及竞态测试、操作/恢复说明、精确命令与原始日志、源码/输入/输出摘要和未完成清单。

本轮先离线联调；不自动模型调用、Tamarin实验、训练、大下载、部署或上传。后续真实运行先准备固定输入、预算和验收条件并取得适用授权。已有研究blocker、用户确认、独立保真和隐藏评测隔离均保持；不以全绿UI代替真实能力。

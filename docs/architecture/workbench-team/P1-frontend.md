# P1：前端、审核交互与可解释结果

状态：**待执行任务书**；对应 `workbench-interface/0.1.0`；本文件没有实现或上线新接口。

工作目录：`D:\sylph-tr`。先阅读 [团队入口](README.md)、[公共接口文档](../six-person-workbench-interface-v1.md)、[OpenAPI](../contracts/workbench-v1.openapi.json) 和 [合成样例](../contracts/workbench-v1.examples.json)。公共合同优先，发现差异先交 P6 统一修订，不复制第二份协议。

## 1. 交付目标

让用户通过现有前端完成英文需求录入、审核确认、启动任务、观察独立结果、取消或恢复、查看修复和下载报告。先实现离线 M1 纵切，再接已获授权的真实结果。页面必须准确呈现未确认、未执行、未完成及研究阻断。

## 2. 负责文件与边界

以下是已有文件，按实际需要最小修改，不要求全部重写：

| 文件（相对仓库根目录） | 本人职责 |
| --- | --- |
| `apps/benchmark-web/app/lib/api.ts` | 扩展现有唯一客户端；新 DTO、错误、幂等与查询恢复 |
| `apps/benchmark-web/app/api/sylph/[...path]/route.ts` | 与 P6 联调同源代理、幂等头、响应限制；不暴露后端凭据 |
| `apps/benchmark-web/app/types.ts` | 使用公共 schema 对应类型，不把未知状态归为成功 |
| `apps/benchmark-web/app/BenchmarkConsole.tsx` | 接入同一主链与任务入口，保留兼容功能 |
| `apps/benchmark-web/app/components/ProtocolRequirementReview.tsx` | 草案编辑、冲突提示、明确确认动作 |
| `apps/benchmark-web/app/components/TaskStudio.tsx` | 执行、分析、裁决分开显示与操作按钮 |
| `apps/benchmark-web/app/components/WorkflowWorkspace.tsx` | 阶段、工件、诊断、调用和修复记录 |
| `apps/benchmark-web/app/lib/useTaskPolling.ts` | 只读恢复、旧响应抑制、轮询取消 |
| `apps/benchmark-web/app/lib/strictVerdict.ts` | 新旧判定的显示适配，不计算证明资格 |
| `apps/benchmark-web/app/lib/competitionEvidence.ts` | 公开报告白名单与非证书标记 |
| `apps/benchmark-web/tests/`、`apps/benchmark-web/package.json` | 定向、代理、渲染回归及正式测试登记 |

不负责需求语义判断、模型提示、编译、证明器、后台进程杀停或最终裁决。不要直接修改 P2/P4/P5 校验器。后端停止由 P6 控制，前端负责正确发请求和显示真实状态。

## 3. 输入、输出及接口

全部新路由使用 `/api/workbench/v1`，目前为待实现合同。字段以 OpenAPI 为准，首版只有 GET/POST。

| 场景 | 发送 | 接收 |
| --- | --- | --- |
| 能力检查 | `GET /capabilities` | `Capabilities`；区分 configured、dependency_ready、loaded、functionally_verified |
| 原文与草案 | `POST /protocols`、`POST /artifacts`、`POST /protocols/{id}/revisions` | `Protocol`、`ArtifactRef`；完整需求文件沿用正式领域格式 |
| 提取与审核 | `POST /protocols/{id}/extractions`、`GET /tasks/{id}`、`GET /protocols/{id}/review` | `TaskRef`、`Task`、`Review`；GET 不发起模型调用 |
| 用户确认 | `POST /protocols/{id}/confirmations`，正文 `ConfirmRequest` | `Confirmation`；按钮点击不是完成凭据 |
| 运行与结果 | `POST /workflows`、GET 工作流/事件/候选/证据 | `Workflow`、`EventPage`、`Candidate`、`EvidenceBundle` |
| 停止与恢复 | POST 工作流或任务 `/cancel`；POST 工作流 `/resume` | 当前 `Workflow/Task`；终态取消不伪造新状态 |
| 修复与导出 | POST 候选 `/repairs`；GET 工作流 `/report`、工件 bytes | `TaskRef`、`ExportReport`、经过摘要检查的工件 |

本人输出是界面、客户端适配和测试，不是新的服务端成功字段。`AcceptanceDecision` 只读，任何请求不能携带 `passed=true` 赋权。

## 4. 编号任务与先后顺序

**P1-01 / M0：固定依据与静态页面。** 记录 HEAD、本人相关修改和 schema 摘要；使用独立 worktree。根据合成样例建立需求、执行、诊断、模型和报告视图；样例摘要不是真实证据。

**P1-02 / M0：客户端与代理。** 在唯一 `SylphApi` 中扩展新路由。副作用 POST 使用稳定 `Idempotency-Key`：同一次提交在网络重试时复用，同键不得换正文。代理显式透传该头；现有 Retry-After 已透传。CAS 使用正文 revision，不引入未约定的 ETag。

**P1-03 / M1：审核与确认。** 展示原文依据、完整草案和定位诊断。确认提交 `expected_revision/review_id/source_sha256/requirement_sha256/action`；本地未保存编辑禁止确认。409 保留输入并读取新版本，不能自动再次确认。原文变化创建新 Protocol，不静默覆盖旧来源。

**P1-04 / M1：分轴结果。** 分别显示 `execution_state`、`stage`、`analysis_status`、`modeling_verdict.status`、`strict_acceptance.status`。完成不等于安全；`accepted_with_attack` 表示忠实建模结果含攻击，不是严格接受。未知字段或旧判定只显示待重验，不自行合成绿色状态。

**P1-05 / M1：取消、恢复与重复响应。** 显式 cancel 后显示 cancelling，直到后端完成资源回收。HTTP Abort、导航或停止轮询不能显示“后台已停止”。恢复只使用 host 返回的非空 `resume_checkpoint_ref.sha256` 和当前 `Workflow.revision`；paused/interrupted 以外或检查点为空不显示可恢复。

**P1-06 / M1：证据与导出。** 展示工件来源、逐性质结果和研究 blocker。候选下载标注非证书；公开报告只用服务端 `ExportReport` 白名单，不直接 JSON.stringify 整个工作流。下载校验实际 bytes 摘要；真实输入、完整 prompt、日志、凭据和私人路径不得混入公开包。

**P1-07 / M1 联调。** 与 P6 接通真实 HTTP/代理，与 P2 接通审核版本冲突，与 P4/P5 接通固定编译与替身工具结果。先证明界面不会误报成功，再演示正例、反例及阻断例；无需等待真实模型。

**P1-08 / M2–M4。** 只消费经授权运行返回的真实结果，保持实时、历史回放和测试替身标记。新增真实提供器不改变确认或裁决规则；未授权时继续完成离线 UI，不自动调用模型或证明。

`Protocol.revision` 是需求修订号；`Workflow.revision` 是工作流资源状态版本，不能互用。事件按 seq 去重，过期游标 410 后重新取快照。浏览器缓存只保存定位信息，不沿用旧证明资格。

## 5. 不等其他人即可开始

- 用现有样例建立页面和状态展示；补充排队、取消中、超时、反例、失效证据的明确标注 mock。
- 为客户端构造同键重试、错误响应、过期请求和乱序 GET 的测试；mock 不连接生产证据回调。
- 核查键盘操作、长诊断、长模型、空工件和移动宽度；不把缺失证据渲染为已完成。
- 整理代理现有行为与新头差异，向 P6 提交最小联调请求/响应。

## 6. 交接给谁、接收什么

| 对接人 | 接收 | 交付给对方 |
| --- | --- | --- |
| P2 | Review 状态、字段定位、确认前置条件 | 可重现的审核页面输入、冲突和交互反馈 |
| P6 | OpenAPI、鉴权、幂等、任务/CAS、检查点与报告端点 | 请求样例、代理头清单、HTTP 端到端失败日志 |
| P4 | 实际模型/独立检查诊断与修复差异 | 参数或来源显示问题，不修改语义结论 |
| P5 | 逐性质结果、证据资格和只读裁决 | 状态映射截图/测试，未展示或误展示的依据 |

## 7. 可检验验收

| 编号 | 必须到达的断言 |
| --- | --- |
| UI01 | 未确认或 stale revision 无法启动；409 后用户输入未丢、没有自动重确认 |
| UI02 | 同一请求网络重试不新建任务；不同正文不得复用同一幂等键 |
| UI03 | completed + verified + blocked 显示语义/保真阻断；不能出现严格通过徽章 |
| UI04 | falsified 可为 completed；accepted_with_attack 显示发现攻击而非安全认证 |
| UI05 | 取消等待与后台取消有不同显示；迟到成功响应不能覆盖 cancelled |
| UI06 | 恢复使用正确工作流 revision 和检查点；无检查点不提交 resume |
| UI07 | 乱序响应、重复事件、历史缓存不能覆盖更高版本或授予当前接受 |
| UI08 | 公开报告不含秘密/私人输入；摘要不匹配阻止下载，并保持原记录 |
| UI09 | 代理拒绝非同源写入；token 不进入浏览器；幂等头可到达后端 |
| UI10 | 页面明示 test_double/historical_replay；不支持、工具失败与安全反例分开 |

## 8. 命令与交付

以下是实施后的验收命令；本任务书未运行这些未来测试。先确认依赖已存在，缺失由 P6 统一处理，不擅自更换版本。

命令中的 `D:\sylph-tr` 是示例根，个人验证替换为自己的冻结 worktree；最终全链验证由 P6 在集成快照组织。新日志不得覆盖历史结果。

```powershell
Set-Location D:\sylph-tr\apps\benchmark-web
pnpm run test:workflow
pnpm run test:requirement-outline
pnpm run test:strict-verdict
pnpm run test:local-session
pnpm run typecheck
pnpm run lint
pnpm test
```

当前 `pnpm test` 已包含 `pnpm run build` 的真实 vinext 构建和 rendered tests；完整执行后不必无理由再构建一次。新测试登记相应 package script。交付修改清单、兼容映射、截图或操作录屏、测试原始日志、源码/schema 摘要、失败及未执行项、10 分钟演示操作顺序。

保留已有未提交成果与失败用例，不 reset、删断言、放宽严格验收或把 timeout 当成功。不启动停租服务器，不下载大型模型，不训练，不自动部署或上传；真实调用和实验由 P6 汇总固定输入、预算及授权。发现同文件并行写入，停止覆盖并重新绑定来源。

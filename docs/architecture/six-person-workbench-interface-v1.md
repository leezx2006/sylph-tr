# 六人协作接口文档：安全协议建模与验证工作台

版本：`workbench-interface/0.1.0`；日期：2026-11-03；状态：**待实现的集成设计**。

目标产物是：输入英文协议说明，审核需求与假设，生成模型，执行独立检查与形式工具，解释结果，进行受限修复并导出可复核报告。六个人共用一条工作流、一份候选身份和一个最终裁决入口。

本文没有新增或上线任何 HTTP 接口，也没有废弃现有 Sylph-TR。`/api/workbench/v1` 均为拟新增接口；第 14 节单独列出现有接口。配套 [OpenAPI 合同](contracts/workbench-v1.openapi.json) 和 [交互样例](contracts/workbench-v1.examples.json) 用于六人并行开发、生成客户端和离线联调，不是运行能力证明。

## 1. 版本范围与实现选择

首版保留现有 canonical 后端；把 SAPIC+ → Tamarin 做成同一编译接口下的实验适配器。每个工作流固定一个后端，不能遇到失败就切换后端后仍当作同一候选结果。SAPIC+ 产物在源合同对应、独立检查和严格准入适配未完成前，只能获得明确标注的建模/分析结果，不能取得严格接受。

可以借鉴 TamarinAgent 的需求审核交互及 SAPIC+ 建模流程，使用 AutoSM 作为对照方法；RAG 为生成提供有出处的资料。首版不同时接入 Tamgram、ProVerif、DeepSec，不把 LoRA 驻留和继续训练作为上线前提。模型提供器保留可替换接口，后续配置 LoRA 不改变其他人的合同。

不要求六人各自重新实现解析器、证明器或登录系统。当前项目没有多人账户/RBAC；以下“负责人”和“审核人”首先是开发职责，不代表已有线上权限系统。团队部署需要在接入前补齐身份与访问控制，不能把本地单令牌控制台冒充多租户产品。

### 可借用组件与边界

| 对象 | 首版用途 | 接入条件 |
| --- | --- | --- |
| TamarinAgent | 审核界面、IR 交互和生成编排参考；按需移植经过审查的部分 | 固定源码版本，登记移植文件、修改和许可；不能连带继承其验收含义 |
| SAPIC+ / Tamarin | 实验编译后端及真实模型分析 | 固定工具版本、输入语言与命令；保留编译中间产物及全部目标 |
| AutoSM | 独立对照与公开案例来源 | 固定输入、预算和暴露记录；不再接一条生产调度主链 |
| Sylph-TR 现有代码 | 确认、候选绑定、独立检查、受限修复、受控执行和严格验收 | 保持原合同和兼容入口；跨后端复用须重新检查适用范围 |
| RAG / 可选 LoRA | 带来源的检索上下文 / 候选提供器 | 不能读取隐藏答案，不能自行授予正确性或确认资格 |

外部依据及本地来源记录见第 17 节。采用外部代码前完成许可证兼容检查；本文不改变项目或第三方授权。

## 2. 六人分工与文件所有权

负责人以 P1–P6 标识，开工时替换为真实姓名。每个边界只有一个接口维护人，调用方必须参与接口变更评审。

| 人员 | 主责与交付 | 拥有的边界 | 可并行开工内容 | 不能自行决定 |
| --- | --- | --- | --- | --- |
| **P1 前端与交互** | 需求审核、任务进度、模型/诊断查看、取消、修复确认、报告下载 | `apps/benchmark-web` 的页面、唯一客户端、代理 | 使用本合同样例实现所有状态；联调确认冲突与取消 | 不产生 `strict_acceptance`，不把按钮点击当作后端确认完成 |
| **P2 需求与合同** | 英文提取、澄清、结构审核、支持范围、用户确认前置条件 | `requirements/` 与需求适配器；`Protocol`、`Review` | 正例/歧义/不支持的固定草案；完整字段和来源检查 | 不猜测密钥来源、泄露策略或安全目标；不替用户确认 |
| **P3 检索与候选生成** | RAG、动作计划、模型提供器、受约束的修复提案生成 | `rag/`、`generation/planning`、provider 适配；`GenerationProduct` | 检索来源隔离与轻量提供器替身；保存实际输入输出 | 不运行最终裁决，不调用独立检查器生成“期望答案”，不改变冻结需求 |
| **P4 编译、独立检查与修复验证** | 后端适配、IR/模型生成或导入、源/实际目标核对、实际修复差异检查 | `compiler/`、独立检查与修复检查器；`Candidate`、`CheckReport` | 用固定动作计划接通 canonical；设计 SAPIC+ 支持表；成对反例 | 独立检查不得调用生成器/lowering 得到期望答案；不能把编译结果冒充模型输出 |
| **P5 形式工具、证据与裁决适配** | Lean/Tamarin 执行适配、性质结果、证据资格核验、调用现有严格验收 | `verification/`、`acceptance/`；`ToolResult`、`EvidenceRecord`、`AcceptanceDecision` | 工具替身、日志解析、真实工具环境只读检查；证据失效用例 | 不关闭未证明 blocker，不让进程成功替代性质结果，不替独立保真审核签名 |
| **P6 平台、调度与集成** | HTTP、存储、状态机、幂等、预算/取消、配置、CI、总联调 | `runtime/api`、`runtime/storage`、工作流组合；OpenAPI 与公共信封 | 内存/文件存储适配器、契约测试、模拟端到端、分支集成 | 不二次实现领域校验或最终安全裁决；不直接增 worker 绕过隔离问题 |

P6 是集成负责人；P2 审核需求合同变更，P4 审核语义/修复接口变更，P5 审核证据与接受条件变更。P1/P3 不直接修改 P4/P5 的校验逻辑。P4 可以维护编译和检查代码，但两者必须从不同输入独立重建事实，并由 P5 评审独立性。

目录交叉处按文件分配：`verification/canonical_source_obligations.py`、`event_compilation.py` 和修复差异检查由 P4 维护；工具 runner、proof queue、`lean_kernel_client.py`、`acceptance/strict_verdict.py` 由 P5 维护；`canonical_kernel_bridge.py` 由 P5 主责、P4 必须评审。公共 `domain/`、HTTP 信封与哈希接口由 P6 集成，相关领域负责人会签。目录表不是允许两个人同时改整棵目录的授权。

建议分支：`codex/workbench-p1-ui` 到 `codex/workbench-p6-platform`。每人独立 worktree，禁止六个进程同时改同一工作目录。公共合同先合并，其余依赖合同版本开发；接口变更由 P6 合并后广播，不能各自复制一份 schema。保留当前未提交成果，建立开发基线时明确提交或制作可核验快照，不能直接 reset。

## 3. 一条组合主链

```mermaid
flowchart TD
    UI[P1 前端] --> API[P6 HTTP与工作流]
    API --> REQ[P2 提取与需求审核]
    REQ --> CONF[用户确认冻结修订]
    CONF --> GEN[P3 RAG与动作计划/候选生成]
    GEN --> COMP[P4 选定后端编译或导入]
    COMP --> CHECK[P4 独立源/目标检查]
    CHECK --> TOOL[P5 Lean/Tamarin]
    TOOL --> REVIEW[独立保真审核]
    REVIEW --> VERDICT[P5 现有严格裁决入口]
    CHECK --> REPAIR[P3 修复提案 + P4 差异核验]
    TOOL --> REPAIR
    REPAIR --> COMP
    VERDICT --> API
    API --> STORE[P6 不可变工件与任务记录]
    API --> UI
```

图中的箭头是控制和数据依赖，不意味着所有输入都能到终点。歧义停在审核，不支持停在范围门控；语义偏离停在独立检查；工具超时停在未决结果；形式化缺口停在严格验收。每个阶段把结构化结果交还 P6，不直接调度下一个阶段。

同一进程内优先使用第 6 节的类型化接口，不为六个人建立六套 HTTP 微服务。模型与证明工具可在受控子进程中运行，唯一资源所有者仍是 P6 的执行上下文。

## 4. 全局约定

| 项 | 约定 |
| --- | --- |
| 新 API 前缀 | `/api/workbench/v1`；首版只有 GET/POST。OpenAPI 中无 `servers`，避免误认为本机已经部署 |
| 编码 | UTF-8；JSON 拒绝重复键、NaN/Infinity、未知字段和错类型；布尔值不能代替整数 |
| 时间 | RFC 3339 UTC；耗时为毫秒，资源单位明确使用 bytes/MiB；不得把时钟时间差当 CPU 时间 |
| 标识 | 服务端生成不透明 ID；协议修订递增；候选和工件不可变；ID 不是文件路径 |
| 摘要 | `ArtifactRef.sha256` 指实际工件字节，`hash_scheme=sha256-bytes/1`；JSON 语义摘要另记算法版本。保留现有 `canonical_sha256`，不能冒称 RFC 8785 |
| 并发更新 | 修改草案/确认使用 `expected_revision` 和精确摘要，存储在事务中比较并交换；过期返回 409 |
| 幂等 | 有副作用的 POST 必须有 `Idempotency-Key`；作用域为操作者、方法、路径、请求体摘要。相同键同体返回原结果，同键异体 409；并发重放只创建一次，服务重启后仍有效 |
| 请求与追踪 | 服务端生成 `request_id`，各任务有 `task_id`；日志/事件包含二者；客户端不能指定执行回执身份 |
| 大小 | JSON 请求最大 5 MiB、输入说明最大 100,000 字符；嵌套深度最多 64；超出 413。正文日志不自动公开 |
| 错误 | 统一 `Error` 信封；字段路径用 JSON Pointer；支持多个独立诊断，坏节点不能掩盖无关问题 |
| 版本 | 公共信封 `schema_version=workbench/1.0`；内部需求/计划沿用自己的版本。破坏性变化提升 API 主版本，附加语义字段先改合同再实现 |
| 认证 | 新接口必须经过服务端身份验证与来源检查；浏览器不得拿到工具回调、签名或模型凭据。当前本地鉴权与新接口要求差异见第 14 节 |

工件只通过服务端受控 `artifact_id` 读取。上传的 bytes 不会因有合法摘要而成为受信证据。禁止客户端路径、任意 URL 下载、shell 命令或调用方指定二进制。工具、模型、索引通过服务端预登记的 profile 引用。

## 5. 共享对象与字段含义

完整机器字段见配套 OpenAPI；以下约束是 JSON Schema 以外的业务不变量，同样必须实现。

| 对象 | 必需内容 | 生产者 → 消费者 | 关键不变量 |
| --- | --- | --- | --- |
| `ArtifactRef` | `artifact_id, sha256, bytes, media_type, artifact_kind` | P6 → 全体 | 摘要从实际 bytes 重算；无路径；有属主/任务访问控制 |
| `Protocol` | `protocol_id, revision, title, language, task_mode, source, requirement, confirmation_id` | P2/P6 → P1/P3 | `task_mode=model_existing/synthesize_new`；`requirement` 和 `confirmation_id` 可为空；修订变化不得沿用确认 |
| `Review` | `review_id, protocol_id, revision, requirement_sha256, status, diagnostics, support_profile` | P2 → P1/P6 | `ready_for_confirmation` 不等于已确认；无法表达的语义阻断 |
| `Confirmation` | `confirmation_id, protocol_id, revision, source_sha256, requirement_sha256, review_id, confirmed_at` | P6 → 全体 | 由明确用户操作及 host 记录形成；客户端不能自造确认对象 |
| `GenerationProduct` | `requirement_ref, plan_ref, rag_ref, generated_code_ref, provenance_ref` | P3 → P4/P6 | 至少 plan 或 code 非空；后端能力决定必需组合；记录真实模型输出与编译器产物各自来源 |
| `Candidate` | `candidate_id, workflow_id, parent_candidate_id, binding, artifacts` | P4/P6 → P5/P1 | 一个候选一套不可变输入/目标；修复产生新 ID；既有候选不原地修改 |
| `CandidateBinding` | source、requirement、plan、IR、model、properties、support_profile、checker、semantics、backend 的摘要/版本 | P6 重算 → P4/P5 | 完整依赖核验；无法表示为标准 IR 的后端不能伪造该槽位，明确为空并阻断相关证据 |
| `Diagnostic` | `code, severity, layer, path, message, evidence_refs` | 各检查者 → P1/P6 | 不输出内部绑定令牌作为协议事实；message 可中文，code 稳定可机器识别 |
| `CheckReport` | `candidate_id, binding_sha256, checker_identity, status, diagnostics, evidence_refs` | P4 → P5/P6 | `passed` 只代表指定检查通过；`unsupported` 与 `tool_error` 分开 |
| `PropertyResult` | `property_id, formula_sha256, trace_quantifier, outcome, evidence_refs` | P5 → P1/P6 | 必须覆盖冻结目标全集；不能跳过失败目标。存在性与全称性质分开 |
| `ToolResult` | `run_id, candidate_id, binding_sha256, tool_identity, execution_state, exit_code, property_results, metrics, log_refs` | P5 → P6 | 退出 0 不产生 `verified`；缺失输出视为工具错误，不能推断成功 |
| `EvidenceRecord` | `evidence_id, kind, subject_binding_sha256, dependency_refs, producer_identity, qualification, artifact` | P5/P6 → 裁决器 | 资格由 host 核验；测试替身、回放和真实证明严格区分 |
| `RepairProposal` | `base_candidate_id, frozen_requirement_sha256, template_id, patch_ref, rationale_ref, affected_refs` | P3 → P4 | 实际差异必须再算；提案自报 affected_refs 不能决定安全复用 |
| `AcceptanceDecision` | `candidate_id, binding_sha256, status, blockers, evidence_refs` | 现有严格裁决适配 → P1/P6 | 只读；任何请求都不能传入或覆盖最终判定 |
| `Workflow` | 执行状态、阶段、分析结果、严格接受、预算消耗、候选、诊断、事件游标及 `resume_checkpoint_ref` | P6 → P1 | 多种事实分别展示，不能压缩成一个 success；检查点为空时不可恢复 |

### 内部领域格式复用

本轮核对到的当前实现版本包括：`requirement-semantic-plan/3.0`、`requirement-environment/1.0`、`semantic-action-plan/1.0`、`typed-action-ir/1.0`、`sylph-tr.review-diagnostics/19.0` 和 `sylph-tr.candidate-evidence-manifest/1.1`。实现时以实际 schema 常量为准，完整前缀见现有模块。本文的信封不替代这些格式。

需求、计划和 IR 通过 `ArtifactRef` 交换其完整原始 JSON；接收端必须调用对应版本的正式解码/校验入口，不是只看摘要。不能创建一个丢弃状态、密钥或目标字段的“简化统一 IR”。SAPIC+ 需要新映射时，P4 发布显式能力表，P2/P5 共同确认缺失语义如何阻断。

历史原文摘要存在不同算法：需求环境 `provenance.natural_language_sha256` 使用 `canonical_sha256(source_text.strip())`；文档合同 `source.sha256` 使用原文 UTF-8 的 `text_sha256`。适配器必须分别重算并记录字段出处，不能将两者直接比较或替换。新 `source_sha256` 明确指原文工件字节；`binding_sha256` 使用单独标注的 `sylph-json-sha256/1`，输入为完整绑定对象。

`task_mode=model_existing` 允许忠实建模后发现原协议攻击；`synthesize_new` 也不能自动修改用户冻结的需求。两种模式都保留安全裁决与忠实建模裁决的区分。

## 6. 进程内接口：六人真正交付的服务边界

以下是拟新增端口名称，不是声称仓库已有同名函数。实现在 P6 组合层注册，端口 DTO 由公共合同生成/维护，领域代码不反向依赖 HTTP。

```python
class RequirementPort:
    def extract(self, source_ref, provider_profile_id, ctx) -> DraftProduct: ...
    def review(self, source_ref, requirement_ref, support_profile, ctx) -> Review: ...

class GenerationPort:
    def generate(self, confirmed_snapshot, rag_policy, provider_profile_id,
                 backend_profile, ctx) -> GenerationProduct: ...
    def propose_repair(self, candidate, check_reports, tool_results,
                       allowed_templates, ctx) -> RepairProposal: ...

class ModelPort:
    def compile_or_import(self, confirmed_snapshot, product,
                          backend_profile, ctx) -> CandidateDraft: ...
    def check(self, source_artifacts, actual_target_artifacts,
              support_profile, ctx) -> CheckReport: ...
    def validate_repair(self, before, proposed_after, frozen_contract,
                        template_id, ctx) -> CheckReport: ...

class VerificationPort:
    def verify(self, candidate, frozen_properties, tool_profile_id,
               ctx) -> ToolResult: ...
    def decide(self, candidate, host_evidence_context, ctx) -> AcceptanceDecision: ...

class FidelityPort:
    def request_review(self, candidate, evidence_bundle, ctx) -> ReviewRequest: ...
    def ingest_signed_review(self, review_ref, trusted_transport, ctx) -> ReviewReceipt: ...

class ArtifactStore:
    def put_bytes(self, content, media_type, artifact_kind, owner) -> ArtifactRef: ...
    def read_verified(self, ref, owner) -> bytes: ...
```

`DraftProduct` 是需求工件与提取来源记录；`CandidateDraft` 是 P4 提交给 P6 的待绑定产物，不能含信任资格；落盘重算后才形成 `Candidate`。这些类型不直接作为公共 HTTP 输入。

`ctx` 由 P6 创建，包含 `request_id/task_id/workflow_id`、绝对截止时间、取消令牌、资源租约、持久预算账本、工件库和事件接收器。子调用只借用资源，不能扩增预算、重置截止时间或新建自己的后台任务。P3/P5 在外部调用前记账并检查取消；失败/重试也计调用数。真正用量缺失时记 `null` 和原因，不能写 0 或估算冒充提供方精确 token。

P4 的 `check` 必须从冻结源和实际目标两侧独立读取；不能调用 `compile_or_import` 得到答案。P5 的 `decide` 调用现有严格入口，host 证据上下文来自受信存储，不能取浏览器传来的对象。

`FidelityPort` 由 P5 定义资格、P6 连接受信审核者。canonical 适配器保存新旧 workflow/task ID 的一一映射，复用现有 `POST /api/generation-workflows/{legacy_id}/semantic-fidelity` 的签名、候选、Property AST、proof report 及原回执检查；映射由 host 创建，不能由上传者提供。SAPIC+ 尚无适用审核/接受映射时明确阻断。审核者通过既有受信流程提交，前端不能调用一个新 `passed=true` 接口。未配置审核者时 stage 为 `awaiting_fidelity`、严格裁决 blocked；有效审核到达后在同一候选上 CAS 更新证据并重算裁决，不重启终态执行或增加模型调用。用户确认记录始终不能代替该审核。

## 7. HTTP 接口目录

本节全部为 **PROPOSED_V1**。请求及响应字段以 OpenAPI 为准；所有错误均使用 `Error`。异步响应 202 只表示任务已登记，不代表模型已调用或工具已启动。

| 方法与路径（相对新前缀） | 请求 / 返回 | 负责人及行为 |
| --- | --- | --- |
| `GET /capabilities` | 返回 schema、profile、后端及资源就绪状态 | P6 聚合 P2–P5 的真实配置；配置就绪与模型已加载分别报告 |
| `POST /artifacts` | `ArtifactUpload` → 201 `ArtifactRef` | P6 保存受限 UTF-8 文本；上传数据默认不受信 |
| `GET /artifacts/{artifact_id}` | 返回经过授权和摘要校验的原始 bytes | P6；不得接受路径；日志/私有输入与可公开资料分区授权 |
| `POST /protocols` | `CreateProtocol` → 201 `Protocol` | P2/P6；保存英文原文，新协议 revision=1，未确认 |
| `GET /protocols/{protocol_id}` | 返回 `Protocol` | P6 返回当前修订；历史修订通过工件保留 |
| `POST /protocols/{protocol_id}/extractions` | `ExtractionRequest` → 202 `TaskRef` | P2/P3；模型调用需预算及 host 授权；结束只得到草案 |
| `POST /protocols/{protocol_id}/revisions` | `RevisionRequest` → 201 `Protocol` | P2/P6；完整替换草案工件，CAS 检查；不会覆盖旧确认 |
| `GET /protocols/{protocol_id}/review` | 返回当前 `Review` | P2；未审核完成返回 pending，不能由 GET 触发模型调用 |
| `POST /protocols/{protocol_id}/confirmations` | `ConfirmRequest` → 201 `Confirmation` | P2/P6；核对 revision、review 和源/需求摘要，必须明确用户确认 |
| `POST /workflows` | `CreateWorkflow` → 202 `Workflow` | P6；引用合法确认、固定后端/提供器、RAG 和预算；未确认 409，超支持范围 422 |
| `GET /workflows/{workflow_id}` | 返回 `Workflow` | P6；含当前候选、分析结果、严格裁决，禁止客户端重算成功 |
| `GET /workflows/{workflow_id}/events?after_seq=N` | `EventPage` | P6；单调递增 seq；每页最多 100，按游标轮询；首版不要求 SSE |
| `POST /workflows/{workflow_id}/cancel` | `CancelRequest` → 202/200 `Workflow` | P6 广播取消，等工具回收后才进入 cancelled；终态重复取消返回当前状态 |
| `POST /workflows/{workflow_id}/resume` | `ResumeRequest` → 202 `Workflow` | P6；只允许 paused/interrupted，核对快照/工具/剩余预算；不能复活已取消任务 |
| `GET /tasks/{task_id}` | `Task` | P6；查询解译等短任务；工作流任务也可使用 |
| `POST /tasks/{task_id}/cancel` | `CancelRequest` → 202/200 `Task` | P6；与工作流取消共用控制器，不能只断开 HTTP |
| `GET /candidates/{candidate_id}` | `Candidate` | P4/P6；取实际产物与完整身份 |
| `GET /candidates/{candidate_id}/evidence` | `EvidenceBundle` | P5/P6；返回证据种类、适用性、逐性质结果和只读裁决 |
| `POST /candidates/{candidate_id}/repairs` | `RepairRequest` → 202 `TaskRef` | P3/P4/P6；创建子工作流，冻结原需求，共享原预算账本的剩余额度，完成后产生子候选 |
| `GET /workflows/{workflow_id}/report` | `ExportReport` | P6；当前快照的脱敏报告和允许下载的工件列表；不触发重新验证 |

轮询间隔建议活动阶段 1 秒、排队/暂停 3 秒；页面隐藏后降低频率；服务端可返回 `Retry-After`。客户端按 `revision/seq` 丢弃旧响应。若游标早于保留窗口，返回 410 和 `EVENT_CURSOR_EXPIRED`，客户端重新 GET 工作流而非拼接不完整历史。

提取开始保存 expected_revision。创建协议或提交修订后执行无外部调用的纯审核；不能同步完成时由 host 登记 review 任务并返回 pending。提取产物发布时再次 CAS；原文、修订或确认已变则只保存 `STALE_PROPOSAL` 工件，不覆盖当前草案，需用户显式采用为新修订。GET review 只读当前已计算结果。

首版 `revisions` 只修改结构化需求；原始英文文档在 protocol 内不可变，改原文须创建新 protocol，保留旧记录。`Protocol.revision` 是需求修订号；`Workflow.revision` 是任务公开状态/证据投影的资源版本，两者不能互换。可恢复工作流返回 host 生成的 `resume_checkpoint_ref`；前端将该工件的 sha256 与刚读取的 Workflow.revision 提交给 resume。检查点绑定候选、工具、配置及剩余账本；字段为空、身份改变或版本过期均拒绝恢复。

### 状态码与稳定错误码

| HTTP | 示例 `code` | 使用场景 |
| --- | --- | --- |
| 400 | `MALFORMED_JSON`、`DUPLICATE_JSON_KEY` | 字节/JSON 本身非法 |
| 401 / 403 | `AUTH_REQUIRED`、`ACCESS_DENIED` | 身份缺失、跨属主工件、非受信回调 |
| 404 | `NOT_FOUND` | 不存在或无权枚举的资源 |
| 409 | `REVISION_CONFLICT`、`IDEMPOTENCY_CONFLICT`、`CONFIRMATION_STALE`、`EVIDENCE_STALE`、`INVALID_TRANSITION` | 可识别的状态/身份冲突 |
| 410 | `EVENT_CURSOR_EXPIRED` | 需要重新获取快照 |
| 413 | `PAYLOAD_TOO_LARGE` | 大小或嵌套限制超出 |
| 422 | `SCHEMA_INVALID`、`UNSUPPORTED_SEMANTICS`、`CLARIFICATION_REQUIRED`、`REPAIR_OUT_OF_SCOPE` | 输入或语义合同不满足 |
| 429 | `QUEUE_FULL`、`BUDGET_EXHAUSTED` | 不入队/不启动新调用；记录已消耗预算 |
| 503 | `PROVIDER_NOT_READY`、`TOOL_NOT_READY`、`TRUSTED_CATALOG_NOT_READY` | 必要环境缺失，不自动下载或换模型 |
| 500 | `INTERNAL_ERROR` | 未预期内部错误；返回脱敏追踪 ID，详情留受控日志 |

异步阶段的工具超时在任务对象内表示 `timed_out`，不把已返回 202 的请求改写成 HTTP 504。请求处理超时、执行超时和协议反例分别记录。

## 8. 任务状态与结果显示

### 执行轴：仅 P6 写入

```text
queued → running → completed
            ├──→ blocked
            ├──→ failed
            ├──→ timed_out
            └──→ interrupted
queued/running → cancelling → cancelled
pausing/paused/interrupted → cancelling → cancelled
running → pausing → paused → queued（恢复）
interrupted → queued（身份与剩余预算复核后恢复）
```

首版 HTTP 不提供通用暂停按钮；只有工具适配器明确支持安全检查点时才会出现 pausing/paused，沿现有证明控制入口适配。`completed/blocked/failed/timed_out/cancelled` 为该次执行终态；重试创建新任务/工作流并记录父 ID，不能清空旧账本。resume 复用原预算，只恢复明确可恢复的检查点；不能重新发起状态未知的付费调用。

修复只接受 completed/blocked 父工作流的当前候选，并创建独立 child workflow，保存 `parent_workflow_id` 和 `parent_candidate_id`；原工作流的候选与执行终态保持不变。子工作流共享 `budget_owner_id`，并受 RepairRequest 子限额约束，不能补满预算。取消仅作用于指定工作流及其活动任务；从已取消工作流不能 repair/resume。若另开新工作流，需要重新检查有效确认、host 执行授权和新预算，不自动发起。终态重复 cancel 返回原终态，不伪造 cancelled。

分析结果独立为 `not_run / pending / verified / falsified / unknown / mixed`。`verified` 仅表示该目标模型中冻结的全部执行性与安全目标经有效真实工具证据满足，不自动给源需求安全结论。`mixed` 保留全部逐性质结果；不能吞掉超时。反例是正常分析结果，可有 `execution_state=completed`，但严格接受不能是 accepted。

聚合顺序固定：无调用为 not_run；尚在验证为 pending；终态中存在有效 falsified 为 falsified；全部冻结目标有效 verified 才为 verified；其余只含未决/未执行为 unknown，已证与未决混合为 mixed。`attack_found` 只由安全目标的真实反例产生，执行性目标被否定不等于发现攻击。截断或缺失目标不得从分母移除。

严格裁决为 `not_evaluated / blocked / accepted / rejected / needs_revalidation`。前端显示组合示例：

| 执行 | 分析 | 严格裁决 | 应显示 |
| --- | --- | --- | --- |
| completed | verified | blocked | 目标验证完成；源语义/保真等义务未闭合 |
| completed | falsified | rejected | 分析完成，发现冻结安全目标的反例 |
| completed | not_run | blocked | 仅完成编译/结构检查，尚未做真实验证 |
| timed_out | unknown | blocked | 工具超时，结论未定 |
| cancelled | pending | blocked | 已取消并回收，已有证据保留但不能继续接受 |
| completed | verified | accepted | 当前候选经现有独立严格入口接受；展示证据与适用范围 |

存在性目标 `exists-trace` 的 `verified` 代表找到执行见证；全称目标 `all-traces` 的 `falsified` 代表反例。没有执行见证时，不能仅依赖全称目标通过宣布安全。新接口以 `modeling_verdict.status` 表达忠实建模裁决，其中 accepted/accepted_with_attack 由 host 从旧 `modeling_accepted` 等权威结果适配；`analysis_complete`、`attack_found` 放在同一只读对象。前端不能自行用布尔组合推导资格，旧接口字段保持不变。

事件类型固定为 `task_state_changed / stage_changed / diagnostic_added / artifact_added / budget_updated / candidate_created / evidence_updated`；事件只提供 UI 进度，不授予证据资格。事件重复传输按 seq 去重；客户端重连以快照为准。

## 9. RAG、提供器和工具适配

### P3 的检索与模型合同

`rag_policy` 明确 `mode=off/bm25/hybrid`、`catalog_profile_id`、`context_token_budget`、`max_chunks_per_model`、`model_first_enabled`。新接口中字段显式传入，不靠隐式默认触发模型加载。上下文预算 0–65,536、每模型块数 1–32；off 时预算必须为 0。这些是新接口上限，不声称等同当前旧 API 的全部边界。

BM25 模式禁止初始化或调用向量/神经通道；查询扩展遵守相同策略；图扩展后再次应用预算与每模型限制。缺受信目录时只能显式使用 `atomic_only` 配置并报告该范围，不自动加载旧库。每个引用记录来源 URL/原路径的脱敏标识、revision、内容摘要、范围、开发/训练暴露和许可状态。检索结果不能包含当前目标答案、oracle 或隐藏标签。

模型 profile 固定提供器、模型/Adapter/tokenizer 身份、模板版本、解码参数和预算。变更后产生新身份。调用记录保存实际 prompt、实际引用、原始输出、是否截断及用量；`actual` 与 `estimated` token 分开。生成结果是候选，不是已验证标签。原始模型输出必须保留，不能替换为编译器答案后统计生成成功。

### P4/P5 的工具合同

| 后端 profile | P3 必须交付 | P4 产物/边界 |
| --- | --- | --- |
| `canonical` | 合法动作计划；`generated_code_ref=null` | 主机确定性编译；不得称为模型直接生成 Tamarin |
| `sapic_experimental` | 原始 SAPIC+ 代码、完整需求/来源；动作计划若有则保留 | 保存原始代码和实际编译目标；缺源合同映射仍可在显式 analysis_only 模式下分析，但不能跳过门控进入严格链 |
| 原始 Tamarin/LoRA 完整代码导入 | 首版新接口未提供此 profile | 返回 unsupported；现有旧接口仍保留，后续增加独立导入 profile 后再对接 |

所有模式都必须有 requirement_ref、rag_ref（off 时也有空上下文记录）及 provenance_ref；无 plan 且无 code 必须拒绝。`analysis_only` 的未满足检查如实记录，只有输入结构、资源及实际模型安全执行门控通过才允许运行工具；不能将其结果转进严格证据链。

每个后端 profile 发布输入格式、输出格式、支持的密码/状态/威胁/目标集合、编译器版本与检查器版本。SAPIC+ 不是 canonical IR 的透明别名；对应证据未完成时明确 `strict_eligible=false` 并列出原因。

P5 只调用服务端登记二进制与参数模板。`--parse-only` 只记录解析，不产生性质结果。真实验证记录实际二进制摘要、版本、命令参数、工作目录身份、输入/输出摘要、时间与资源限制、逐性质结果和原始日志。用户模型不允许任意 include 路径或执行自定义脚本。

工具适配器不得把 `unknown/timeout/cancelled/tool_error` 转为 verified；离线替身固定 `qualification=test_double`，回放固定 `qualification=historical_replay`。两者可以满足界面/契约测试，不能进入真实证明资格。

## 10. 候选绑定、证据失效和修复

候选绑定由 P6 从实际工件重算，至少涵盖：原文、冻结需求、确认记录、动作计划、IR、完整目标模型、全部性质、支持范围、后端/语义/检查器身份。工具和证明运行另外绑定其实际二进制及运行配置。每次判定从存储重新读取和核对，不能信任前端传来的 digest。

| 变化 | 必须失效/重做 |
| --- | --- |
| 原文、需求或用户决策变化 | 确认、计划、编译、全部源/目标检查、证明与保真、最终裁决 |
| 计划或 IR 变化 | 子候选、目标编译及全部相关检查/证明/保真/裁决；原确认仍只能用于同一需求 |
| 目标模型、公式或 restriction 变化 | 新候选；完整源/目标检查、执行性、安全性质及保真；不能只重算哈希 |
| 检查器/语义/官方参照/工具变化 | 依赖该身份的证据重验；是否允许缓存必须有单独规则 |
| RAG 或模型配置变化 | 新生成调用与来源记录；若产物完全相同也不能继承未经核验的调用/实验身份 |

首版沿用 `complete_revalidation_required`；不承诺已经支持安全的局部证明复用。历史证据留档，不篡改其结果；当前适用性另记 stale。凭完整依赖可排除重复调用的优化留到有独立规则之后。

修复步骤：P3 提案 → P4 根据实际 before/after 重算差异 → 核对模板允许范围和冻结需求 → 创建子候选 → 全部必要重验。提案只能恢复已声明行为，不得新增密钥假设、限制攻击者、删除消息、事件或目标。现有模板是否适用于 SAPIC+ 必须重新核验，不直接跨后端复用。

需要改变协议设计时返回 `REPAIR_OUT_OF_SCOPE`，转入新的需求修订和用户确认。不能将“让证明更容易”的修改包装成需求保持修复。调用方提交的 affected_refs 只作为提示，不可作为证据复用依据。

## 11. 调度、取消、恢复和隐私

P6 单独拥有任务记录、取消令牌和进程树。P3/P5 申请 `model`、`proof` 等资源租约；初始每类最大并发 1，总并发受 CPU/内存预算限制。两类队列可以独立推进，但仅在存储、工作目录和进程回收测试通过后启用并行，不靠增加 worker 数量宣布支持并发。

取消顺序：持久标记 cancelling → 阻止新阶段/重试 → 通知提供器与工具 → 宽限期内等待 → 必要时终止自有进程树 → 收集日志/清理租约 → 写 cancelled。即使 HTTP 已断开仍完成回收。迟到结果只存隔离日志，不能把 cancelled 改回 completed。超时使用同一回收路径。

进程崩溃后 running/queued 等未完成任务标为 interrupted。恢复前核对候选、配置、工具与预算，不得重新签发证明或重新给整笔预算。结果写入使用 CAS；队列投递允许重试，实际工具调用必须有持久 reservation/run_id，未能确认是否已执行的调用不得盲目再次收费或计算成功。

每任务独立工作目录；只清理自己拥有的临时目录。日志、完整 prompt 和私有协议默认非公开；报告导出使用字段白名单，移除凭据、私人路径和隐藏评测资料。签名密钥、Console token、provider token 不进响应、prompt、RAG 或压缩包。

## 12. 联调样例与契约验收

配套 JSON 样例是**合成的接口样例**，不包含真实协议证明。占位摘要只能用于 UI/Schema 测试，不得上传后授予证据资格。

推荐最短调用序列：

1. P1 调用 capabilities；缺模型/证明工具仍可导入固定草案开展离线 UI 联调。
2. 创建 protocol，调用 extraction 或上传现有需求工件，再提交 revision。
3. P2 产出 Review；P1 展示歧义和具体字段，用户修改后重新审核。
4. 用户确认当前 source/requirement/review/revision，P6 生成 Confirmation。
5. 创建 workflow；P3 返回计划/原始候选和 RAG 引用，P4 生成不可变 Candidate。
6. P4 检查通过后 P5 分阶段产生真实或明确标注的替身证据。
7. P6 调用现有裁决适配；P1 分别显示执行、分析和严格接受。
8. 展示反例或结构错误时触发受限修复；新候选完整重验；最后导出脱敏报告。

### 最低合同用例

| ID | 输入/操作 | 必须断言 | 负责人 |
| --- | --- | --- | --- |
| C01 | 完整 SignedChallenge 固定草案 | 通过范围内结构流程；未确认不能创建生成工作流 | P2/P6 |
| C02 | 密钥来源/泄露范围歧义 | clarification_required，前端能定位字段，模型不能代确认 | P1/P2 |
| C03 | 旧 revision 确认、已确认后编辑 | 409；新修订不沿用旧确认 | P2/P6 |
| C04 | 重复 POST、同 key 异体、并发重放 | 单任务/单调用；异体409；重启后仍幂等 | P6 |
| C05 | BM25 + 禁止调用向量的替身 | 无向量/神经初始化，最终图扩展结果遵守预算 | P3 |
| C06 | 错角色/公钥/消息绑定、线性改持久 | 源/实际目标检查拒绝；不是 Tamarin 攻击结论 | P4 |
| C07 | timeout/unknown/取消/进程异常 | 独立错误类型，不能写 accepted，资源回收 | P5/P6 |
| C08 | all-traces 通过但执行性无结果 | 不能判 verified/accepted | P5 |
| C09 | 安全目标被真实反例推翻 | 分析可完成；attack_found=true；严格接受不通过 | P5/P1 |
| C10 | 修改模型并重算摘要、跨候选证据 | EVIDENCE_STALE 或检查拒绝；不可借旧 proof 通过 | P4/P5/P6 |
| C11 | 删除目标/增加 restriction 的修复 | REPAIR_OUT_OF_SCOPE，原候选不变 | P3/P4 |
| C12 | 允许模板内修复 | 新候选/父子关系、原需求摘要不变、必要证据完整重验 | P4/P5 |
| C13 | 取消后迟到成功结果、恢复时工具身份变化 | 不覆盖取消；恢复拒绝或 needs_revalidation | P5/P6 |
| C14 | 测试替身/历史回放报告 | UI 明示；严格接受保持 blocked | 全体 |
| C15 | 无权工件/路径穿越/凭据导出 | 拒绝访问；导出包无秘密或隐藏评测内容 | P1/P6 |
| C16 | SAPIC+ 产物通过工具但缺源合同对应 | 展示实际模型结果，保留 unsupported/研究 blocker | P4/P5 |

每人交付正例、最小错误变体、异常/取消用例；断言应到达该层，不以更早 schema 失败冒充覆盖。至少一组从前端代理/HTTP 到真实 compiler、独立检查、裁决投影，工具替身仅用于工程链。真实 Lean/Tamarin 与真实模型实验另列计划、预算、环境和授权，不能用替身数量替代。

## 13. 里程碑与合并标准

| 阶段 | 六人共同达到的状态 | 合并/演示条件 |
| --- | --- | --- |
| M0 合同冻结 | 同一 OpenAPI、对象版本、样例和错误码 | 六人可独立起替身；共享 schema 无分叉；选定 profile 与外部许可 |
| M1 离线纵切 | 创建需求→确认→固定计划→真实 canonical 编译/独立检查→替身工具→阻断报告 | 一条 HTTP 链跑通，替身不获资格；取消/过期确认/导出测试通过 |
| M2 真实工具 | 相同候选取得资源受控的真实工具逐性质结果 | 非空执行与安全结果分别绑定；保持未完成的语义/保真 blocker |
| M3 提供器与实验后端 | 一种真实模型提供器；SAPIC+ 按能力表可选 | 记录完整输入/输出和费用；不同后端/模型不混算结果；比较原始候选 |
| M4 受限修复与演示 | 正例、反例、阻断例均可解释，修复前后可复核 | 新候选重验；无 silent fallback；10 分钟演示含失败和取消恢复 |

这些是依赖门槛，不是未经估算的工期承诺。应先完成 M1，再投入大规模推理或多后端。六人首次联调前锁定 M0；P6 每次集成记录源码身份、合同版本、失败用例和尚未完成项。

PR 交付至少含：实现端口、示例请求/响应、状态转换、适用范围、定向测试、兼容影响、数据/代码来源。公共领域、身份、编译或验收改动运行正式 `core/api/search`；形式证明变更追加实际 Lean 编译和公理审计；前端变更执行仓库类型/lint/测试/真实构建命令。本文只交付设计与格式核验，不宣称已完成这些运行回归。

## 14. 与当前实现的兼容映射

本表来自 2026-11-03 工作副本，HEAD `311a60cabcee12de9cde1d55c8c3cdd07d4550f5`，当时存在大量未提交修改。它不是该 HEAD 干净检出的能力声明；实现前重新核验来源摘要。

| 已有入口/文件 | 新接口如何适配 | 不可误认为已存在 |
| --- | --- | --- |
| `POST /api/requirement-clarifications`、GET `/{id}`、POST `/{id}/resolve`、`/cancel` | P2/P6 包装为协议、解译、审核与确认资源；保留原 provenance/binding 校验 | 通用 Protocol revision、Idempotency-Key 协议尚未因此实现 |
| `POST /api/generation-workflows`、GET `/{id}`、GET `/{id}/model` | P6 映射工作流及模型下载；新客户端必须显式 `workflow_kind=semantic_action` | 省略 kind 当前可能走旧 `typed_dsl`；不能将历史 `semantic_v3` 当新主链 |
| POST `/{id}/cancel /retry /pause /resume /semantic-fidelity` | 复用取消/恢复/受信审核处理器；新 DTO 明确不同状态与资格 | retry 是新工作流；并非取消后原任务重启；semantic-fidelity 非 passed 上传口 |
| `POST /api/rag/retrieve` | P3 适配明确通道和预算；保留默认兼容行为 | 新接口的 profile/范围对象尚需实现 |
| `GET /api/health`、`/api/runtime-identity` | P6 聚合新 capabilities | 配置存在不等于实际模型已加载或完整工具可用 |
| `runtime/api/security.py` | 现有单 Console token + callback 专用 token；非 loopback 需配置 token | 本地无 token 时的允许规则不等于多人 RBAC；新前缀鉴权需显式实现 |
| `apps/benchmark-web/app/lib/api.ts`、`app/api/sylph/[...path]/route.ts` | P1/P6 在唯一客户端与代理加新路由；代理白名单加入幂等头及必要响应头 | 当前代理仅 GET/POST，已透传 Retry-After；新 Idempotency-Key 及其他新增头须显式适配，本版 CAS 使用正文 revision 而非 ETag |
| `runtime/workflow/task_runtime.py`、`runtime/storage/runtime_workflow_store.py` | 复用执行器、CAS、取消迟到结果保护 | 当前不是分布式持久任务队列或已验证高并发服务 |
| `domain/candidate_evidence.py` | 复用完整依赖清单，增适配字段须提升版本 | manifest 的 `proof_authority=none`；不支持凭清单直接授予证明 |
| `acceptance/strict_verdict.py` | 唯一最终接受计算，经 host 上下文调用 | workflow completed、graph closure、tool exited 0 都不等于 strict accepted |

旧接口不改含义；新接口在 adapter 中转换。未知旧状态映射成明确 `blocked`/`INTERNAL_STATE_UNMAPPED`，保留原值供诊断，不能默认成功。前端确认目前使用 draft 摘要和 patch 绑定，新 revision 层必须保留这些检查，不能替换为单个 confirmed 布尔值。

## 15. 文档合同的复核方式

配套 OpenAPI 为设计版本，schema 验证不能发现所有语义错误；实际生产准入仍由原正式校验器负责。合同核验脚本检查内部引用、operationId、样例与 JSON Schema、错误变体、本文接口列表和本地文件链接。

```powershell
# 从 D:\sylph-tr 运行；只核验文档，不调用模型或证明工具
.\.venv\Scripts\python.exe artifacts/interface-design-20261103-194906/validate_contract.py
```

变更本文、OpenAPI、样例须一起评审。构建前端 mock 时只消费样例，不向生产证据回调提交测试对象。

## 16. 首版明确不承诺的能力

通用自然语言语义正确性、任意协议自动修复、任意密码理论支持、全后端编译保持证明、搜索完备性、无界官方 Tamarin 安全、LoRA 泛化效果、零误报/漏报均不能由集成自动获得。已有形式定理只在其真实前提、输入和候选下复用。

尤其保留 `typed_signature_key_identity.concrete_refinement_unproved` 及所有适用的官方语义、真实目标验证、独立保真和用户确认义务。可以交付有价值的建模、检查、反例解释和实验报告工具；严格接受继续由证据决定。

## 17. 依据与后续维护

本地合同依据：[当前合同](current-contracts-zh.md)、[仓库布局](repository-layout-zh.md)、[研究声明](../research/claims.md)、[复现指南](../../REPRODUCING.md)。其中诊断版本以当前源码 `/19.0` 为准，旧文档中的 `/18.0` 不能覆盖实现。

外部组件依据沿用本地 [来源审计记录](../../artifacts/novelty-audit-20261103-185155/github-source-manifest.json)：[TamarinAgent](https://github.com/laplace1002/TamarinAgent) 固定 `2b0ea60a43261a3a131c16ccbdabaf1901d35ba9`；[AutoSM](https://github.com/zerrymore/AutoSM) 固定 `c0fd24320cbadea32e97012436395921a67f0516`；[Tamgram](https://github.com/tamgram/tamgram) 固定 `10f572d87b08b319a17da8affec2dad992e04998`；[SAPIC+ 官方入口](https://sapic-plus.github.io/)。本轮未下载或移植这些代码。

P6 维护接口版本和兼容矩阵；各字段所属负责人维护领域含义。每次发布同时给出能力表、未完成项和可执行复现命令，不能仅发布一份全绿界面。

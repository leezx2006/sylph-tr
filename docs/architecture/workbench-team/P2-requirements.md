# P2：英文需求、澄清与冻结合同

状态：**待执行任务书**；对应 `workbench-interface/0.1.0`；本文件没有实现或上线新接口。

工作目录：`D:\sylph-tr`。先阅读 [团队入口](README.md)、[公共接口文档](../six-person-workbench-interface-v1.md)、[OpenAPI](../contracts/workbench-v1.openapi.json) 和 [合成样例](../contracts/workbench-v1.examples.json)。使用同一公共合同；新字段或兼容问题交 P6 集成。

## 1. 交付目标

将英文原文和已有完整结构化需求接入可审核、可澄清、可冻结的需求服务。明确哪些结论来自原文、用户选择、模型提案或 host 校验，让 P3 获得真实确认且受支持的输入，而不是自行补齐假设。先完成不调用模型的 M0/M1 流程。

## 2. 负责文件与边界

以下是现有入口，先核实实际问题再最小修改；无需为了分工重写正常功能：

| 文件（相对仓库根目录） | 本人职责 |
| --- | --- |
| `src/sylph_tr/requirements/structured_requirement_review.py` | `build_review/analyze/resolve_review`、完整结构审核和确认前置条件 |
| `src/sylph_tr/requirements/requirement_semantic_plan.py` | 正式需求 schema、严格解码与需求展开 |
| `src/sylph_tr/requirements/semantic_action_environment.py` | 环境导入/校验及来源绑定，不丢弃协议语义 |
| `src/sylph_tr/requirements/protocol_document_contract.py` | 原始文档合同、来源证据及既有协议准入 |
| `src/sylph_tr/requirements/review_diagnostics.py` | 稳定诊断代码、层次、严重度和定位 |
| `src/sylph_tr/requirements/review_partial_checks.py`、`review_schema_projection.py` | 无效节点隔离和独立诊断收集 |
| `src/sylph_tr/requirements/review_source_evidence.py`、`review_source_gaps.py` | 原文依据、未知项和来源缺口 |
| `src/sylph_tr/requirements/review_support_boundaries.py` | 与 P4/P5 联合维护支持范围 |
| `src/sylph_tr/requirements/threat_model.py`、`threat_text_analysis.py` | 否定/条件/范围与可执行攻击者的一致性 |
| `tests/unit/test_structured_requirement_review.py`、`test_threat_text_scope.py` | 现有定向基线及相邻新增回归 |
| `tests/integration/test_structured_requirement_review_runtime.py` | 通过现有运行时的需求联调回归 |

requirements 目录中的其他文件仍按明确任务协商所有权，不能整体搬迁。新 RequirementPort 适配文件由 P2/P6 先约定落点；HTTP、持久化事务、ID、鉴权与预算由 P6 持有。

不负责动作计划生成、RAG、目标编译、证明器、完整形式化闭合和最终安全裁决。不得替用户确认，也不能以自身审读代替独立自然语言保真审核。

## 3. 输入、输出及接口

内部拟新增端口为 `RequirementPort.extract(source_ref, provider_profile_id, ctx)` 和 `review(source_ref, requirement_ref, support_profile, ctx)`。P2 负责语义及 DTO，P3 提供受控模型调用能力，P6 提供 ctx 与持久化。

| 数据或端点 | P2 的职责与产物 |
| --- | --- |
| `CreateProtocol` → `Protocol` | 英文原文、title、task_mode；原文不可原地变更，修改原文创建新协议 |
| `ExtractionRequest` → `TaskRef` | 绑定 expected_revision、provider profile 与预算；只产生未确认草案 |
| `ArtifactRef`、`DraftProduct` | 保留完整需求 JSON 与提取来源记录；使用正式领域版本校验 |
| `RevisionRequest` → `Protocol` | 校验完整新草案工件、原文摘要及预期修订，不继承旧确认 |
| `GET /protocols/{id}/review` → `Review` | pending、needs_clarification、unsupported、invalid 或 ready_for_confirmation |
| `ConfirmRequest` → `Confirmation` | 对 review、revision、原文及需求摘要提出完整前置条件，P6 事务落盘 |
| `Diagnostic`、`Error` | 稳定代码、JSON Pointer、明确层次、依据；不把猜测或内部令牌当协议事实 |

上述 HTTP 均属于拟新增 `/api/workbench/v1`。既有 `/api/requirement-clarifications` 的解译/resolve/cancel 继续兼容；不能绕过原 draft/patch/provenance 检查。

公共信封不替代 `requirement-semantic-plan/3.0` 或 `requirement-environment/1.0`。不能设计一个省略密钥归属、状态或安全目标的“简化需求”后宣称转换成功。

## 4. 编号任务与先后顺序

**P2-01 / M0：固定基线。** 阅读适用 AGENTS、研究声明和复现指南；记录 HEAD、现有修改、需求 schema/检查器及输入摘要。用独立 worktree 保留前人成果，先列已确认缺陷与仅待验证风险。

**P2-02 / M0：离线输入与审核合同。** 选完整 SignedChallenge 固定草案、密钥/状态/目标歧义例、超出支持范围例。保留英文原文及所有语义字段，生成 ready/clarification/unsupported/invalid 的审核样例，不伪造用户确认。

**P2-03 / M0：来源摘要适配。** 旧环境 `provenance.natural_language_sha256` 使用 `canonical_sha256(source_text.strip())`；文档合同 `source.sha256` 使用 UTF-8 `text_sha256`。分别按正式实现重算并记录算法，不能直接比较二者。新 `source_sha256` 是原文工件 bytes 摘要；binding 使用另标版本的 `sylph-json-sha256/1`。

**P2-04 / M1：完整审核与诊断。** 验证缺失、未知字段、错类型、非法枚举、重复键/标识符和悬空引用。无效节点只阻断依赖它的检查，仍收集独立问题；不能删除非法字段后发可执行环境。所有语义字段必须表示、检查或明确不支持。

**P2-05 / M1：威胁和来源支持表。** 与 P4/P5 对齐角色、密钥、公钥来源、fresh、状态、事件、目标和泄露语义。区分无条件否定、时间/角色限定、双重否定及额外伪造能力；无法准确表达则要求澄清/unsupported，不能默认弱攻击者。

**P2-06 / M1：确认竞态。** 将确认所需条件交 P6 在事务中同时核对。提取开始记录 expected_revision，发布时再次 CAS；若原文/修订/确认已改变，只保留 STALE_PROPOSAL，不覆盖当前草案。并发确认与修订只能产生一个符合快照的结果。

**P2-07 / M1：确认后交接。** 只有合法当前 `Confirmation` 才能生成冻结输入。ready_for_confirmation 不代表已确认，用户确认不代表保真审核或安全证明。`model_existing` 中发现协议缺陷应保留原协议；重新设计须新修订，不伪装成澄清。

**P2-08 / M1→M3：贯穿验证。** 与 P1/P6 跑离线审核—确认—固定计划联调，和 P3 核对输入不丢字段。完成后才准备固定英文输入、调用上限、预算和停止条件；获本轮授权后接真实提取，不沿用历史授权。

GET review 只能读取已算结果，不触发模型；创建/修订后纯审核可同步完成或由 P6 登记任务。没有可用模型时仍支持导入正式需求工件与离线审核，不为此加载大模型。

## 5. 不等其他人即可开始

- 建立原文→完整需求→审核诊断的字段覆盖表，包括未知字段和支持范围。
- 用既有函数核验正例及最小错误变体，先复现再修复；现已正确的行为只补组合覆盖。
- 准备英文威胁否定、条件泄露、错误公钥来源、状态字段错序、缺失目标的固定输入。
- 为 CAS 交 P6 明确前置条件和竞态序列；不自行搭建第二套存储/调度。
- 向 P1 提供可以定位字段的诊断与用户决策示例，保留“未确认”状态。

## 6. 交接安排

| 对接人 | 接收 | 交付给对方 |
| --- | --- | --- |
| P1 | 编辑、确认、取消和冲突恢复交互 | Protocol/Review/Diagnostic 样例、不可确认原因及字段路径 |
| P3 | 提取提供器原始响应及真实来源记录 | 经过校验但未替用户确认的草案；有效确认后的完整冻结输入 |
| P4/P5 | 后端能力表及必须阻断的语义 | 完整需求与支持范围判断，未决假设清单；不降低目标 |
| P6 | 工件存储、幂等/CAS、任务身份及资源上下文 | 纯审核端口、确认条件、原子更新要求与契约测试 |

## 7. 可检验验收

| 编号 | 必须断言 |
| --- | --- |
| REQ01 | 完整草案可到 ready_for_confirmation；缺确认仍不能生成 |
| REQ02 | 未知密钥来源/状态/目标保持未知，不自动补为初始值或更弱目标 |
| REQ03 | 过期 review/revision/摘要确认返回 409；并发提取结果不覆盖新修订 |
| REQ04 | 确认后编辑创建新修订，旧确认不授予新版本资格 |
| REQ05 | 两种旧来源摘要分别按原算法验证；混用或仅重算新hash不能绕过绑定 |
| REQ06 | schema 错误与独立威胁错误同时被报告；非法结构没有送入完整展开器 |
| REQ07 | 常见英文不泄露否定被正确处理；条件泄露/双重否定/额外伪造不被吞掉 |
| REQ08 | 消息、事件、角色、状态或目标字段变化均被覆盖，不因投影丢失而通过 |
| REQ09 | 需求展开和环境导入两个入口得到相同约束边界；超范围明确阻断 |
| REQ10 | 取消/timeout/provider_error 不是有效草案；人工确认与独立保真不同资格 |

## 8. 命令与交付

下面是实施后运行的命令；本任务书不声称已执行或通过。定向测试使用当前已有本地固定测试依赖，不把该路径注入生产进程；命令结束恢复本终端原变量。

命令中的 `D:\sylph-tr` 是示例根，个人验证替换为自己的冻结 worktree，所有 PYTHONPATH 源码路径同步替换；虚拟环境和固定测试依赖路径按实际配置调整。新日志写新目录，正式集成由 P6 组织。

```powershell
Set-Location D:\sylph-tr
$p2PriorPythonPath = $env:PYTHONPATH
try {
  $env:PYTHONPATH = 'D:\sylph-tr\.local\test-deps;D:\sylph-tr\src'
  .\.venv\Scripts\python.exe -m pytest -q tests/unit/test_structured_requirement_review.py tests/unit/test_threat_text_scope.py tests/integration/test_structured_requirement_review_runtime.py
} finally { $env:PYTHONPATH = $p2PriorPythonPath }
.\.venv\Scripts\python.exe tools/testing/run_test_group.py check
.\.venv\Scripts\python.exe tools/testing/run_test_group.py core
.\.venv\Scripts\python.exe tools/testing/run_test_group.py api
.\.venv\Scripts\python.exe tools/testing/run_test_group.py search
```

新增测试登记 `tools/testing/test-groups.json`。公共合同/身份/准入变更完成上述正式组；涉及证明前提时与 P5 追加相关真实 Lean 编译及公理审计。保留失败日志；缺依赖交 P6 解决，不能 skip/xfail 或删除断言替代。

交付代码及行为差异、字段与支持覆盖表、旧/新摘要算法映射、固定英文正负例、竞态与HTTP回归、原始日志和精确命令、输入/源码/输出摘要、未确认项与未闭合义务。历史数量只支持旧快照。

不自动确认需求，不改变攻击者或目标，不移除 refinement blocker。保留已有修改，不启动停租服务器，不训练、下载大型资源、部署或上传；真实模型与Tamarin实验由 P6 准备固定输入和预算后汇总授权。发现其他写入先协调和重新绑定快照。

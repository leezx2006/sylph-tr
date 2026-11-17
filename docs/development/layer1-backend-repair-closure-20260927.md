# 第一层六模块修复流程：原审查清单收口验收
xi
本页对应 `layer1-backend-repair-audit-20260925.md` 的 F01—F18、L01—L02，限定第一层后端。原审查、历次尝试、真实调用和迁移记录继续保留。

**验收状态：原审查清单的后端实现及对应回归已完成。** 2026-09-27 当前源码的 57 个测试文件共 **1,085 项全部通过，0 失败、0 跳过**，测试耗时 3,923.90 秒。运行前后记录的 167 个关键源码与测试文件哈希一致。20 项逐项证据与 7 组共同约束均已核对；没有用模型提取失败或尚未完成的独立语义审核冒充后端实现通过。

## 本次怎样判定完成

验收对象是失败候选的保存、诊断、受限修正、复核、版本绑定、预算和恢复流程。已知反例需要有正式回归，正常路径与拒绝路径均需保留证据。不能把“结构失败时正确保存并拒绝交接”算作解译成功，也不能把“没有完成独立来源审核”混同于保存恢复接口没有实现。

这不是所有未来故障的穷尽证明，也不是协议语义提取准确率评测。本次没有扩大自动修正权限，没有修改 RAG、第二层生成策略或证明器。已充值后的真实调用结果已保存，不为取得成功样本反复调用。

## F01—F18、L01—L02 对应关系

下表每项状态均为 **仅离线验证**：表示实现已补齐，并通过当前正式回归、故障注入及模拟提供方验收；不表示该项尚未实现，也不表示真实模型必能修好任意输入。具体测试名、文件、行号、参数化结果和每项剩余限制记录在 `artifacts/layer1-backend-audit-20260925/closure-20260927/acceptance-evidence.json`。充值后的真实运行单列，其观察范围不足以替代全部故障与权限反例。

| 项目 | 状态 | 已核对的实现和有限验收条件 | 主要回归文件 |
|---|---|---|---|
| F01 内容保留 | 仅离线验证 | 引用修正不能降低 `specified`、清空原内容或删除有效列表成员；移动和删除分别授权 | `test_layer1_repair_boundaries.py`、`test_layer1_review_and_registry.py` |
| F02 失败入口 | 仅离线验证 | 返回可查询候选 ID；失败候选支持引证人工修订和绑定意见；未验收候选不能交接 | `test_layer1_failed_candidates.py` |
| F03 畸形输入 | 仅离线验证 | null、列表、字符串、数字、缺失字段及坏行均走明确诊断；无法建图时先做有界形状修正；先保存响应 | `test_layer1_malformed_container_matrix.py`、`test_layer1_multidocument_malformed_matrix.py`、`test_layer1_shape_repair_runtime.py` |
| F04 共享预算 | 仅离线验证 | 原提取派生链共用持久化双槽预算；人工修订、来源子版本、失败重试不清零；来源筛查和传输调用分别记录 | `test_layer1_repair_recovery.py`、`test_layer1_legacy_child_budget.py`、`test_layer1_call_accounting.py` |
| F05 提交恢复 | 仅离线验证 | 稳定操作 ID、准备／提交检查点、不可覆盖发布；子版本中断和跨进程争用受控；结果未知不重复调用 | `test_layer1_repair_recovery.py`、`test_layer1_multidocument_reviewed_repair_recovery.py`、`test_layer1_initial_screen_cross_process.py` |
| F06 对象注册 | 仅离线验证 | scope、kind、aliases 结构错误有来源约束修正；保留原表；禁止绕过开关或越过两轮预算 | `test_layer1_registry_repair_runtime.py` |
| F07 叶级路径 | 仅离线验证 | `.value[N]`、状态等定位到精确字段；保留原 schema 路径；陈述覆盖状态不自动作语义替换 | `test_layer1_repair_boundaries.py`、`test_layer1_failed_candidates.py` |
| F08 引用超限 | 仅离线验证 | 版本化合同容纳 19／22 条有效引用，最多 64 条；修正不截断有效依据；65 条明确报告能力不足 | `test_layer1_section_citations.py` |
| F09 疑点目标 | 仅离线验证 | 事实、对象、关系、逻辑组、陈述、模块和覆盖疑点都有定位与来源绑定；可登记模型遗漏的疑点；模型不能自批 | `test_layer1_entity_source_review.py`、`test_layer1_entity_review_runtime.py`、`test_layer1_manual_revision_runtime.py` |
| F10 失败反馈 | 仅离线验证 | 保存编辑序号、路径、值、类型候选、约束及上一轮补丁；识别重复 edits 和无进展；整体错误不虚构单项责任 | `test_layer1_repair_boundaries.py`、`test_layer1_source_repair_runtime.py`、`test_layer1_sigfox_repair_runtime.py` |
| F11 筛查续接 | 仅离线验证 | 内容已修而筛查失败时保存待筛查候选；恢复只筛查，不重生成补丁 | `test_layer1_repair_recovery.py`、`test_layer1_multidocument_reviewed_repair_recovery.py` |
| F12 人工失败保存 | 仅离线验证 | 绑定父版本的人工候选与引证先入操作记录；验收／筛查／提交失败可查并恢复 | `test_layer1_repair_recovery.py`、`test_layer1_multi_source_revision_runtime.py` |
| F13 结果找回 | 仅离线验证 | 父记录暴露子 ID 与操作状态；相同请求返回既有结果；旧 `source-repair-N` 链保持可读取 | `test_layer1_repair_recovery.py`、`test_layer1_multi_source_revision_runtime.py` |
| F14 对象表同步 | 仅离线验证 | 当前表、句柄、候选和哈希同步；初始表仍为历史快照 | `test_layer1_registry_sync.py`、`test_layer1_registry_repair_runtime.py` |
| F15 schema 执行 | 仅离线验证 | 执行 `maxLength`；不支持的校验关键字明确报错；运行时和静态 schema 对照 | `test_json_schema_constraints.py`、`test_layer1_repair_boundaries.py`、`test_layer1_source_logic_v12.py` |
| F16 后续诊断 | 仅离线验证 | 来源位置、编译、模块归属错误转为机器诊断；网络获得的密钥事实可受限移动，不能因此删除 | `test_layer1_source_compiler_preflight.py`、`test_layer1_multidocument_compiler_diagnostics.py`、`test_layer1_repair_boundaries.py` |
| F17 调用预检 | 仅离线验证 | 无合法编辑动作时直接 `information_needed`／`unsupported`；缺少状态对象不触发凭空造状态的调用 | `test_layer1_repair_recovery.py`、`test_layer1_source_repair_runtime.py`、`test_layer1_multi_source_revision_runtime.py` |
| F18 关系合同 | 仅离线验证 | 校验关系端点存在性和已定义类型；`before` 不能指角色；未作语义展开的旧关系明确待审核 | `test_layer1_relation_contract.py`、`test_layer1_repair_boundaries.py` |
| L01 分批修正 | 仅离线验证 | 9 个独立引用错误可分 8+1 两轮累计；相关修改原子处理；工作候选不能提前交接 | `test_layer1_repair_boundaries.py`、`test_layer1_failed_candidates.py`、`test_layer1_shape_repair_runtime.py` |
| L02 来源续接 | 仅离线验证 | 新来源保留 original_addendum／user_requirement／modeling_choice 类别与文档内位置；旧审核不继承；重复材料拒绝；预算沿原提取继承 | `test_layer1_source_versions.py`、`test_layer1_failed_candidates.py`、`test_layer1_multi_source_revision_runtime.py` |

生产实现集中在 `src/sylph_tr/requirements/layer1_source_repair.py`、形状与多文档修正模块、`source_agreement.py`、`source_review.py`、`object_registry.py`、`layer1_dependencies.py`、`layer1_checks.py`、`layer1_source_versions.py`，以及 `src/sylph_tr/runtime/api/{runtime_clarification,layer1_workflow,layer1_multidocument_reviewed_repair}.py`。不可覆盖存储位于 `src/sylph_tr/acceptance/host_contracts.py`。

## 验证记录

本轮目录为 `artifacts/layer1-backend-audit-20260925/closure-20260927/`：

- `command.json`、`test-files.json`：完整回归命令与文件集合；范围包括第一层后端及原接口兼容测试。
- `backend-regression.xml`、`backend-regression.log`：本轮测试结果。
- `source-hashes-before.json`、`verification-summary.json`：记录受测源码和测试哈希，检查运行中是否发生变化。
- `acceptance-evidence.json`：20 项验收条件和 7 组共同约束到正式回归的映射，覆盖不可覆盖记录、审核权限分离、版本绑定、历史兼容、英文来源、输出模式，以及首次提取与人工修订分账；只有测试成功且清单内源码未变化才生成。
- `frozen-comparison.json`：两份最早冻结首次输出的当前检查器回放，原文、响应和候选分别绑定；没有模型调用，也没有应用补丁。
- `live-run-accounting-check.json`：对充值后真实运行报告与调用账本的只读交叉核对。
- `collect_evidence.py`：可从项目根目录重跑的离线证据汇集入口；不会调用提供方。

2026-09-25 的 `reproduce.py` 与原报告作为历史审查证据保留。它的旧运行时夹具及长路径假设不再适合作为当前总验收入口；本次以正式回归和上面的命令清单替代，不将旧探针自身的接口／路径错误算成当前后端失败或通过。

最早冻结的 TOTP／DPoP 首次输出仍各有 2 项结构冲突，结构通过 0/2；未映射陈述为 12／1。保留错误输出是为了验证真实失败怎样被处理，不为旧结果重算哈希或覆盖内容。

## 充值后的真实运行

原始计划见 `artifacts/layer1-backend-audit-20260925/live-recharge-plan-20260927.md`。每例最多 7 次 HTTP 尝试，总上限 21；实际总计 9 次、135.3 秒，没有重复运行，也没有余额不足响应。

| 英文输入 | 首次结构 | 最终状态 | 调用数 | 耗时 | 未映射陈述 | 模型来源疑点 |
|---|---|---|---:|---:|---:|---:|
| RFC 6238 TOTP 冻结选段 | 通过 | 待审核草稿 | 4 | 56.8 秒 | 11 | 29 |
| RFC 9449 DPoP 冻结选段 | 未通过 | 可查询失败候选 | 2 | 39.7 秒 | 当次未完成统计 | 未筛查 |
| Sigfox 上行消息选段 | 通过 | 待审核草稿 | 3 | 38.8 秒 | 0 | 6 |

TOTP 的 4 次为对象提议、对象表局部修正、六模块首次提取、来源筛查；其他两例没有对象表修正。三例首次输出都是合法 JSON，实际模式均为 `json_object`、`strict=false`，无静默降级。TOTP／DPoP 的首次结构通过率为 1/2；包含额外 Sigfox 例为 2/3。样本很小且不是独立测试集，不能据此宣称普适准确率。

这里“首次结构”专指六模块首次响应；TOTP 在此前已修正对象表，因此不能把它计成整条流程未经任何修正的一次成功。

本轮未请求六模块内容补丁，因此“自动内容修正后通过率”没有可观察分母，不能报为 100% 或 0%。越界补丁 0、人工确认 0、第二层和证明器调用均为 0。两个待审核草稿都没有获得“正确第一层输入”或语义保真标签。

DPoP 把事实单元状态 `not_stated` 用作第 42 条陈述的覆盖状态；主机拒绝后保存原响应。后续当前检查器对相同响应零调用重检，另外发现 32 条 `mapped_without_fact` 覆盖冲突。新版 GET 单独显示这些诊断，不篡改原 `extraction-0`；绑定预览的人工意见入口已经用**测试副本上的合成意见**验证，这不是独立来源审核。

| 判定层次 | 本次真实运行能支持的结论 |
|---|---|
| 格式合法 | 三份六模块首次响应均为合法 JSON；DPoP 未通过 schema，因此 JSON 合法不等于格式合同完整通过 |
| 结构一致 | TOTP、Sigfox 形成结构有效草稿；DPoP 未通过。没有观察到六模块内容自动修正后的成功率 |
| 来源可追溯 | 原文、请求、响应、候选、引用和诊断记录可追踪，冻结响应回放不改原文件；存在未映射陈述，不能宣称来源已完整覆盖 |
| 语义保真 | 没有独立来源审核通过记录；两个草稿仍待审核，DPoP 仍是失败候选 |
| 安全验证 | 没有运行证明器，未取得任何协议安全验证结论 |

## 保留的能力边界

1. 结构一致与来源位置吻合不能证明自然语言含义被忠实提取。模型漏提、条件遗漏、对象同一性和错误覆盖分类仍需来源审核；当前真实 DPoP 候选仍失败。
2. 自动修正限于有依据的局部动作。缺少合法对象、需要新事实、需要语义选择或超出表示能力时，返回信息不足／未支持，再走引证人工修订或来源续接；不会为“通过”自动发明状态、密钥或信任。
3. 原提取的两次自动修正额度同时约束对象表和内容修正。来源版本改变仍继承该预算，是当前明确且较保守的策略。来源筛查和传输尝试另行计数。
4. 提供方请求已发出但结果未落盘时，调用结果和外部实际计费不可从本机完全还原。接口保留未知、报告已观察调用下界并禁止自动重复，而非断言成功、失败或零费用。
5. 回归覆盖声明的中断点与跨进程争用，未宣称覆盖所有操作系统、文件系统故障和任意并发排列。2.4 多文档来源续接的模型响应使用模拟验证，未做独立真实模型准确率评测。
6. 新来源按英文任务处理；现有文字系统门禁能拒绝明显的非英文字符，但不能可靠识别所有用拉丁字母书写的其他语言。历史非英文记录仍可读取。

## 接口与历史数据

继续使用现有 GET、修正、复核及来源续接接口；新增字段和版本合同见 `layer1-backend-repair-migration-20260925.md`。旧原始响应、失败候选、草稿和复核记录不原地回写；当前诊断采用独立回放／只读预览，过期补丁及复核不能直接套用于新版本。`source_sha256`、`draft_sha256`、`answers_sha256`、`review_sha256` 与交接 `content_sha256` 各自沿用原合同。

| 入口 | 用途 |
|---|---|
| `POST /api/requirement-clarifications` | 新英文来源提取；失败响应携带 `clarification_id` 和 `candidate_url` |
| `GET /api/requirement-clarifications/{id}` | 查询工作候选／草稿、原始诊断、只读重检、修订编辑器、预算及恢复操作 |
| `POST /api/requirement-clarifications/{id}/resolve`，`action=submit_revision` | 提交绑定父候选和当前复核的引证人工修订，形成待审核子版本 |
| 同上，`action=submit_registry_revision` 或 `submit_source_revision` | 补充对象表或来源新版本；旧记录不覆盖，预算沿父链继承 |
| 同上，`action=review_working_statement`／`review_source` | 分别提交工作候选覆盖意见或草稿来源复核；意见和修改分开 |
| 同上，`action=repair_source` | 只对已确认且存在合法编辑权限的来源错误调用受限修正 |
| 同上，`action=retry_screen`／`retry_finalize`／`retry_content_repair`／`retry_registry_proposal`／`retry_registry_repair`／`retry_initial_extraction` | 按 GET 返回的当前恢复状态续接；已保存结果复用，结果未知不自动重发 |

客户端应从当前 GET 获取版本哈希和可用操作，并使用迁移说明中对应版本的完整字段合同；动作名本身不是授权。合成测试中的 `test-only` 提供方值、模拟来源意见和自动生成的人工夹具不得用于真实审核结论。

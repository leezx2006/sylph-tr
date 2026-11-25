# SylphTR 远端能力选择性迁移

本次将远端在来源定位、语言关系提示、知识卡片条件检查和语义任务数据契约上的机制，接入本地现有的需求审核与候选检查流程。工作台继续使用本地 `RequirementSemanticPlan`、六类审核视图、动作计划和实际候选检查；没有将运行时整体换成远端的 Layer1 DSL。

迁移来源固定为 `codex/merge-20261117-main` 的提交 `0813f385fcfdab74ec5b2a928293c6f085b7c905`。比较基准是迁移前的实际工作区，不是落后于工作区的本地 HEAD。完整文件基线、逐文件来源和本次差异保存在 `artifacts/remote-migration-20261118/`。

## 已接入的能力

| 能力 | 本地接入方式 | 结论边界 |
| --- | --- | --- |
| 原文定位与语言提示 | 主机生成原文片段目录；抽取响应引用 `source_citation_ids`；主机还原原文和字符位置。英文复用远端条件关系抽取，中文保留原文并提示条件、否定、时序等线索。 | ID 证明位置，词法线索提示审核，不证明原文蕴含抽取结果。 |
| 来源版本 | 保存原始描述；将用户补充记录为独立 `user_requirement` 文档，绑定原文、计划、引用和补充内容的摘要。 | 补充不会被改写成原始文献，也不会自动获得确认权。尚未将远端多文档抽取器整体切换为默认入口。 |
| 原文至实际候选位置 | 用明确的引用连接需求对象、动作、实际 Tamarin 规则、事件及性质位置；将未映射项保留为待审。 | 这是定位报告；仍分别执行实际源码检查、受限内核检查和性质查询。没有全链条语义保真证明。 |
| RAG 条件准入 | 保留本地 v2 类型化知识机制；为远端 v1.1—v1.4 来源卡片增加适用条件、操作前提和源条件检查。只有 `ready` 卡片进入选取。 | `unknown`、`conflict`、`needs_dependency` 不能自行补齐协议要求。没有导入或激活未经审阅的远端语料。 |
| 三种语义训练任务 | 增加 `SemanticPlanGenerate`、`SemanticPlanRepair`、`SemanticPlanClarify` 的原生需求计划适配、标签校验和 SFT 导出。 | 接口与导出能力已经实现；本次没有训练新权重，也没有质量提升实验。 |
| 数据与知识来源审核 | 来源文件与段落摘要核验、知识主张空白审核表、同源及共同父样本划分检查。 | 文件一致性不等于主张正确；普通用户确认不被升级为独立语义金标。 |

主要实现：

- 原文解释与锚点：[source_interpretation.py](../../src/sylph_tr/requirements/source_interpretation.py)、[structured_requirement_review.py](../../src/sylph_tr/requirements/structured_requirement_review.py)、[runtime_clarification.py](../../src/sylph_tr/runtime/api/runtime_clarification.py)。
- 实际代码定位：[native_compiler_lineage.py](../../src/sylph_tr/requirements/native_compiler_lineage.py)、[semantic_action_pipeline.py](../../src/sylph_tr/runtime/workflow/semantic_action_pipeline.py)。
- RAG 兼容接入：[public_knowledge.py](../../src/sylph_tr/rag/public_knowledge.py)、[source_card_eligibility.py](../../src/sylph_tr/rag/source_card_eligibility.py)、[semantic_action_rag.py](../../src/sylph_tr/rag/semantic_action_rag.py)。
- 原生训练契约：[native_semantic.py](../../src/sylph_tr/training/native_semantic.py)、[layer2.py](../../src/sylph_tr/training/layer2.py)、[pipeline.py](../../src/sylph_tr/training/pipeline.py)。

## 现在的实际执行顺序

1. 用户提交原文及任务模式。主机建立有稳定 ID 的原文目录，并给抽取请求附加语言审核提示；本次没有增加一次额外模型调用。
2. 模型仍输出本地需求计划。新响应使用原文片段 ID，主机验证 ID、解析精确文本与位置，然后进入原有结构、引用、来源和澄清检查。旧式逐项引用响应仍可读取。
3. 需求审核页展示“原文解释与来源追踪”，供查看原文片段、待审线索、补充来源和字段引用。显示记录不能绕过原有确认条件。
4. 在原有生成或 V7 候选路径上，主机仍绑定已审核需求，生成或读取候选，再执行实际候选检查。若有绑定的原生审核记录，额外输出 `source-compiler-lineage.json`。
5. 定位报告绑定原文、需求环境、动作计划、候选代码和源码检查结果。绑定失效时拒绝沿用报告；计划或候选变化后重新计算。报告不能把未通过的候选改成通过。
6. 诊断和局部修复继续使用本地固定要求及修改范围。新来源信息提供追踪依据，不赋予更改安全目标、信任假设或协议要求的权限。

手动导入恢复路径同时兼容 `source_quotes` 和 `source_citation_ids` 两种完整响应格式；拒绝混用引用契约和导入确认凭证。锚点始终相对于已绑定父草案的原文解析。

## 保留的本地优势

本地编译器、领域类型和执行模块，以及 `formal/` 下的形式化工件未被替换；逐文件摘要核对见迁移清单的 `protected_files`。原有 V7 推理/训练模块、候选提供器和模型归档未被替换。

工作流只在原有检查旁增加报告，实际候选检查、形式内核结果、冻结性质和限定修复继续执行。原有 RAG v2 条件检查保持运行。工作台沿用原来的需求审核、诊断和候选区域，只增设来源追踪及代码位置入口。

远端 `layer1_*` 模块作为来源处理依赖及兼容 API 保留。未启用远端的完整替代前端、替代编译/修复运行时，也未把远端研究库全部表述为本地默认运行功能。

## 三种任务如何使用

`build_native_semantic_input(review, task=..., retrieval_context=...)` 构建公共训练输入。Generate 与 Repair 要求当前、已确认的原生需求记录；Clarify 使用当前未决字段的位置。输入包含原生计划、来源文档及位置、操作契约和 RAG 参考；私有审核记录保留在 `audit`，不会写进模型提示。

- **Generate**：输出完整动作计划，由本地 elaborator 校验。
- **Repair**：输入当前候选和指定 `step_id`；输出该步骤的操作替换。应用实际补丁后检查整个计划，拒绝无效补丁、无变化补丁和越界修改。
- **Clarify**：输出待澄清或不支持状态，问题必须定位到当前计划对象。

数据记录包含 `id/task/split/protocol_family/source/input/output/audit/lineage`。普通原生审核记录使用 `observed_layer1/pending_review`；合成测试使用 `synthetic_fixture/test_fixture_only`。本地用户确认不能直接声明 `reviewed_correct`。新的语义 LoRA 预检会拒绝待审记录用于正式训练；合成样本只在显式 smoke 模式下接受。

```powershell
.venv/Scripts/python.exe tools/training/export_semantic_tasks.py --records <records.json> --output <新的输出目录>
```

该命令先校验来源、契约、标签和数据划分，再输出 `validation.json`、`manifest.json` 与 `train.jsonl`。`train.jsonl` 只包含标记为 train 的记录；输出文件名不代表训练已经发生。共同来源、协议族、结构组或父样本会形成连通组，不能横跨数据分区。相同来源或同族 RAG 参考也会被拒绝。

迁移目录的 `synthetic-task-examples.json` 给出三种任务各一条可读合成样本，`synthetic-sft-export/` 是上述 CLI 实际导出的结果。这些记录明确标为 `test_fixture_only`，用于说明接口，不属于独立协议实验或正式训练成果。

## 来源卡片审核如何使用

```powershell
.venv/Scripts/python.exe tools/rag/audit_source_cards.py --cards <cards.json> --ledger <ledger.json> --root <固定来源目录> --output <新的输出目录>
```

命令核对原始文件、抽取文件及段落摘要，验证卡片引用，输出 `source-audit.json` 和逐项 `unassessed` 的 `claim-reviews.json`。输入卡片需符合来源卡片契约，包括 `knowledge.provenance.interpretation_status`。工具不发布卡片，不修改当前检索版本，也不代替审核者判断来源是否支持某一建模主张。

## 验证记录与适用范围

- 相关后端回归：**665 passed，1 skipped**，见 `final-backend-tests.xml`；跳过的是显式选择才运行的真实 Tamarin 集成测试。
- 补齐锚点导入后定向复查：**44 passed**，见 `final-focused-tests.xml`。与上一组有重叠，不相加为独立测试总数。
- 前端相关测试：**51 passed**；TypeScript、所改文件 ESLint 和生产构建通过。
- 测试分组清单检查通过；将新增测试登记，并补登记了工作区原本已有的 WSL 配置测试，该文件的 8 项测试通过。
- 新增运行时测试使用确定性 provider/prover 测试替身，验证主机保存、来源绑定、实际候选处理和原有内核检查的衔接；不能替代真实模型质量或真实 Tamarin 证明实验。
- 本地前端与后端已启动，健康检查及浏览器连接可用。没有执行付费模型调用、训练、权重替换或性能对照实验。

测试入口：[test_remote_migration_native.py](../../tests/unit/test_remote_migration_native.py)、[test_remote_migration_runtime.py](../../tests/integration/test_remote_migration_runtime.py)、[test_review_import.py](../../tests/unit/test_review_import.py)、[source-interpretation.test.mjs](../../apps/benchmark-web/tests/source-interpretation.test.mjs)。

目前可以主张“新增来源可追踪性和更严格的数据/卡片准入，并保留本地候选验收路径”。生成成功率、语义保真率、Token 成本是否改善，需要在独立任务、相同模型与预算、相同验收条件下做对照。

## 运行与回查

工作台地址：`http://127.0.0.1:3000/`。读取旧审核记录时可能没有新增来源字段；新提取或重新审核后才会生成。无需为了显示新字段再次授权生成候选。

```powershell
# 检查当前生产构建及服务；源码变化后由拥有该服务的启动器重启。
& tools/environment/start_demo_console.ps1 -CheckOnly

# 仅停止本工作区登记且进程身份吻合的服务。
& tools/environment/stop_local_console.ps1
& tools/environment/start_demo_console.ps1
```

迁移目录中，`before.json` 和 `before-code.zip` 保留迁移前文件；`ported.json` 记录上游来源；`migration-manifest.json` 区分本次新增、修改和受保护文件；`native-integration.diff` 相对于迁移前工作区显示已有文件改动；`after-code.zip` 保存本次文件版本。回退前应比较清单中的 after 摘要，确认没有更新的本地编辑，再按文件恢复。不要使用整个工作区的 reset/clean 代替选择性回退。

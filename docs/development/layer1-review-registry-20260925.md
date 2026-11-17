# 第一层：来源疑点复核与共享对象表

日期：2026-09-25。范围：第一层六模块解译、局部修正和审核界面。

## 已落地的两个结果

1. 模型来源筛查发现的问题默认是 `pending_review`。它不产生可执行修正权限；结构有效的候选可以保存为草稿。保存草稿、完成来源复核、独立语义保真审核和安全验证分别记录。
2. 对象提取可以先行，主机分配对象 ID，事实生成共享同一对象表。修正必须使用类型相符的引用，附来源依据，并在候选副本上通过全部结构和来源位置检查后提交。失败保留父候选及原始响应。

## 使用入口

在现有六类需求审核界面选择“来源片段与备选逻辑（实验）”，保持“启用共享对象表和来源疑点复核”勾选，然后提取。

- 先产生对象提案，主机分配 ID；再提取六模块事实，最后执行来源疑点筛查。
- 草稿保存后显示候选解释、模型对原文的解释、关联原文、复核结论和理由。
- 每条疑点可记录“确认错误／排除误报／仍不确定”。这些是本地审核操作，模型响应不能替代它们。
- 没有疑点也需要明确完成原文复核。所有疑点排除且完成复核后，才能继续确认需求；这仍不签发独立保真或安全通过标签。
- 确认错误后可执行受限修正。成功创建新的需求记录；旧记录不变，新记录需要重新复核。每个首次提取及其后续候选合计最多两轮自动修正，失败也消耗轮次。
- 开启两项功能的一次提取最多 7 次模型请求；一次审核后修正最多 2 次请求（补丁生成、重新筛查）。结构修正和审核后修正共享两轮上限。

## 漏提内容的人工修订

来源筛查的新版请求覆盖所有事实字段，包括 `not_stated` 等未知值，并逐一列出原文片段及其陈述映射。模型可提出字段矛盾或原文片段覆盖缺口；这仍只是待审核疑点，“没有发现缺口”不证明提取完整。旧版筛查记录仍按原版本读取。

人工发现未被模型提示的漏提内容时，在六类需求审核页打开“人工修订候选”。界面读取主机保存的原始候选和原文片段 ID；提交完整新候选，并为每个变动的事实、对象、陈述、关系或栏目提供原文片段 ID 和理由。主机核对父候选、审核状态、全部改动范围、来源位置、schema、跨模块结构与完整来源引用，然后重新筛查。成功产生新的需求记录与待审核来源状态，旧候选、首次模型输出和旧审核记录不被覆盖，也不把人工修订计为模型首次提取成功。

该操作使用现有 `POST /api/requirement-clarifications/{id}/resolve`，`action` 为 `submit_revision`，并提交 `parent_draft_sha256`、`parent_candidate_sha256`、`parent_review_sha256`、`candidate`、`change_evidence` 和 `confirm_model_calls: true`。`GET /api/requirement-clarifications/{id}` 的未决 `structured_v2_3` 记录提供 `revision_editor`，含可编辑候选、其哈希及原文片段。一次人工修订触发一次新的来源筛查模型调用；筛查失败不创建子草稿。覆盖类疑点不能直接授权字段自动修正，必须由人工补齐缺失事实或陈述并重新审核。

兼容格式和不带新开关的历史 API 请求保持原有入口。此次没有修改 RAG 或第二层生成策略。

## API 合同

新提取继续使用 `POST /api/requirement-clarifications`，在原请求中添加：

```json
{
  "outline_format": "structured_v2_3",
  "source_agreement_gate": true,
  "object_registry_gate": true,
  "confirm_model_calls": true
}
```

完整请求仍须包含现有的 `intent`、原文、协议 ID、任务模式和提供方配置。

审核继续使用 `POST /api/requirement-clarifications/{id}/resolve`：

```json
{
  "action": "review_source",
  "review_sha256": "当前审核记录中的哈希",
  "source_assessment": "not_reviewed",
  "decisions": [{
    "id": "当前疑点的 id",
    "state": "confirmed_error",
    "reason": "原文明确限定了对象或条件，而当前字段扩大了范围",
    "source_segment_ids": ["该疑点已经绑定的来源片段 ID"]
  }]
}
```

其他状态为 `dismissed`、`inconclusive`。整体复核完成时提交 `source_assessment: "reviewed"`；没有疑点时 `decisions` 可为空。审核动作返回 `SourceReview`，不是新的六模块草稿。

确认错误后的修正请求：

```json
{
  "action": "repair_source",
  "review_sha256": "主机保存的最新审核哈希",
  "confirm_model_calls": true
}
```

该动作成功后返回新草稿及新 `clarification_id`。未确认的疑点、旧审核哈希、已经修正产生子候选的父记录，以及已用尽两轮的记录，均在调用模型前拒绝。

`GET /api/requirement-clarifications/{id}` 增加 `source_review_current`，展示主机保存的最新审核状态。它是查询元数据，不修改原草稿哈希。普通需求确认仍使用原来的六模块确认合同。

## 实现与判定边界

| 实现 | 负责的事情 |
|---|---|
| `requirements/source_review.py` | 来源、候选、筛查报告绑定；待复核、确认错误、排除误报、仍不确定；记录审核人标识与修订链 |
| `requirements/object_registry.py` | 校验对象提案；临时句柄到主机 ID 的映射；按字段类型构造引用枚举 |
| `requirements/layer1_dependencies.py` | 对象、字段、事实、关系、陈述、备选逻辑的类型化依赖图；逆向广度优先遍历计算直接和间接受影响集合 |
| `requirements/layer1_source_repair.py` | 两类诊断分账；确认后的语义错误授权；补丁范围与引用检查；副本事务和完整重验 |
| `runtime/api/runtime_clarification.py` | 分阶段模型调用、不可覆盖记录、复核入口、修正上限、新候选创建 |
| `components/ProtocolRequirementReview.tsx` | 功能开关、疑点展示、来源复核、调用受限修正和交接阻断 |

依赖边来自 schema 中的引用字段和明确关系，不解析自由文本中的同名字符串。反向遍历使用访问集合处理环；影响分析不会把文本相似当作对象同一性。删除事实时处理关联关系和陈述映射；残留引用或其他结构错误会使整个补丁失败。

新操作 `add_registered_object` 使用 `object.id` 作为临时句柄，提供目标 `path`、`affected_reference_paths`、来源片段和理由，并与全部对应的 `replace_cell` 一起提交。主机分配 `obj_...` ID，回执记录句柄映射。除既有的缺失消息修正路径外，新增其他对象类型须有已确认的对应来源错误；词语出现在引用中只说明可追溯，不证明其语义正确。证据不足时应返回 `information_needed`／`unsupported`。

历史 `add_object` 消息补丁仍可使用；新模型提示优先使用主机分配 ID 的操作。一个补丁最多 8 个编辑，超出当前表达或事务范围时拒绝并保留输入，不扩展为自由重写。

模型筛查并不完整，也可能误报。没有疑点不等于保真；类型正确不等于选对对象；依赖图不是密码协议语义证明器。本地复核记录也不是独立专家认证。

## 哈希、历史与迁移

- 继续保留 `source_sha256`、`draft_sha256`、`answers_sha256`、结构审核 `review_sha256` 和交接对象 `content_sha256` 的原有合同。
- 新的来源复核哈希位于 `source_review.review_sha256`，与原有结构审核记录分开；普通确认结果另记 `source_review_sha256`。
- 修正上下文绑定原始响应、父候选、schema、诊断、授权范围、依赖图以及来源审核记录。增加 `checker_revision: "review-registry-2"`。旧补丁上下文不能重新提交，需要重新诊断并生成补丁，不能只重算哈希。
- 新增不可覆盖的 `object-registry.json`、`source-review-N.json`、`source-repair-1.json`／`source-repair-2.json`，沿用现有主机 HMAC 存储。
- 审核后修正的子候选标为 `automatic_source_repair`，不计首次提取成功。原始提取响应、失败补丁、逐轮诊断与父记录保持可读取。
- 若在最终字段确认时修改了结构，不允许沿用旧来源复核；必须创建并复核新候选。历史不含来源复核的草稿保持原来的审核合同，不自动补写已通过状态。
- 提供方的实际输出模式继续记录。DeepSeek 当前路径使用 `json_object`；枚举 schema 是生成约束建议，主机仍独立检查引用、类型和来源。严格 schema 被提供方拒绝的降级不能冒充成功。

## 验证证据

证据目录：`artifacts/layer1-review-registry-20260925/`。

- `layer1-regression.xml`：第一层及原有交接、真实提取入口的最终回归，337 项通过。
- `focused-tests-final.xml`：14 项对象注册、审核状态、原子修正和运行入口专项测试。
- 前端需求审核测试 14 项通过；TypeScript 检查与生产构建通过。
- `runtime-acceptance/`：模拟模型调用的运行入口记录，保留对象表、首次候选、来源复核、修正上下文和回执、失败尝试及修正后的子候选。这里的复核与模型输出由测试夹具提供，不能当成真实来源审核或线上模型表现。
- `preflight/report.json`：两项开关的实际入口预检，调用上限 7，本次模型调用 0。
- `replay-prior-run-a-v2/report.json`、`replay-prior-run-b/report.json`：通过旧主机签名验证后读取的历史原始运行记录。两个首次筛查共 31 条疑点，当前均不授权语义修正。旧候选仍有结构错误，仍不能保存为结构有效草稿；没有将其改记成功。
- `replay-prior-run-a/` 是初次回放的未完成输出，不能作为完整报告；修正历史记录字段读取方式后重新输出到 `replay-prior-run-a-v2/`，没有覆盖旧数据。

本轮没有重新调用线上模型，没有新增独立语义审核通过或安全验证通过记录。单元测试中的审核决定和模型返回是明确的测试夹具，不是人工完成了真实案例审核，也不代表新的线上提取成功率。

回放命令（输出目录必须不存在）：

```powershell
python tools/evaluation/replay_layer1_review_state.py --run-dir <历史运行目录> --output-dir <新回放目录>
```

实际提取评测工具 `tools/evaluation/run_rfc_v21_observed_extraction.py` 新增 `--object-registry-gate`，可与 `--source-agreement-gate` 一起使用。不传 `--execute` 只预检；传入后才发起有上限的真实请求。

# P3 任务书：检索、动作规划与候选生成

状态：**待执行任务书**；依据：`workbench-interface/0.1.0`；日期：2026-11-03。

本任务书可以单独交给 P3。它描述后续开发任务，不表示接口已经实现、模型已经调用或实验已经完成。
共享依据：[总接口文档](../six-person-workbench-interface-v1.md)、[OpenAPI](../contracts/workbench-v1.openapi.json)、[交互样例](../contracts/workbench-v1.examples.json)、[六人任务索引](README.md)。

## 1. 你的目标与完成位置

把**已确认的英文协议需求**变成可追溯的动作计划或实验 SAPIC+ 候选，给 P4 检查；发生允许修复的错误时，只产生受限提案。
首个交付点是 M1 离线纵切：固定需求、固定检索资料、轻量提供器替身，经真实接口交给 P4/P6；LoRA 和真实模型不是这个交付点的前提。
RAG 帮助检索语法、模式与来源，不能成为协议语义权威。输出“候选生成完成”不能等同于“安全验证成功”。

## 2. 负责文件与禁止越界

| 范围 | 主责与协作 |
| --- | --- |
| `src/sylph_tr/rag/` | 主责检索通道、上下文选择、来源与污染隔离；先核验现有实现再做最小修改 |
| `src/sylph_tr/generation/planning/` | 主责动作计划 schema 的提供器适配、上下文和候选构造；保留兼容 facade |
| 模型 provider 适配 | 与 P6 在现有 provider 目录约定具体文件；不得各自新建一条调度主链 |
| 修复提案 | 与 P4 约定提案构造文件；`semantic_repair_contract.py` 的独立差异校验归 P4 |
| `runtime/workflow/runtime_retrieval.py` | P6 维护 HTTP/运行时适配，P3 提供检索行为与参数映射，不同时编辑 |

P2 拥有需求提取、澄清、确认合同；P4 拥有编译与独立检查；P5 拥有工具证据与严格裁决；P6 拥有存储、任务状态与预算账本。
不修改这些模块的准入门槛来使自己的候选通过。公共 DTO/Schema 的变更交给 P6 集成，并由相关负责人评审。
保留已有未提交修改和历史实验；使用独立 worktree，建议分支 `codex/workbench-p3-generation`。先记录 HEAD、工作区差异和依据摘要。

## 3. 接收什么、交付什么

| 对象 | 发送方 → 接收方 | 必须保留的含义 |
| --- | --- | --- |
| `confirmed_snapshot` | P2/P6 → P3 | 英文原文、`task_mode`、需求/环境工件、有效确认、支持范围与修订；由 host 核验 |
| `RagPolicy` | P6 → P3 | `mode`、`catalog_profile_id`、`context_token_budget`、`max_chunks_per_model`、`model_first_enabled` |
| provider/backend profile | P6 → P3 | 服务端登记的模型、模板、解码与后端身份；不接收任意凭据、命令或下载 URL |
| `GenerationProduct` | P3 → P4/P6 | `schema_version`、`requirement_ref`、`plan_ref`、`rag_ref`、`generated_code_ref`、`provenance_ref` |
| `RepairProposal` | P3 → P4/P6 | `base_candidate_id`、冻结需求摘要、模板、`patch_ref`、`rationale_ref`、`affected_refs` |
| `Diagnostic` | P3 → P1/P6 | 稳定 code、generation 层、JSON Pointer、严重性和工件依据；不输出内部令牌为运行时事实 |

`ArtifactRef` 只能由 P6 工件库创建并校验；P3 不自造可信摘要或候选 ID。所有原始 prompt、引用、输出与配置须可由来源工件定位。
`requirement_ref`、`rag_ref`、`provenance_ref` 始终存在；RAG 关闭时保存明确的空上下文记录，不伪造检索命中。
`plan_ref` 与 `generated_code_ref` 不能同时为空。canonical 必须有合法动作计划且 `generated_code_ref=null`；SAPIC 实验交付原始 SAPIC+ 代码和完整来源，已有计划也应保留。
首版新接口不接受 LoRA 直接输出完整 Tamarin 的导入 profile；保留旧入口，不把它偷偷改名为 canonical 产物。

拟新增进程端口由 P6 注册；不是仓库已有同名函数：

```python
class GenerationPort:
    def generate(self, confirmed_snapshot, rag_policy, provider_profile_id,
                 backend_profile, ctx) -> GenerationProduct: ...
    def propose_repair(self, candidate, check_reports, tool_results,
                       allowed_templates, ctx) -> RepairProposal: ...
```

`ctx` 包含 host 取消令牌、绝对截止时间、资源租约、持久预算账本和工件库。不得私自增加预算、重置截止时间、启动脱离控制的后台调用。

## 4. 按顺序执行的任务

**P3-01 / M0：核实边界。** 阅读当前规划、检索与 provider 路径；列出已有/缺失适配，不重写正常实现。与 P2/P4 确认当前需求和动作计划版本，与 P6 锁定 DTO。

**P3-02 / M0：建立固定输入。** 从共享样例准备正常、缺确认、歧义、超范围四组；离线 fixture 的确认仅为测试数据，不能发布为用户已确认事实。

**P3-03 / M0：给出检索策略映射。** 新 `off/bm25/hybrid` 明确映射到现有通道；非法类型、非法模式和越界值拒绝。新范围以 OpenAPI 为准，不改变旧 API 默认行为。

**P3-04 / M1：落实 BM25 隔离。** 禁止向量/神经模型初始化与调用；查询扩展服从同一策略；图扩展后的最终集合再次满足 token 估算预算和每模型块数。

**P3-05 / M1：记录来源与暴露。** 缺受信公开目录时，只能使用显式 `atomic_only` 配置；不能自动加载旧库。引用保留来源、revision、摘要、许可和开发暴露，不含 oracle/隐藏答案。

**P3-06 / M1：接通生成端口。** 用轻量替身验证实际 prompt 组成、英文说明、动态动作 schema、输出解码、截断和错误处理。计划只引用冻结环境声明，不新增密钥、状态或目标。

**P3-07 / M1：落实预算与取消。** 外部调用前检查取消并持久预约；失败/重试也计次数。取消/超时后停止生成并交回资源；迟到输出只留隔离日志，不发布为当前结果。

**P3-08 / M1：提供受限修复提案。** 只使用 host 提供的允许模板和实际失败依据。`affected_refs` 是提示；交 P4 重算 before/after，不能自报“语义保持”或复用旧证明。

**P3-09 / M1：联调与交付。** 同 P4/P6 跑一条 HTTP 到计划再到真实 canonical 编译的离线链，展示原始模型替身输出与编译器产物的不同来源。

M1 后再准备真实模型方案：固定样例、模型/Adapter/tokenizer、模板、调用上限、token/时间/内存预算、停止条件和验收指标；取得该轮授权后才执行。
LoRA 配置就绪、模型加载、生成完成和最终接受分别报告；本任务书不授权下载、训练、真实推理、付费 API 或服务器操作。

## 5. 不等别人也能开工的部分

用共享 `ArtifactRef`/`GenerationProduct` 样例构造端口替身，整理 backend 必需输入矩阵和稳定诊断码。
使用已有小型公开检索 fixture，编写“调用向量即抛错”的替身、空目录/坏摘要/隐藏标签过滤测试。
为正常输出、非法 JSON、错类型、截断、取消和资源失败分别保留原始输入输出；不调用真实模型证明接口正确。
不要复制第二份 schema；公共合同不够表达时提交变更给 P6，并等待共同冻结后再依赖新字段。

## 6. 向谁交接

| 接收者 | 交付内容 | 接收条件 |
| --- | --- | --- |
| P2 | 未决输入诊断、必要字段和支持边界反馈 | 不自行回答澄清；新需求只能经 P2/P6 修订确认 |
| P4 | `GenerationProduct`、实际工件、修复提案、提供器/检索身份 | 完整原始产物可读，所选后端的必需字段齐全 |
| P6 | 端口实现、错误分类、取消与资源行为、预算记录 | 单一 ctx/账本，不能残留后台推理或重复收费 |
| P1/P5 | 可展示来源和用量、替身标记、候选限制 | 不包含凭据；不包含自行声明的证明资格 |

## 7. 可检验的验收用例

| 编号 | 输入/触发 | 目标断言 |
| --- | --- | --- |
| P3-T01 | 固定已确认结构 + canonical | 产生合法动作计划；完整英文输入与实际来源记录可核对 |
| P3-T02 | 未确认、过期或歧义需求 | 调用模型前阻断；零模型调用，不猜测补齐 |
| P3-T03 | BM25 + 禁止调用的向量/神经替身 | 查询扩展与检索全程不初始化关闭通道 |
| P3-T04 | 图扩展造成超预算/同模型多块 | 最终返回集合满足预算；成本是估算时明确标注 |
| P3-T05 | off / 缺目录 / 隐藏答案来源 | off 无检索；缺目录无旧库回退；隐藏资料不进入 prompt |
| P3-T06 | 截断、错 schema、工具取消、超时 | 保留不同失败原因，原始输出不替换为编译器答案 |
| P3-T07 | 同请求重放与运行中取消 | P6 幂等只产生一次调用；P3 取消后停止发布输出 |
| P3-T08 | 修复试图删目标/增 restriction | 不作为允许模板提案通过；需求改动交 P2 |
| P3-T09 | 替身/历史回放结果 | 资格分别标明，不能获得真实证明或最终接受 |

## 8. 复现入口与最终交付

以下路径已核对存在；这些是后续开发者执行的命令，不表示本任务书已跑过测试。使用独立 PowerShell 终端，先确认依赖身份，不自动安装或下载。

`D:\sylph-tr` 是示例根，个人验证替换为自己的冻结 worktree，PYTHONPATH 指向同一副本。公共合同核验由 P6 在新工件目录保存结果；不要重复运行会覆盖历史报告且要求旧源码摘要的上一轮交付脚本。

```powershell
Set-Location D:\sylph-tr
.\.venv\Scripts\python.exe tools/testing/run_test_group.py check
$env:PYTHONPATH = "$PWD\.local\test-deps;$PWD\src"
.\.venv\Scripts\python.exe -m pytest -q tests/unit/test_rag_channel_budget_regressions.py tests/integration/test_rag_http_controls.py tests/unit/test_semantic_action_rag.py
```

新测试登记 `tools/testing/test-groups.json`，先定向后受影响分组；涉及公共领域、身份、编译或验收时由 P6 协调正式 `core/api/search`，避免六人重复抢资源。
交付端口实现、输入/输出 fixture、通道与来源表、失败/取消回归、原始日志、精确命令、源码/工件摘要和未执行清单。
新增记录放独立 `artifacts/workbench-p3-<实际时间戳>/`；不改历史冻结结果，不删失败断言，不以 skip/xfail 换通过。
完成标准：P4 能直接消费你的实际产物，P6 能统一取消和记账，所有输出仍清楚属于候选；不以模型调用成功或 RAG 命中数替代正确性。

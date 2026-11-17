# 六模块 A/B/C 比较准备合同 v1

状态：离线请求准备和一致性检查已实现；历史合成开发探针完成 9 次实际调用。另有 [RFC 非空目录检索开发探针与 A/B/C 查询预览](../development/rfc-rag-development-catalog-20260923.md)，仅验证来源隔离、主题排除、查询覆盖与检索证据，不属于正式模型质量 A/B/C。真实协议的独立质量评分和效果成本对比尚未完成。它不授予运行时准入，不签发语义保真或安全证明。

## 比较的共同条件

`evaluation/layer1_rag_comparison.py` 接收 `layer2-input/1.1` 或历史 1.0，统一升级为当前公开输入后通过生产检索入口分别生成 A（整体）、B（模块关联）、C（关联加派生问题）证据。每组固定：

- 完整六模块、共享对象、原文、未知项、宿主机械一致性诊断、候选及修改范围；
- 当前操作合同和可选公开环境；尚未生成环境的首次输入无需提供环境；
- 明确传入的公共知识快照、宿主隔离策略和代码原子算子目录；
- 模型、声明的版本、温度以及共同预算。

模型消息只包含公共 packet 和共用指令。策略字母、排序轨迹、评测分组、审核标签和参考答案留在外部记录，不能拼进模型输入。各组的检索证据可以不同；其余 packet 内容的哈希必须相同。修复案例保留同一候选和原有单步骤修改范围。

`validate_abc_comparison` 校验三组齐全、完整输入一致、来源交接绑定、检索策略、同一可见目录、共同预算及实际消息与证据对应。修改某一组后只重算最外层哈希不能通过检查。哈希不证明来源 curator 或模型身份，仍依赖宿主可信输入。

## 预算、知识范围与任务模式

查询沿用共同的 24000 字符、最多 6 个查询及现有证据条数上限。`budget` 另外记录 `max_calls_per_arm`、`max_message_chars`、`max_output_tokens`。当前准备器只强制检查实际消息字符上限；调用次数和输出 token 是后续执行器必须落实的共同限额。字符数不等于 token，也不包含提供方可能增加的封装。超过消息上限时整组准备失败，不删除六模块来凑预算。

目录必须显式传入。空数组表示只有原子算子的开发对照，报告 `knowledge_scope=atomic_only` 和 `public_knowledge_not_loaded`。公共目录中的候选仍先通过宿主来源/协议族隔离；不会回退到旧全协议库。

`model_existing` 标为 `retrieval_only_fixed_model_generation_disallowed`：可以分析离线检索结果，不能由此启动既有协议的 RAG 生成或自动修复。`synthesize_new` 也只表示适用的新协议设计范围；实际执行仍须经过原有存储审核及运行时准入。不能把离线比较文件提交为用户确认。

## 评测分组及来源

审核信息位于 `audit`，不在请求消息中：

| layer1_input_kind | 用途 |
|---|---|
| reviewed_correct | 调用方提供的经审核正确输入；annotation_status 必须为 reviewed，且提供绑定当前交接哈希的 task_scope，必需目标不能仍未解决 |
| observed_layer1 | 实际第一层输出；不能将修改后的标注冒充原始输出 |
| analyst_development | 待审分析者标注，不能作为正确输入组 |
| synthetic_fixture | 合成接口样例，必须保留 test_fixture_only |

这些是调用方提供的标签，准备器不会认证审核者或证明标签正确。实际提取未形成草稿、存在冲突或未确认时，应保留为上游停止结果，并记录已经发生的第一层成本；不能只统计进入第二层的成功样本。

任务充分性只检查声明范围内的机械完整性，不证明任务范围完备或解释忠实。新增的 D 缺口查询不改写本合同的 A/B/C 含义；新公共提示与历史请求也需按版本分账，详见 [缺口检索与审核 v2](gap-aware-rag-and-review-v2.md)。

共用 `layer2_input` 构造器现明确拒绝公开环境中的 `security_goals` 字段。用户公开目标仍保留在六模块和原文中；宿主私有环境目标不能借 `environment_public` 名称进入模型上下文。

## 可执行入口

从仓库根目录运行：

```powershell
python tools/evaluation/prepare_layer1_rag_comparison.py --spec <spec.json> --output <新的输出目录>
```

spec 的闭合顶层字段为 `case_id`、`model_input`、`model_config`、`budget`、`audit`、`trusted_catalog`、`host_manifest`、`task_id`。后两项应同时提供；明确仅用原子算子时同时为 null。输入应来自本地宿主材料，不能把客户端提供的 manifest 当作生产授权。

可选 `document_analysis_revision: "1.1"` 使三路统一使用[公共卡正文投影](../development/public-card-document-projection-20260924.md)；省略时仍为历史 1.0。它只改变公共卡的排序文本，不能改变任务准入或把待审开发卡升级为正式知识。比较校验拒绝三路排序版本混用。

始终输出 `comparison.json`。只有 `synthesize_new` 离线实验才另输出 `A-request.json` / `B-request.json` / `C-request.json`；`model_existing` 只保存检索比较，不导出可直接提交的生成请求。comparison 含审计材料，只可作为实验记录；request 文件也不是运行时准入凭据。命令不调用模型或证明器，已有输出目录会被拒绝，防止覆盖历史实验。

## 离线模型执行与结果复核

准备文件确定后，可在**新协议设计**任务上运行：

```powershell
python tools/evaluation/run_layer1_rag_comparison.py --comparison <comparison.json> --output <新的运行目录> --repetitions 1 --validation-row <宿主样本行.json>
python tools/evaluation/run_layer1_rag_comparison.py --verify-output <已有运行目录> --validation-row <同一宿主样本行.json>
```

非空公共知识目录还必须提供 `--host-manifest <固定目录.json> --task-id <任务ID>`，以复核同一协议族隔离策略；`--validation-row` 仅供宿主机械评分，不进入模型消息。入口拒绝 `model_existing` 生成、超过 `max_calls_per_arm` 的重复次数和旧输出目录。每次调用前写入预约记录，调用后保存原始响应与提供方台账；中断时留下部分记录，不自动重放。执行器只发送准备好的公共消息、合同及共用模型参数，没有生产工作流或证明器调用。

当前 CLI 只执行 DeepSeek 适配器：其请求明确传递准备时固定的输出 token 上限。Codex CLI 适配器目前没有在此调用路径传递该上限，因此可以准备离线请求，但不能用于这份同预算实际生成对照；待适配器落实并留存可核对的预算证据后再开放。

结果采用 `sylph-tr.layer1-abc-run/1.0`：逐组记录实际响应、格式校验、任务机械检查、提供方报告的模型名、token 用量和耗时；失败调用没有可核实用量时计入 `usage_missing`，不能把成本写成零。入口另核对传输层保存的请求是否确实包含相同公共消息、**固定格式指令和操作合同**、模型名、温度与输出上限；额外夹带私有评测内容的格式指令不能被标为一致，未能核对时 `wire_requests_verified=false`。`reported_model_consistent` 检查返回模型名是否与共同请求一致，仍不能认证权重版本。`--verify-output` 会从保存目录重新读取准备文件、报告、逐次台账、原始响应与传输层请求，检查绑定和请求一致性；篡改保存的请求会失败。调用时须提供与运行时相同的宿主样本行；非空知识目录还须提供相同的宿主 manifest 与任务 ID。它复核记录完整性，不作独立质量裁决。机械通过只说明现有编译/边界检查通过；语义保真和协议安全未由此验证。无精审真实样本和独立质量裁决时，报告固定不宣称 C 有稳定优势，也不改变默认 A。

## 2026-09-22 的实际准备结果

`artifacts/layer1-handoff-20260922/abc-preparation/` 保存 5 组、15 份请求：3 组既有合成生成/修复/澄清样例，2 组 RFC 片段的待审分析者标注。后二者仅作离线检索比较。每组共同使用 deepseek-chat 的声明配置、1 次调用/组上限、150000 消息字符上限及 12000 输出 token 上限；没有实际调用该模型，版本字段为 null，不声称验证了执行模型身份。

实际消息长度：合成生成 84685–84819 字符，修复 89243–89377，澄清 78601–79111；TOTP 片段 63765–63772，DPoP 片段 55110–55155。原子算子排序存在差异，但不能由此推断生成质量。

报告还单列此前两份真实第一层输出，均因未确认及引用冲突停止在第二层之前，保留真实第一层 token 和耗时。正确精审真实输入数为 0；本次准备新增模型/证明器调用均为 0。尚缺经审核的真实输入、经过审核的公共知识快照、符合任务模式准入的实际模型对照及独立质量评价。继续利用现有协议材料推进提取、检索和交接，不要求用户为了测试另外编写协议。默认策略仍为 A。

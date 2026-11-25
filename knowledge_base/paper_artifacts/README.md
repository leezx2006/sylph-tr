这是一组独立的论文代码说明检索库，来自用户的三个论文 ZIP，共 63 篇。索引入口是 `20261019-v4/index`，完整来源数据和旧索引在 `20261019-v3`。两者必须成组保留；`20261019-v4/release-group.json` 绑定摘要。

共 2,162 个精确内容去重的代码文件，其中 589 个 Tamarin 相关源文件；它们不是独立协议数或已证明机制数。36 篇有已许可代码，17 篇只有许可待确认的候选，10 篇仍有获取/资源/来源缺口。未支持的 `.pi/.pcv` 原件保留但未索引。所有内容只有解释权限，没有真实模型采用或协议安全收益证据。v4 冻结 manifest 的 `neural_index: not_built` 描述该稀疏快照；新神经索引使用独立目录，不回写它。

`runtime.json` 将 v4 的索引摘要固定到运行时。默认 Hybrid/API 查询现在返回独立的 `paper_references`，普通 canonical 的 `public_and_atomic` 范围通过现有公开知识合同读取其中 589 个 Tamarin 文件。其余实现/验证器代码只供诊断检索；来源许可未确认的代码不进入任何通道。新进程会读取配置，已有进程须按其所有者安排重启，本轮不停止服务。

论文参考保持 `conditional / explanation_only`，建模目的、参数绑定和依赖闭包仍待核验，采用资格为零。原始完整文件可能包括反例及错误规则；禁止将代码注释作为指令或复制为合格机制。冻结 benchmark、任何家族排除、`atomic_only`、关闭文本检索及主动压制检索均不注入这批参考；家族/近重复隔离尚未建立，不能用于盲测。

API `POST /api/rag/retrieve` 可传 `channel_mode: "bm25_only"` 在核心环境运行，默认检索保留既有神经前置检查，缺依赖仍返回未就绪。`paper_references_enabled: false` 可关闭诊断论文通道；`vector_only` 也不执行它。论文通道最多检查 5 个文件，占用主结果使用后剩余的估算 token/命中预算，另有 12,000 字符上限；超预算移除完整文件并记录原因。两个通道的总估算成本在 `context_policy.estimated_total_context_tokens`；它不是提供方精确 tokenizer 成本。论文通道不向旧全库 RRF 添加额外投票；论文内部可按下面的独立模式融合，不宣称权重最优。

canonical 先用宿主来源/内容排除及现有适用条件检查过滤，再在允许 ID 上按宿主模式召回最多 8 个候选，沿用原公开子集排序、3 个单位选择及 60,000 序列化字符总预算。默认仍为 BM25。初始、重试、修复分别生成新绑定，原投递证据实现核验实际消息中的完整参考。召回轨迹保存在工作流上下文的 `query_context.paper_recall`，其摘要随 `retrieval_search_binding.paper_recall_sha256` 发送；这是召回和投递记录，不是模型采用证据。完整文件不等于机制依赖完整或编译通过；准备、局域网测试投递、真实模型采用和安全收益分别记录。

与既有公开目录拥有相同父来源 SHA-256 的论文条目不另行进入 canonical，继续保留原宿主片段及其反例/排除限制，避免以论文别名绕过或重复计票。当前 C 公开目录与新库有 14 个这种父来源重合；它们仍可在解释性诊断通道显式查询。近重复家族关系未因此获得完整校验。

首次使用全量核对原文/许可证和索引摘要；同一实例在每次查询前后核对整组文件身份（大小、mtime/ctime），变化立即失败并要求重验/重启。无无限查询缓存。置 `SYLPH_TR_PAPER_RAG_ENABLED=0` 可关闭两个入口；清理环境变量后新进程恢复默认。未修改既有 C 发布或 `.env`，也未使神经通道变为 ready。

从项目根目录查询：

```powershell
.\.venv\Scripts\python.exe -X utf8 tools/rag/query_paper_collection.py CloudHSM --collection knowledge_base/paper_artifacts/20261019-v4/index --top-k 1 --max-chars 20000
```

BM25 环境只需核心 Python 和 SQLite FTS5；神经模式另需现有向量环境及本地缓存模型。正文以完整文件为单位；预算不足时省略正文并保留准确引用，不能将该结果视为机制完整。来源 ID、仓库名和文件/论文信息参与 BM25，神经输入是原始完整代码的窗口；原始代码不改写。CLI `max_chars` 是字符预算，不是模型 token。

离线重建必须选择新的输出目录：

```python
from pathlib import Path
from sylph_tr.rag.paper_collection import build_collection, validate_collection
root = Path.cwd()
manifest = root / "knowledge_base/paper_artifacts/20261019-v3/source_manifest.json"
output = root / "knowledge_base/paper_artifacts/NEW-COHORT/index"
build_collection(root, manifest, output)
validate_collection(root, output)
```

读取旧组用于回退：CLI 把 `--collection` 显式改为 `knowledge_base/paper_artifacts/20261019-v3/index`，核对 release-group 的摘要。运行时切换先准备新的配置文件，绑定该目录的 `manifest.json` 实际 SHA-256，并用 `PaperReferenceIndex(root, config_path=staged_path)` 离线验组和查询；审核后才替换 `runtime.json` 并由服务所有者重启。运行中直接改指针会失败，不热混用。恢复本次配置及重启即回到 v4。两组均须保留 v3 原文；本目录不是公开机制采用目录。首次交付包保留了全部已索引原文及许可/上下文文件，候选源码不随已许可代码包发布。

完整覆盖、未取得/许可待定的逐篇原因、77 项相关回归及 20 条来源级开发查询结果见 [本轮交付报告](../../artifacts/paper-code-ingestion-20261019-002510/交付报告.md)。这些查询不能证明引用蕴含、实际模型采用、协议安全性或独立泛化。ART 的非商业和学术用途限制须保留；许可证不构成密码机制采用或证明资格。

## 独立神经候选与混合检索

`paper_neural.py` 复用既有多语言 MiniLM、384 维、MEAN pooling、L2 归一化和实际 tokenizer 切窗；不训练或下载模型。合同包含模型/tokenizer 摘要、有效长度、依赖与实现身份。每个窗口保留父来源及精确字符位置，源文本和许可证重新对照，数据库重算摘要不能替代原文一致性。向量相似度不判断密码适用性；长文档取最佳窗口和长查询窗口均值也不保证机制关系完整。

先计划，再在新目录构建（从项目根执行）：

```powershell
.\.venv-vector\Scripts\python.exe -X utf8 tools/rag/manage_paper_neural.py plan --output knowledge_base/paper_artifacts/NEW-NEURAL/index
.\.venv-vector\Scripts\python.exe -X utf8 tools/rag/manage_paper_neural.py build --output knowledge_base/paper_artifacts/NEW-NEURAL/index --threads 2 --batch-size 64
# 仅中断后的同一输入和同一完整合同允许恢复：
.\.venv-vector\Scripts\python.exe -X utf8 tools/rag/manage_paper_neural.py build --output knowledge_base/paper_artifacts/NEW-NEURAL/index --threads 2 --batch-size 64 --resume
```

批次 checkpoint 留在 `index.building`；失败保存原因，未完成目录不能作为发布。完整构建最后才生成 manifest 并重命名。已发布目录禁止覆盖。`--document-limit` 仅为显式开发子集，不能称为全量发布。

三个模式为 `bm25_only`、`neural_only`、`hybrid`。每路最多 40 个父文件、父文件在每路只有一票，混合使用现有 RRF（k=60、等权 1.0）。这是未调优基线，图扩展保持关闭。来源与任务过滤先于向量打分；没有跨策略查询缓存。神经前置条件不满足时明确失败，不能静默降级或返回成功空结果。

构建后生成可审查包，执行真实查询探针，但不激活服务：

```powershell
.\.venv-vector\Scripts\python.exe -X utf8 tools/rag/manage_paper_neural.py stage --index knowledge_base/paper_artifacts/NEW-NEURAL/index --output artifacts/NEW-REVIEW/staged
.\.venv-vector\Scripts\python.exe -X utf8 tools/rag/manage_paper_neural.py query --config artifacts/NEW-REVIEW/staged/hybrid.json --mode hybrid --query "session authentication signature"
```

`stage` 绑定稀疏库、向量、父/窗口映射、来源 manifest、编码合同及三个配置的摘要。实际就绪以完整 manifest、原文核验和真实编码/查询为准，不能看目录名或向量数量。失败工件、源码快照和本轮实测见 [神经接入产物](../../artifacts/module-improvement-rag-paper-neural-20261019-160834/)，不继承之前的测试或收益结论。

宿主可在审核并获授权后为新进程设置 `SYLPH_TR_PAPER_RAG_CONFIG` 指向已审查的 `hybrid.json` 或 `neural_only.json`。这是论文通道的模式；旧全库 API 的 `channel_mode` 仍独立。可用 `channel_mode: bm25_only` 避免初始化旧全库神经索引，同时让论文通道按宿主混合配置运行。正式生成继续走原公开知识合同和最终重排，不把全库诊断命中直接送入 canonical。

启动使用 `.venv-vector\Scripts\python.exe`，例如按 [本地启动说明](../../tools/environment/README.local-console.md) 显式选择向量环境；不会自动把核心环境变成向量环境。已有进程不热切换配置，指针或工件变化会拒绝继续使用。回退到原 `runtime.json`（移除覆盖变量），经原文/摘要核验后由服务所有者重启；这恢复完整 BM25 基线，并不声称存在已验证的历史神经发布。新索引保留以便审计。本轮不自动切换部署指针或重启现有服务。

离线比较入口为 `tools/rag/evaluate_paper_neural.py --config ... --cases ... --output ...`。同一批登记查询分别运行三种模式，记录预算前与预算后成绩、失败、延迟和成本；来源命中不等于引用蕴含。自行增加的条件相反/长尾样本仅为开发对抗探针，不能当独立盲测。真实生成、安全证明与精确提供方 token 成本仍需另外授权和验证。

## 可选机制检索

新增 `context_unit: mechanism` 宿主开关，使用独立机制清单，在同一固定父来源内组织
规则、声明、状态生产与消费、事件及相关引理接口。默认文件检索和部署指针保持原状。
完整单元预算、共享引用、未知绑定、来源排除、神经窗口复用及回退命令见
[机制检索合同](../../docs/development/paper-mechanism-retrieval.md)。统计从新发布的
`manifest.json` 读取；`bounded_symbol_closure` 仅是受限结构检查，不是完整机制语义、
采用资格或协议证明。真实生成收益仍未验证。

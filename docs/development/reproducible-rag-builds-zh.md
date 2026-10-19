RAG 索引的来源和重建合同
========================

2026-10-17 的窗口编码、公开参考子集、成组部署及实测边界见 [RAG 改进合同](rag-upgrade-20261017.md)。本页继续保留冻结治理快照和旧索引的重建口径。

2026-10-18 的分环境就绪、真实索引不变量、失败构建及本地 wire 核验见 [模块闭环记录](rag-module-readiness-20261018.md)。C 的向量数量完整不代表当前编码合同可运行，正式切换前必须重新执行 preflight。

仓库分发的治理 v2 快照是冻结输入。当前治理构建器输出 schema 3.0，必须选择新目录；它拒绝覆盖现有 `knowledge_base/governance`。新构建不应与旧快照逐字节相等，也不能继承旧的本地证明资格。

默认 `distributed_projection_v1` 仅依赖已分发 models/templates、来源注册表及明确绑定的 census/benchmark 清单。它不读取可选源码 checkout 或零散证明日志，故这些文件的增删不会改变构建。结构投影的 hash 不声称是原始源码 AST：`normalized_ast_sha256` 为 null，`raw_source_verified=false`，manifest 记录 projection 数量及诊断。已存的验证标签只是历史来源声明，不能授权当前候选被接受。

`raw_source_v1` 则要求每份原始源码存在、处于仓库范围且字节 SHA 与 catalog 完全相同。缺文件或不匹配会明确失败，不会降级到结构投影。该模式不得读取隐藏 oracle。

在仓库根目录执行（以下只构建派生产物，不运行证明）：

```powershell
python tools/rag/build_knowledge_governance.py --output .local/governance-v3 --build-profile distributed_projection_v1
# 只有原始输入已完整、准确恢复时才选择：
python tools/rag/build_knowledge_governance.py --output .local/governance-v3-raw --build-profile raw_source_v1
```

这些命令不会自动切换正在运行的治理库。新库需要匹配的 model-level/graph 索引和独立部署核验。当前运行库继续使用冻结分发快照，并在检索结果中将旧本地证明资格降为 needs_revalidation。

Model-level SQLite 的二进制布局受 SQLite 运行时影响。构建 manifest 同时记录当前文件 hash、SQLite 版本和规范逻辑记录 hash；回归比较所有表/字段/记录，并要求同一运行时的两次构建文件相同。不能把跨 SQLite 版本文件 hash 不同误判成逻辑记录变化。

神经索引部署
------------

`SYLPH_TR_RAG_RELEASE` 优先选择已经校验的整组资源。未配置该指针时，`SYLPH_TR_VECTOR_STORE_ROOT` 显式指定本机重建目录，未提供时使用默认目录。历史索引对照应显式设置空的 `SYLPH_TR_RAG_RELEASE`，避免被工作区 `.env` 指针覆盖。Hybrid 仅在实际启用神经通道时验证、加载该资源，BM25-only 不初始化神经模型。

启用时除了冻结编码器/来源合同和派生文件 hash，还逐条从固定 JSONL 重建 metadata，对比文档顺序、身份、来源、正文、权限及信任列。即使修改 metadata 并重算本地 manifest hash，内容或策略不一致仍被拒绝。

```powershell
python tools/rag/validate_vector_store.py --root D:\sylph-tr\.local\vector-deployment\neural-store
```

`metadata_source_bound=true` 只证明 metadata 对固定输入的一致性；`vector_embedding_attested=false` 表明没有独立证明每个浮点向量确由模型计算。宿主本身可同时修改程序和受信输入的攻击不在此文件一致性检查的保证范围。

旧 obligation 路径
-----------------

book 内容统一从 hash 绑定的当前分发 JSONL 使用经治理授权的投影；原始 checkout 是否存在都不会授予或覆盖能力，manifest 的 local_path 也不能绕过该限制。当前分发的 book 只授权 interpretation/completion，不能升级成 generation：默认 generation 不加载这些示例，解释教学场景需明确传 `capability="interpretation"`。stats 报告实际能力、投影块数与缺失源码目录。

这与 canonical 工作流的受信公开目录配置不同；本改动不配置该目录，也不加载退役 semantic-v3 库。canonical 缺受信公开配置时仍仅提供 atomic_only。

测试和CI
--------

Vector 正式入口现在运行全部独立模块后汇总失败，保留非零退出码。原版 GraphRAG 开发查询清单已从本地 Git 按原字节恢复；缺少该输入的部署仍应明确失败。

CI 对 Core/API/Search 使用独立矩阵任务，对 Vector 校验分发来源并构建临时派生库，对前端运行类型、零警告 lint 和含构建的测试。本文不声称尚未推送的工作流在 GitHub 已执行通过。

真实 Tamarin 组仅由显式手动输入在已配置 Windows WSL2 runner 上运行，首先调用 `tools/environment/check_proof_runtime.py`；该探针仅核对身份及真实内存限制，不执行证明。不受支持的环境让 job 失败，不能靠跳过资源检查获得成功。真实证明结果也不替代最终独立语义保真。

# RAG 审计修复与复现（2026-10-17）

本轮对应 `.local/rag-audit-20261017/issue-register.md` 的 01–35。工作产物位于
`.local/rag-remediation-20261017/`，逐项状态见 [01–35 台账](rag-remediation-20261017-status.md)
及 `issue-status.json`。这些资料区分已修复缺陷、
已测能力、设计风险及未验证端点；不把编码覆盖、来源许可或测试通过当作协议正确性。

## 适用条件与权威边界

`public_knowledge.py` 在来源/任务过滤后、相关度排序前执行适用条件检查。
`advisory_binding.py` 读取现有 `typed_atomic_contract` 的真实 ports、类型、所有者及静态约束，
并用 `validate_signature_atomic_application` 检查完整绑定，不另定义密码操作语义。

- 签名不能绑定共享密钥，也不能由别的密钥声明分别满足类型与理论条件。
- 线性消费、持久读取及状态访问角色必须与宿主合同一致。
- 多把同类密钥没有实际绑定时保持待定；完成静态绑定后按实际密钥实例检查泄露范围。
- `preconditions`、`negative_conditions`、`state_effects`、`inputs`、`outputs`、`abstractions`
  中非空但未执行的要求都会形成明确待定项，不会因字段存在就成为已满足条件。
- 完整静态绑定格式为 `ir_operations=[{operator_id,role_id,operation}]`，其中 operation 使用
  当前宿主的真实字段。静态检查不能证明完整计划的可用性、依赖、生命周期或安全目标；
  `contextual_plan_and_dependency_validation` 保持待定。本轮没有新增机制采用资格。
- `assumptions.role_id` 沿用密钥所有者选择语义，`ir_operations[].role_id` 是执行者；
  Bob 验证 Alice 公钥签名由宿主端口合同判定，不要求二者相等。状态访问角色也由实际
  绑定操作的宿主合同检查，未绑定时不从密钥所有者字段猜测状态访问者。
- v1 知识仍可作为历史解释参考，缺少当前绑定不能获得当前机制建议权威。
- 已自动投影的历史参考若缺少来源语境，需要重新校验，不能因回退版本重新进入生成。

检索始终是建议。用户需求、攻击者模型、源语义、安全目标及严格验收由原宿主合同控制。
没有修改这些合同来让建议通过。

## 来源语境、反例及隔离

公开构建器从现有宿主授权和许可证记录出发；缺少资格的来源不会因成功下载而获准使用。
它不声称人工审核或语义审核。

`reference_context.py` 保存同源文本中的完整相邻说明及有界声明，并记录精确位置与摘要。
明确的派生失败说明只能触发保守隔离，缺少失败说明不会被解释为正面机制认证。
`invalid_hash_inversion_attempt` 的原文警告得到保留，反例只保留解释权限，不参与生成或修复建议。
未知建模目的仍为 unreviewed / explanation_only。

公开政策还把宿主已记录的 exact/normalized/semantic 重复簇作为保守隔离关系
`isolation_peers`：排除任一来源/家族/摘要/文档会传播至其同组成员及派生参考。
该关系不是来源派生关系，也不证明协议语义等价；不使用它授予任何来源权限。
未被现有聚类识别的改写仍可能漏检，不能宣称已消除全部近重复泄漏。

`restore_pinned_sources.py` 按现有提交与文本摘要恢复来源，记录原始字节摘要与现有文本投影摘要。
HTTP 错误、超过大小限制、无支持的固定身份及摘要不匹配都保留为阻断项。
`pack_recovered_sources.py` 将已核对的文本写入不可变 SQLite，避免每次请求扫描数千个零散文件。
原始取得回执保留；封装存储不增加信任。

## 上下文包

`ContextPackager` 使用同一路径及同一来源摘要恢复声明、规则和引理单元。恢复单元携带原文
字符偏移、行号和内容摘要，重复声明名保持歧义，不选择一个冒充唯一映射。
缺失依赖、超预算的完整单元、混合/破损文本及剩余搜索前沿分别记录。
来源中缺失的字节不会由别名或近重复模型补齐。

表面检查、宿主静态端口检查、编译、非空执行及完整目标证明分别报告。
包内根片段装入预算不等于机制可采用，`mechanism_adoption_eligible` 仍为 false。
已知破损包不能作为组装后的代码上下文返回。

成本报告区分词法估计、字符和 UTF-8 字节。当前没有已核实的生成模型 tokenizer，因此真实
生成 token 数与误差上界为 null；字符预算只约束序列化 RAG 上下文，不是完整请求的 token 上限。
超预算按完整单元/完整公开文档移除，实际送达指导项与文档同步移除。

## 编码与排序

最终编码合同为 `sylph-tr.encoding-windows/5.0`，保留冻结的 v2、v4 读取路径。
新合同绑定实际 tokenizer 文件、128 的有效长度、模型权重、pooling、L2 归一化、依赖版本、
投影/切块实现及辅助模块摘要、查询聚合实现摘要。v5 进一步绑定 FAISS 版本、向量构建
函数实现及 Python/平台身份；完整合同变化后再次独立编码，旧向量没有被重新标记。

在原始父投影后加入来源规则接口表示，保留前提、事件、结论和观察到的 fact 参数数量。
所有窗口重新编码，新版本在独立目录构建。其保证是有界输入覆盖和可追溯接口，不能据此
推断编码器理解了密钥归属或跨窗口约束。v4 的开发对照作为中间证据保留，不能替代 v5 的校验。
编码父数据仍是冻结的分发投影；恢复的完整来源用于精确回查及上下文依赖恢复，
本轮没有把 1,961 份完整来源另行重新投影为向量父数据。分发片段中原已缺失的语义
不能由窗口覆盖补回，仍需完整来源及目标检查。

长查询窗口均值和文档最佳窗口策略仍需更广泛的条件负例评测，本轮没有凭直觉替换它。
排名缓存改用只读 NumPy 数组，最多 8 个查询；查询与关闭采用一致锁，空输入和过长输入
在编码前拒绝。直接打开向量库也检查 metadata 摘要，不能只依赖向量数量相等。

检索可显式选择 `legacy_guardrail`、`independent_hypotheses` 或 `raw_only`。
独立假设保留各自查询及摘要，同一引擎的变体只贡献一次，不因假设数量重复投票。
独立模式不强制模板或主要图种子占位；图之后统一应用来源、去重、数量及预算限制。

开发对照出现取舍：独立模式在 24 题集的 MRR 更好，但旧 10 条中文题的 Top-1 降为 90%。
因此它没有通过替换统一默认策略的证据门槛。统一权重未产生额外收益，不更改原权重；
图扩展继续默认关闭。全部实测及最终发布选择以本轮机器报告为准。

## 发布与健康

发布合同 v4 将稀疏、模型目录、模板、治理、治理输入、原始索引输入和统计清单复制到
版本自己的 data_root；神经库、公开快照及来源文本库作为不可变绑定组件引用。
版本也复制并绑定编码器权重及 tokenizer，不依赖会被覆盖的全局静态索引或模型缓存。
FastEmbed 还会读取快照的 `files_metadata.json`、`refs/main` 和对应 tree 元数据；
最终发布同时冻结这些文件。早期仅复制五份编码文件的 B 草案在首次查询后产生新文件，
已被完整回归拒绝，保留失败证据；不能仅凭单次查询成功将其部署。
v3 保留受控读取，最终发布使用 v4；早期 v2 试建发布不包含完整治理依赖，未激活，不能用于部署。

创建发布时执行完整父数据及窗口回查，并检查治理、模型目录和图版本一致性。通过回执
绑定校验器代码与向量清单，运行时仍核对组件身份、权重、tokenizer 与编码合同；
校验器或清单不一致会回到完整检查。没有把全库重建校验重复放在热请求路径。

健康状态分别报告索引、编码器查询、全库检索、公开目录、显式阶段权限与实际入模证据。
监控存活可使用 `/api/health?probe=liveness`，只观察已有初始化状态，不加载编码器、不运行查询；
它不声明检索 ready。`/api/health` 与 `/api/rag` 继续执行真实的、带缓存的检索探针。
目录 ready 不等于目标兼容、机制可采用或模型已经使用了知识。
canonical 准备政策时也检查已加载发布的完整性，不依赖全库检索是否被调用。

回退校验目标发布，不要求损坏的当前发布先通过校验。切换只修改 `.env` 的 RAG 指针，
不停止服务或已有任务。已加载进程仍需要在任务空闲时重启；新进程验证与运行中服务更新
是两个不同结果。

## 复现命令

输出路径必须选择不存在的新目录，不能覆盖已发布的历史产物。

```powershell
# 按宿主已有资格恢复固定版本，并封装已匹配的文本
./.venv/Scripts/python.exe tools/rag/restore_pinned_sources.py --all-authorized --output .local/my-rag/sources
./.venv/Scripts/python.exe tools/rag/pack_recovered_sources.py --manifest .local/my-rag/sources/manifest.json --output .local/my-rag/sources-packed.json
./.venv/Scripts/python.exe tools/rag/build_public_rag_snapshot.py --output .local/my-rag/public --recovered-manifest .local/my-rag/sources-packed.json

# 向量环境；内存紧张时优先用小批次与一个 worker
./.venv-vector/Scripts/python.exe tools/rag/build_windowed_vector_store.py --output .local/my-rag/neural --model-cache knowledge_base/vector_store/model_cache --batch-size 32 --workers 1 --threads 8
./.venv-vector/Scripts/python.exe tools/rag/manage_rag_release.py create --release .local/my-rag/release.json --vector-store .local/my-rag/neural --public-snapshot .local/my-rag/public --model-cache knowledge_base/vector_store/model_cache --recovered-manifest .local/my-rag/sources-packed.json

# 读取清单统计不需要启动编码器；运行时探针需要向量环境
./.venv/Scripts/python.exe tools/rag/report_rag_release.py --release .local/my-rag/release.json
./.venv-vector/Scripts/python.exe tools/rag/check_rag_runtime.py --release .local/my-rag/release.json --output .local/my-rag/runtime.json
./.venv/Scripts/python.exe tools/rag/manage_rag_release.py activate --release .local/my-rag/release.json
./.venv/Scripts/python.exe tools/rag/manage_rag_release.py rollback --release .local/my-rag/release.json
```

启动继续使用 `tools/environment/start_local_console.ps1 -RuntimeProfile core|vector|auto`。
core 可准备受信公开参考，完整神经检索需要 vector 环境；不自动安装依赖或重启已有服务。
v5 查询要求 Python/平台及合同列出的依赖身份一致；环境变化后应在新目录重建，不能给旧向量改标签。

最终产物的本机选择及回退以 `rollback-drill.json` 记录为准。候选 C 使用 v5 编码，
基线 A 使用冻结 v2 编码；B 是 v4 的中间对照，首个 B 草案因缓存元数据缺失被拒绝。
不同神经索引和各自拥有的静态数据/编码器副本可以用以下工具进行真实指针演练：

```powershell
./.venv/Scripts/python.exe tools/rag/exercise_release_rollback.py `
  --release-a .local/rag-remediation-20261017/release-A.json `
  --release-b .local/rag-remediation-20261017/release-C-final.json `
  --environment-file .env --output .local/new-rollback-drill.json
```

演练要求独立发布组和不同向量文件，按 A→C→A→原指针执行，并核对 `.env` 原始字节。
另在隔离的指针文件中测试损坏出站清单的回退和半成品清单拒绝，不修改真实发布文件。
如最终选择 C，由本轮备份链可先 `rollback --release .../release-C-final.json` 回到 A，
再 `rollback --release .../release-A.json` 回到演练前指针。已经加载的进程不会热切换；
工作树的治理修改也不会自动撤销冻结发布，须受控发布和空闲时重启，不能把指针变更报告为服务已切换。

## 证据与未验证项

已完成的对照使用相同分发父数据和固定预算，结果只支持对应样本：

|检查|修改前或比较条件|本轮结果|范围|
|---|---|---|---|
|编码输入|历史单前缀输入：31,425 块中 24,295 超限（77.31%）；本轮基线 v2 已有 279,706 窗口、164,109 向量，窗口零截断|v5 实际构建 308,897 窗口、190,795 独立向量；独立扫描及逐窗来源校验一致|追加规则接口；不把历史截断修复归为本轮新收益|
|依赖恢复|43 次根包出现（32 个不同根），182 次未解源单元、6 次破损单元出现|0 次未解源单元、2 次破损；破损包拒绝返回|每包 6,000 词法预算，不是统一全局预算|
|固定来源|来源分散或缺失|宿主授权的 1,961/1,961 份文本匹配既有摘要，封装约 84 MB|恢复不增加许可或语义资格|
|公开参考|57 条均为普通解释投影|56 条未知解释参考、1 条隔离反例，机制采用资格为零|不自报人工审核|
|路由消融|legacy：24 题 R@5 18.75%、MRR 0.1597|独立假设 R@5 20.83%、MRR 0.2083；中文 10 题 Top-1 90%|独立模式未通过默认替换门槛|
|A 组无图/启图|旧 v2 窗口、当前来源与治理、相同 24 题|R@5 18.75% / 16.67%，图继续默认关闭|开发集，未声称独立泛化|
|修改前源码／最终 C|27 个已保存 RAG 模块覆盖，原索引输入哈希一致，24 题无图 R@5 20.83%、MRR 0.1597|最终 C R@5 18.75%、MRR 0.1597；启图 R@5 均为 16.67%|来源、预算相同；其他模块仍为当前工作区，不是完整历史 checkout|
|最终本地并发|A/C 各 12 查询，1/2/4 并发，构建及测试组结束后运行|结果与各自串行一致、失败为零；C 单并发 P95/P99 7.49s，四并发 13.24s，吞吐 0.486→0.667 次/s|12 样本的最近秩 P95/P99 均为最大值，不代表生产尾延迟|
|排名缓存|修改前 v2、8 项缓存，Python 对象图约 152.24 MB|当前 v2 数组 payload 15.75 MB；最终 v5 为 18.32 MB，8 项|数组 payload 不含少量容器开销；不是整个进程内存|
|RAG 探针|同样当前代码的 A：冷探针 8.99s、缓存 0.049s|C：9.16s、0.037s；完整查询后发布仍可验证|历史 65.96s 属另一阶段条件，不作严格同机因果加速结论|

g16 是无图召回差异例：词法上下文估算从 5,578 增至 5,955，返回文档从 8 个变为 3 个，
该题 Recall@5 从 1.0 降至 0.5。源依赖恢复后需要更多预算；这不是可以隐藏的质量提升。
未通过删掉必要依赖、放宽表面检查或调整 gold 来恢复分数。

实际测试范围：

完整分组的执行入口如下；各组使用独立命令运行，失败不会被后续组的成功覆盖。
定向回归覆盖的模块和原始结果另外保留在本轮日志及文件清单中。

```powershell
./.venv/Scripts/python.exe tools/testing/run_test_group.py check
./.venv/Scripts/python.exe tools/testing/run_test_group.py core
./.venv/Scripts/python.exe tools/testing/run_test_group.py api
./.venv/Scripts/python.exe tools/testing/run_test_group.py search
./.venv-vector/Scripts/python.exe tools/testing/run_test_group.py vector
```

- `final-boundaries-all.log`：248 项及 5 个子测试通过；`final-health-integration.log`：6 项通过。
- `vector-group-C-final.log`：完整 14 模块，61 项及 3 个子测试通过；A 组同样通过。
- `core-group-frozen.log`：3,351 通过、59 失败、9 错误、62 个子测试通过。
- `api-group-isolated-final.log`：925 通过、12 失败、1 跳过、2 个子测试通过。
- `search-group-final.log`：169 通过、2 失败、12 个子测试通过。

完整组之后的角色及健康缓存修正由上述定向测试覆盖，未将局部通过描述成完整项目通过。
源覆盖重放中，core 的 62 个独立失败／错误用例两侧均为 51 失败、11 通过；
API 最后 12 个失败用例均为 6 失败、6 通过；search 两侧为相同 2 项失败。
RAG 假仓库夹具现明确关闭继承的生产 release，主动污染环境的 46 项传输测试通过。

本轮运行源码、发布、索引与回执保存在 `.local/rag-remediation-20261017/`。
`context-recovery-final.json` 是同样 43 个根片段、每包相同预算的依赖恢复对照，
不能与全局预算检索结果混为一谈。`calibration-cohort-v3/` 保存预先记录的开发路由/权重消融。

没有新增真实模型调用。两任务三条件仅准备请求，实际传输、成功候选、语义保真、非空执行
和目标证明都不能由准备消息或传输替身补齐。Tamarin 环境仍未证明硬内存约束，
本轮生成对照的协议目标证明调用为零。项目 API 测试中的本地 Lean 接口检查按测试范围报告，
不计作 RAG 生成或协议安全性收益。
按家族/来源/近重复联合分组仍无法形成独立盲测，因此不报告未知协议泛化成绩。

新增盲测任务需要先冻结来源仓库、固定版本、内容摘要、许可与宿主资格，以及家族和
近重复排除关系；由独立人员在调参前写出需求和协议/性质/机制相关性标注。
每项需求须明确身份、密钥与注册、会话、状态、消息、事件参数、泄露时点、等式与目标强度。
评测答案和验收见证保持在检索及生成范围之外。实际提供这些数据之前，现有开发题不得改名为盲测。

完整 core 首次执行含其他语义合同/夹具失败，已用保存的修改前 RAG/API 模块做源码覆盖对照；
具体范围及当前/基线同项失败以日志为准。这个对照不是完整历史 checkout，也不是证明实验。
不为消除这些失败而更改本任务之外的安全验收规则。

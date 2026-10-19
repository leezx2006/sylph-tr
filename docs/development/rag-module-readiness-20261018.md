# 神经检索就绪、发布完整性与投递边界（2026-10-18）

本轮原始证据入口为 `artifacts/module-improvement-rag-20261018-141509/`。`baseline.json`、源码 ZIP、每条 `*.command.json` 与日志绑定本轮工作区字节。上轮 4622 项通过不是本轮结果；最终测试范围见本轮 `交付报告.md` 和 `final-report.json`。测试期间检测到其他任务写入的文件，保留这些工作，以新的源码快照重新绑定最终回归；不得覆盖或归为本轮修改。

## 能力需要分层判断

API `.venv` 没有 fastembed/onnxruntime/faiss，神经通道报告 not_ready。已有 `.venv-vector` 可运行固定 ONNX/tokenizer，无需下载。磁盘上的 A/C 发布均可校验成组文件、metadata、384 维内积索引和单位向量；这不等于编码器合同、运行进程、公开机制资格或生成效果就绪。

C 有 34,093 个父文档、308,897 个窗口和 190,795 条向量，但当前完整编码合同与建库时不同，必须拒绝神经加载。没有修补历史 manifest，也没有重建 C 或更改实际 `.env`。A 的历史 v2 编码合同仍可用于显式选择的本地诊断；旧合同未绑定的实现身份不能视为现代发布保证。公开快照 57 条参考没有因此获得机制采用或证明资格。

## 本轮修正的边界

- FAISS 文件重新计算摘要后仍须验证实际 IndexFlatIP、维度、数量、单位范数和有限值；文档、窗口、向量 ID 必须稠密、引用合法、父窗口序号完整，精确输入共享保持一一映射。v1/v2 加载入口都在初始化查询编码器前执行相关检查。
- 元数据来源校验保持可在 core 环境独立运行；数值校验在实际向量加载、向量校验工具与创建新发布时执行。发布校验器身份绑定新增检查实现，旧收据不能代替新检查。
- 窗口构建在读输入前保存摘要，结束后发现变化则失败且不发布；已存在的输出目录（包括半成品）一律拒绝。发布时以独占建目录防止覆盖。当前不支持可靠断点恢复；失败或中断目录不能按向量数量补写完成清单，应保留诊断并选择新目录重建。这不是防止恶意并发写入后复原的事务证明。
- 调用证据复用 canonical 的公开上下文投影，核对用途、低权威说明、禁用状态和完整选中行。仅重新计算 wire 自报摘要不能把解释参考升级为机制建议。工作流仍独立比较任务、候选、阶段与宿主准备的上下文。
- `check_rag_runtime.py` 在失败时也写结构化 not_ready 报告并返回非零；`validate_vector_store.py` 在 core 缺依赖时输出结构化失败，支持显式 `--model-cache`。不会返回成功空结果。

这些检查不独立证明浮点向量由目标模型计算，不证明自然语言到协议的语义保真，也不授予公开片段采用资格。

## 核验、构建与切换

PowerShell 从仓库根目录执行；验证现有发布不切换服务：

```powershell
.\.venv-vector\Scripts\python.exe tools/rag/check_rag_runtime.py --release .local/rag-remediation-20261017/release-C-final.json --output artifacts/NEW-C-preflight.json
.\.venv-vector\Scripts\python.exe tools/rag/validate_vector_store.py --root .local/rag-remediation-20261017/windowed-store-v5 --repository-root .local/rag-remediation-20261017/release-C-final-data --model-cache .local/rag-remediation-20261017/release-C-final-data/encoder-cache
```

当前 C 应非零退出。不要通过删除合同字段或改缓存长度消除失败。重建须先冻结输入、相关源码和依赖、核对本机预算，并得到全量构建授权。以下为准备好的入口，本轮未执行全量构建：

```powershell
.\.venv-vector\Scripts\python.exe tools/rag/build_windowed_vector_store.py --output .local/rag-NEW/windows --model-cache knowledge_base/vector_store/model_cache --batch-size 128 --threads 2 --workers 1
.\.venv-vector\Scripts\python.exe tools/rag/validate_vector_store.py --root .local/rag-NEW/windows --model-cache knowledge_base/vector_store/model_cache
.\.venv-vector\Scripts\python.exe tools/rag/manage_rag_release.py create --release .local/rag-NEW/release.json --vector-store .local/rag-NEW/windows --public-snapshot .local/rag-remediation-20261017/public-snapshot-v9 --model-cache knowledge_base/vector_store/model_cache --recovered-manifest .local/rag-remediation-20261017/sources-final.json
.\.venv-vector\Scripts\python.exe tools/rag/check_rag_runtime.py --release .local/rag-NEW/release.json --output artifacts/NEW-ready.json
```

创建发布会保留源、治理、稀疏库、模板、公开清单、向量库及其编码缓存的摘要，任何一步失败都不得激活。`manage_rag_release.py verify` 只核对磁盘组，不检验实际进程已加载或神经通道可运行。正式指针切换需先审查工件包并获得授权；`activate`/`rollback` 的 `--environment-file` 必须指向明确批准的文件。重启后另取健康与调用证据，核对进程解释器、实际 release SHA、模型缓存和公开目录 SHA。禁止仅依据 `.env` 内容宣布部署完成。

本轮回滚演练只使用新证据目录中的发布清单副本和隔离环境文件，保留实际 A→C→A 与恢复初始字节、损坏清单拒绝及损坏出站清单回滚证据。C 不能在当前编码合同下运行；指针往返通过不代表它可发布。

## 小样本和结论口径

`registered-plan.json` 固定原始开发集前 3 条查询和原标签，对比 A 的 BM25/Hybrid（无图），另测 vector_only 与 300 估算 token 的完整单元预算。三个查询的最终 R@5 在两个通道均为 0/3；这不是盲测，不证明整体性能，更没有检索改进结论。候选阶段、最终选择、依赖遗漏、预算与耗时分别保留。RRF=60、既有权重和候选数没有本轮最优化证据，保持原值；图默认关闭。

本机 loopback HTTP 接收器通过生产 HTTP 子进程传输路径核对实际请求。初始/重试/修复各发送 3 条真实公开快照参考，关闭时 0 条，准备与 wire 摘要一致。响应是明确的固定替身，真实模型推理、下游采用、语义保真和安全收益均未验证。调用数及成本中外部模型调用为 0，真实生成 token 数为未知，不能用本地请求替身填充效果指标。

家族/来源/原文与近重复隔离继续使用现有宿主合同，冻结开发标签不得进入生成消息。现有库缺少独立盲测任务和资格证据时保持阻断，代理生成的困难样本仅作开发检查。检索命中、真实发送、模型采用和安全结果改善分别报告。

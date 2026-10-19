# 本地历史资源恢复与训练能力边界

2026-10-17 勘误：本记录当时只检查了主分支，遗漏 2026-10-15 发布的独立 V7 QLoRA
附件。该训练成果已按原始哈希[并入当前工件与候选接口](development/lora-v7-integration.md)。
下文“生产 Transformer QLoRA 训练尚未实现”的全项目表述不完整；当前生产 Adapter
工作流部署和本机 CUDA 推理验证仍未完成。原资源恢复数量与哈希记录保持不变。

2026-10-16 的修复从本机已有 Git 对象恢复了 22 个当前缺失文件，共 1,584,086 字节。
来源为 `62f1cc8f5428070355ff7c9d8b981c6dac61600e` 和
`ee995ffc586b4285ce21f389110e5274317d7ff2` 等本地历史版本。
逐文件 commit、blob、字节数和 SHA-256 见
[恢复来源记录](resource-restoration-20261016.json)。没有覆盖现有文件、下载资源或修改历史字节。

恢复内容包括原始 `data/training/smoke.jsonl`、固定评估清单、Phase-5 和 Typed-DSL
输入、GraphRAG 开发查询集、历史公开结果及其可得证据、CrypFormBench 的
`PROVENANCE.json` 和 `SNAPSHOT.sha256`。恢复历史结果只恢复可审计的存档，
不代表本机重新完成了相应模型或证明实验，也不能充当当前工作流的可信证明。

仍缺少完整 CrypFormBench 上游快照，包括固定评估所需的
`benchmark/upstream/datasets/generation/spthy_datasets_data_eng_100.json`。
Paper-B v7/security/novel public 清单以及退役 semantic-v3 迁移资料，在本次检查的
reachable 本地历史中没有找到。该结论不表示这些文件在其他仓库或分发包中从未存在。
本轮没有恢复退役库、猜造基准、重新生成历史 hash 或自动配置公开检索信任。

安全复核命令：

```powershell
python tools/evaluation/verify_fixed_effectiveness.py --output artifacts/fixed-history-check.json
python tools/crypformbench/fetch_snapshot.py --verify-only
python tools/training/run_adapter_smoke.py --output-dir artifacts/training-smoke-local
python tools/maintenance/check_repository_layout.py -q tests/integration/test_training_pipeline.py
```

前两条在缺少上游资源时必须明确失败；不能改用默认下载模式或删除校验来宣称通过。
当前工具的变量来源比较已使用迁移后的 `tests/unit/test_variable_origin.py`。

训练 smoke 使用标准库 CPU 上的微型低秩任务分类器，执行优化、checkpoint 保存、
重新加载和推断。其输入是恢复的原始 smoke 数据，没有创建冒充历史数据的新样本。
报告中的准确率是训练集自检，不是留出集效果、协议生成质量或安全证明成功率。
报告同时记录输入 SHA-256、`evaluation_scope` 和 `production_adapter_loaded=false`。

`configs/training/sylph-tr-qlora.json` 是计划配置。生产 Transformer QLoRA 训练及
adapter 服务尚未实现；固定基础模型 revision 已存在，不能再把缺 revision 写成当前
阻碍。真实训练还需要合法且隔离的数据、可用依赖、硬件/backend 方案及独立验证。
检索用 MiniLM 向量模型不属于协议生成 LoRA，也不会因恢复上述资源而加载生成 adapter。

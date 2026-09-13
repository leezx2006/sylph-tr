# 工具

- `environment/`：固定版本 Tamarin 的安装与本地 GUI 启动脚本；
- `reporting/`：从项目设计内容生成 Word/PDF 报告的辅助脚本。
- `testing/`：分组测试、源码证据和固定响应接口验证；
- `maintenance/`：一次性目录迁移与离线整理验收，不是服务启动依赖；
- `evaluation/`：实验与独立验证入口，领域实现位于 `src/sylph_tr/evaluation/`；
- `generation/`、`rag/`、`knowledge_base/`：现有生成、检索与库管理脚本；
- `reproducibility/`、`evidence/`：复现与证据校验；
- `crypformbench/`、`training/`、`reports/`：既有专用工具，保留旧路径。

这些脚本服务于 Sylph-TR 工程和项目汇报，不属于模型训练数据，也不应把运行生成物写回源码目录。

历史一次性脚本可能绑定旧源码清单；目录迁移不自动更新其冻结数据或证明。不要将旧路径上的兼容文件哈希单独当成当前完整实现身份；当前运行身份还覆盖 `source_layout.py` 指定的新实现。

# Sylph-TR 工作区基线清理记录（2026-09-01）

## 结论

本轮采用可恢复隔离，不执行永久删除。工作区仅保留源码、测试、论文、
形式化证明、规范化草图库、当前实验主证据和运行所需的已跟踪 RAG 快照。

隔离目录：

`C:\Users\Leezx\Documents\ChatGPT\论文B\sylph-tr-paper-b-quarantine-20260901`

## 已移出工作区

- Python 虚拟环境和测试缓存；
- 前端依赖、构建输出及本地 Wrangler 状态；
- 临时输出；
- 下载的协议原文工作树；
- 本机向量模型缓存、FAISS 索引和可重建 SQLite 向量索引；
- 本机 Codex/Tectonic 二进制；
- 54 组已被主实验取代的 smoke、probe、校准和旧模型试跑目录。

首批隔离约 2.75 GB、43,106 个文件。所有目录保持原相对结构，可按需恢复。

## 保留的实验主证据

- `paper-b-full`；
- `protocol-census-pinned`；
- `semantic-v3-blind-ablation-20260831`；
- `benchmark-api-semantic-action-20260901`；
- `verified-sketches-v2-certification`；
- `semantic-sketch-v3-full15`；
- `semantic-action-novel-blind-20260901`；
- `theory-audit-20260828`；
- `theory-fixes-20260828`。

## 规范路径修复

完整草图库位于源代码使用的规范路径 `knowledge_base/verified_sketches-v2`。
同名连字符路径 `knowledge_base/verified-sketches-v2` 只有六个占位文件，已移入
隔离区。清理后一次错误的路径归一化曾短暂把完整库移动到连字符路径，并导致
五个实验作业在模型调用前失败；现已恢复下划线规范路径。当前完整库含 25 个
协议族、662 个文件，未删除任何草图库内容。

## 防止再次污染

`.gitignore` 已新增本地输出、协议原文下载目录和本机工具二进制规则。可复现的
包装脚本与安装脚本仍留在项目中。

## 验证边界

清理后，8788 后端健康检查返回 HTTP 200，Tamarin、RAG、Lean 和 Codex 5.6-sol
适配仍报告可用。系统 Python 在当前中文父目录上存在路径解码问题，直接运行部分
基于 `Path.resolve()` 的测试会把“论文B”解析为替换字符；该环境问题不应被解释为
草图库文件缺失。

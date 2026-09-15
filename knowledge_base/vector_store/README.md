# 全量神经向量库

该目录把生产知识库中的全部检索单元转换为真实神经嵌入，并由后端在线加载。

## 数据与索引

- 34,093 个向量：31,425 个结构化代码块、2,658 个模型元数据、10 个安全性质模板；
- 384 维、L2 归一化；
- 嵌入模型：`sentence-transformers/paraphrase-multilingual-MiniLM-L12-v2`；
- 本地推理实现：FastEmbed 0.8.x / ONNX，模型许可证 MIT；
- 检索引擎：`faiss.IndexFlatIP`，对当前 34k 规模执行精确余弦搜索，没有近似索引召回损失；
- 25,195 条可信记录可进入默认生成上下文，8,898 条受限记录仅在显式策略下使用。

## 文件

- `vectors.faiss`：归一化向量和精确 FAISS 索引；
- `metadata.sqlite3`：向量 ID、文档类型、分类、能力、信任级别、来源哈希和完整元数据；
- `manifest.json`：模型、维度、数量、源快照哈希及产物哈希；
- `model_cache/`：离线后端运行所需的 ONNX 模型缓存。

## 重建

```bash
python -m pip install -e ".[vector]"
python tools/rag/build_full_vector_store.py --batch-size 64 --threads 8
```

Windows 上如果工作区路径包含非 ASCII 字符，需添加 `--temporary-parent D:\sylph-tr-vector-temp`，因为 FAISS 的 Windows 文件 API 无法稳定写入 Unicode 临时路径。

构建器先写临时目录，成功后再原子替换三个索引产物，避免后端读到半成品。每次启动会检查 FAISS 数量、SQLite 完整性和元数据行数；自动化测试还会核验输入快照及产物 SHA-256。

该模型的神经召回是混合检索的一路，不单独决定安全性质。后端将其与性质模板、确定性概念向量、结构化 BM25、模型目录和义务检索融合，并在向量层执行文档类型、性质族、任务能力和可信度过滤。

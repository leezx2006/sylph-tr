# Tamarin 安全性质模板库

该目录包含 10 个面向 LLM/RAG 的安全性质模板，其中 10 个已经完成正反例配对验证。

每个模板不仅保存 lemma 公式，还保存：适用条件、Action 参数契约、生成检查表、常见误用、正例、反例、来源和真实 Tamarin 验证结果。模板只帮助生成性质，不能替代目标协议上的 Tamarin 证明。

## 产物

- `templates.jsonl`：完整模板记录。
- `property_templates.sqlite3`：FTS5/BM25 检索索引。
- `fixtures/<template_id>/positive.spthy`：应得到 `verified` 的最小实例。
- `fixtures/<template_id>/negative.spthy`：应得到 `falsified` 的最小实例。
- `validation_results.jsonl`：真实 Tamarin 验证证据。
- `VALIDATION_REPORT.md`：验证口径、覆盖率与适用边界。
- `manifest.json`：数量、哈希和验证覆盖率。

## 使用原则

1. 先按性质族、协议类型、攻击者和 reveal 时序做硬过滤。
2. 检索模板时同时返回 Action 参数契约和 anti-patterns。
3. 为目标协议单独生成 antecedent 的 `exists-trace` witness，避免空洞证明。
4. 只有 `validation.status=verified_pair` 的模板可以进入默认生成上下文。
5. 实例化后的 lemma 必须重新运行 Tamarin；fixture 验证不代表目标协议验证。

## 当前覆盖与边界

- A：机密性、弱一致、非注入一致、注入一致、密钥一致。
- B：重放抵抗、会话密钥一致性。
- C：前向保密、KCI 抵抗认证。
- D：事件可达性。

隐私、匿名性、不可链接性和 observational equivalence 暂不纳入本 trace-property
模板库。它们需要 diff theory／等价性验证、不同的 fixture 与检索约束，后续应建立独立子库，
避免 LLM 把 trace lemma 错当成隐私证明。

## 构建与查询

```bash
python tools/rag/build_security_property_templates.py
python tools/rag/query_security_property_templates.py "long-term key compromise forward secrecy"
```

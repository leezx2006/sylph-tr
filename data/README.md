# Sylph-TR 数据工程

`data/` 是模型训练数据的逻辑入口。原始第三方材料存放在 `third_party/` 或外部数据存储中，通过可追溯脚本转换为 Sylph-TR 样本。

建议的 JSONL 样本契约：

```json
{
  "id": "protocol_family_case_id",
  "task": "model_gen",
  "instruction": "根据协议描述生成完整 Tamarin 模型。",
  "protocol_spec": "...",
  "threat_model": ["dolev_yao"],
  "security_goals": ["secrecy", "authentication"],
  "response": "theory Example\nbegin\n...\nend",
  "source": {
    "uri": "...",
    "revision": "...",
    "license": "...",
    "sha256": "..."
  },
  "split": "train"
}
```

数据流水线至少应执行：

1. 来源与许可检查；
2. 文本和 `.spthy` 规范化；
3. 精确 hash 与近似去重；
4. 按协议家族分组；
5. train/dev/test 和 OOD 切分；
6. 与 benchmark、RAG 索引做泄漏检查；
7. 生成不可变 manifest。

禁止把 benchmark 测试案例的参考模型、oracle、攻击轨迹或同源变体放入训练集和 RAG 索引。

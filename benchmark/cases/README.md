# Benchmark 案例契约

每个正式案例应使用独立目录：

```text
case_id/
├── spec.md
├── protocol_plan.yaml
├── reference.spthy
├── oracle.yaml
├── semantic_contract.yaml
├── provenance.yaml
├── buggy.spthy          # 可选
├── failure.log          # 可选
└── repair.patch         # 可选
```

必需约束：

- `spec.md` 是模型可见的协议描述，不包含参考答案；
- `reference.spthy` 必须由固定 Tamarin 版本验证；
- `oracle.yaml` 记录每个 lemma 预期为 `verified`、`falsified` 或其他明确状态；
- `semantic_contract.yaml` 描述不可由单纯证明结果替代的语义约束；
- `provenance.yaml` 记录来源、许可、作者、版本和文件 hash；
- 错误变体必须说明唯一预期缺陷，尽量保持最小修改。

`tests/fixtures/` 只测试评测器实现，不属于正式 benchmark。

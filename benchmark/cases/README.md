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
- `oracle.yaml` 必须声明 `schema_version`、与目录同名的 `case_id`，以及第二层使用的 `executability` oracle；
- `semantic_contract.yaml` 描述不可由单纯证明结果替代的语义约束；
- `provenance.yaml` 记录来源、许可、作者、版本和文件 hash；
- 错误变体必须说明唯一预期缺陷，尽量保持最小修改。

最小 `oracle.yaml`：

```yaml
schema_version: "1.0"
case_id: example_case
executability:
  lemma: executable
  expected: verified
properties: []
```

其中 `executability.lemma` 必须指向候选模型中显式声明为 `exists-trace` 的 lemma。第二层不会自动注入或改写候选代码，以免评测器改变被测模型语义。

评测生成模型时，候选目录支持以下三种布局；同一个案例只能出现一种：

```text
candidates/
├── example_case.spthy

candidates/
└── example_case/
    └── main.spthy

candidates/
└── example_case/
    └── reference.spthy
```

`tests/fixtures/` 只测试评测器实现，不属于正式 benchmark。

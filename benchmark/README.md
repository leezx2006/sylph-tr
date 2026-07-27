# Sylph-TR Benchmark

当前语料包含 7 个参考案例和 6 个最小漏洞变体。使用
`--include-variants` 可以在一次运行中验证全部 13 个目标；协议覆盖、变体
契约和真实 Tamarin 验收结果见
[协议语料与漏洞变体说明](../docs/benchmark-corpus.md)。

Benchmark 是 Sylph-TR 专用 LLM 的内部评价系统，不是项目本体。当前实现四层确定性验证：

```text
案例契约与候选安全检查
        ↓
第 1 层：syntax_wellformed
        ↓ 仅通过时继续
第 2 层：隐藏 exists-trace 多目标可达性
        ↓ 仅通过时继续
第 3 层：隐藏 all-traces 安全性质与 oracle 对照
        ↓ 仅通过时继续
第 4 层：AST-lite 结构与数据流语义契约
        ↓
summary.json + per_case.jsonl + results.csv + raw logs
```

## 快速使用

安装项目：

```bash
python -m pip install -e .
```

只校验案例契约，不调用 Tamarin：

```bash
sylph-tr benchmark validate benchmark/cases
```

对参考模型执行四层自检：

```bash
sylph-tr benchmark run benchmark/cases \
  --output-dir artifacts/benchmark-reference \
  --fail-on-case-failure \
  --fail-on-unknown
```

评测 LLM 生成结果：

```bash
sylph-tr benchmark run benchmark/cases \
  --candidates runs/model-output \
  --tamarin /path/to/tamarin-prover \
  --timeout 120 \
  --jobs 4
```

## 当前指标

- `PR`：候选能被 Tamarin 解析的案例比例；
- `WFR`：候选通过语法和良构检查的案例比例；
- `ER`：全部 mandatory reachability obligations 均为 `verified` 的案例比例；
- `VRA`：先计算每个案例的 property oracle 匹配率，再对案例取平均；
- `PSR`：预期 `verified` 的性质中实际验证成功的比例；
- `ADR`：预期 `falsified` 的性质中实际发现攻击的比例；
- `SC`：逐案例语义约束匹配率的宏平均；
- `pipeline_pass_rate`：四层全部通过的案例比例。

`timeout`、`tool_error` 和无法解析的结论不会被当成失败证明或成功攻击，而是单独记为未知。

## 安全与隔离

- 只复制候选入口及其递归 `.spthy` include 闭包；
- 拒绝绝对路径、路径穿越、非 `.spthy` include 和异常 include 语法；
- 在临时目录运行 Tamarin；
- 拒绝候选使用 `SylphTR_` evaluator 保留前缀；
- 隐藏 lemma 只注入临时副本，不修改候选原文件；
- 每个 lemma 使用独立进程、独立 timeout；
- timeout 时终止整个 Tamarin 进程组；
- 记录候选入口、候选工程、prepared model、oracle 和隐藏片段 hash。

案例格式见 [cases/README.md](cases/README.md)。完整实现、输出解释、核心技术和故障排查见 [验证与评测说明手册](../docs/validation-manual.md)。

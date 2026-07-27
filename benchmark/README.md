# Sylph-TR Benchmark

Benchmark 是 Sylph-TR 专用 LLM 的内部评价系统。总体设计覆盖 ModelGen、PlanGen、PropertyGen、ModelRepair、可执行性、安全性质结果、语义保真和 ID/OOD 泛化。

当前实现提供一条可扩展的端到端 stage 链：

```text
案例契约校验
      ↓
候选模型映射
      ↓
第 1 层：syntax_wellformed
      ↓ 仅通过时继续
第 2 层：executability / exists-trace
      ↓
逐案例 JSONL + CSV + 原始日志 + 汇总指标
```

第一层区分 `passed`、`parse_error`、`wellformed_error`、`timeout` 和 `tool_error`。第二层区分 `verified`、`falsified`、`missing_lemma`、`not_exists_trace`、`timeout`、`tool_error` 和 `unknown`。第一层失败或未知时，第二层记为 `skipped`，不会用无效模型继续证明。

## 1. 环境要求

- Python 3.10 或更高版本；
- 已安装 `tamarin-prover`；
- Python 依赖由 `pyproject.toml` 安装，目前案例契约读取使用 PyYAML。

先从仓库根目录安装 Sylph-TR：

```bash
python -m pip install -e .
```

## 2. 运行端到端 benchmark

先校验案例契约，不调用 Tamarin：

```bash
sylph-tr benchmark validate benchmark/cases
```

使用案例的 `reference.spthy` 自检评测器和 oracle：

```bash
sylph-tr benchmark run benchmark/cases \
  --output-dir artifacts/benchmark-reference
```

评测生成结果时，使用 `--candidates` 指向候选目录：

```bash
sylph-tr benchmark run benchmark/cases \
  --candidates runs/model-output \
  --timeout 120 \
  --jobs 4 \
  --fail-on-case-failure \
  --fail-on-unknown
```

候选模型命名规则和 oracle 格式见 [cases/README.md](cases/README.md)。

## 3. 单独运行第一层

如果 `tamarin-prover` 已在 `PATH` 中：

```bash
sylph-tr check path/to/models
```

显式指定 Tamarin：

```bash
sylph-tr check path/to/models \
  --tamarin /usr/local/bin/tamarin-prover \
  --timeout 60 \
  --jobs 4
```

也可以使用环境变量：

```bash
export TAMARIN_PROVER=/usr/local/bin/tamarin-prover
sylph-tr check path/to/models
```

Windows/PowerShell 示例：

```powershell
$env:TAMARIN_PROVER = "C:\path\to\tamarin-prover.exe"
sylph-tr check .\models
```

## 4. 第一层的单文件与模块化工程

检测单个文件：

```bash
sylph-tr check protocol.spthy
```

对于下面的模块化工程：

```text
case_001/
├── main.spthy
└── modules/
    ├── environment.spthy
    ├── initiator.spthy
    └── responder.spthy
```

目录检测默认只运行 `main.spthy`。这样 Tamarin 会通过 `#include` 展开模块，不会把缺少 `theory/begin/end` 的片段误判为解析失败：

```bash
sylph-tr check case_001
```

如果确实要把每个 `.spthy` 当作独立理论检测：

```bash
sylph-tr check case_001 --all-spthy
```

## 5. 输出文件

`benchmark run` 默认生成：

```text
artifacts/benchmark-run/
├── summary.json
├── per_case.jsonl
├── results.csv
└── logs/
    └── case_id.log
```

- `summary.json`：运行环境、stage 列表、PR、WFR、ER 和结果数量；
- `per_case.jsonl`：逐案例、逐 stage 的完整结构化结果；
- `results.csv`：适合 Excel 或统计程序；
- `logs/`：每个 stage 的命令、Tamarin stdout/stderr 尾部和诊断信息。

单独运行 `sylph-tr check` 时仍生成原来的 `tamarin_check_results/` 第一层报告。

## 6. 指标定义

设：

- \(N\)：提交给评测器的全部文件数；
- \(N_s\)：可评分文件数，不含 `timeout` 和 `tool_error`；
- \(N_p\)：解析通过数，包括 `passed` 和 `wellformed_error`；
- \(N_w\)：解析与良构均通过数。

与总体 benchmark 设计一致，全部输入上的主指标为：

\[
PR = \frac{N_p}{N}
\]

\[
WFR_{overall} = SSR = \frac{N_w}{N}
\]

同时报告排除基础设施失败后的诊断指标：

\[
PR_{scorable} = \frac{N_p}{N_s}
\]

\[
WFR_{scorable} = \frac{N_w}{N_s}
\]

\[
WFR_{given\ parse} = \frac{N_w}{N_p}
\]

`timeout` 和 `tool_error` 在主指标中按未通过处理，同时通过 `PR_scorable`、`WFR_scorable` 和未知文件数单独暴露基础设施影响，避免只报告有利分母。

第二层主指标为：

\[
ER = \frac{N_{\text{exists-trace verified}}}{N}
\]

同时报告仅以得到明确 `verified` 或 `falsified` 结论的案例为分母的 `ER_evaluated`。后者只用于诊断证明基础设施，不能替代主 ER。

## 7. CI 使用

检测到无效代码时返回非零：

```bash
sylph-tr check models --fail-on-invalid
```

基础设施错误或超时时返回非零：

```bash
sylph-tr check models --fail-on-unknown
```

两者可以同时使用。

端到端 benchmark 对 oracle 不一致和未知结果提供独立开关：

```bash
sylph-tr benchmark run benchmark/cases \
  --fail-on-case-failure \
  --fail-on-unknown
```

## 8. 本地测试

仓库包含一个模拟 Tamarin，因此没有安装真实 Tamarin也能测试分类和统计逻辑：

```bash
python -m unittest discover -s tests -v
```

模拟程序覆盖 stage 编排和结果解析，只用于测试评测器实现，不能替代真实 Tamarin 评测。仓库中的 `smoke_executable` 是链路 smoke case，不代表正式协议研究结果。

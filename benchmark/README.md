# Sylph-TR Benchmark

Benchmark 是 Sylph-TR 专用 LLM 的内部评价系统。总体设计覆盖 ModelGen、PlanGen、PropertyGen、ModelRepair、可执行性、安全性质结果、语义保真和 ID/OOD 泛化。

当前实现完成了第一层质量门禁：批量调用官方 `tamarin-prover` 检查生成的 `.spthy` 是否能够解析并通过良构检查。它区分以下状态：

- `passed`：语法解析和良构检查均通过；
- `parse_error`：Tamarin parser 失败；
- `wellformed_error`：解析成功，但出现 well-formedness、arity、binding、guardedness 等错误；
- `timeout`：在限定时间内没有返回，结果未知；
- `tool_error`：Tamarin 未启动或异常退出，属于基础设施错误。

检测命令不会执行 `--prove`，因此它只评估语法和良构性，不评估协议可执行性或安全 lemma 是否成立。

## 1. 环境要求

- Python 3.10 或更高版本；
- 已安装 `tamarin-prover`；
- 不需要额外 Python 第三方依赖。

先从仓库根目录安装 Sylph-TR：

```bash
python -m pip install -e .
```

## 2. 最简单的运行方式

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

## 3. 单文件与模块化工程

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

## 4. 输出文件

默认生成：

```text
tamarin_check_results/
├── summary.json
├── per_file.jsonl
├── results.csv
└── logs/
    └── 0001_case.log
```

- `summary.json`：PR、WFR、SSR 和错误数量；
- `per_file.jsonl`：逐文件结构化结果；
- `results.csv`：适合 Excel 或统计程序；
- `logs/`：Tamarin stdout/stderr 尾部和诊断信息。

## 5. 指标定义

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

## 6. CI 使用

检测到无效代码时返回非零：

```bash
sylph-tr check models --fail-on-invalid
```

基础设施错误或超时时返回非零：

```bash
sylph-tr check models --fail-on-unknown
```

两者可以同时使用。

## 7. 本地测试

仓库包含一个模拟 Tamarin，因此没有安装真实 Tamarin也能测试分类和统计逻辑：

```bash
python -m unittest discover -s tests -v
```

模拟程序只用于测试检测器，不能替代真实 Tamarin 评测。

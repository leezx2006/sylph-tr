# Sylph-TR 三层验证与评测说明手册

## 1. 手册范围

本文说明 Sylph-TR benchmark v0.3 的安装、使用、案例制作、结果解释和核心实现技术。

当前评测器回答三个问题：

1. LLM 生成的 Tamarin 工程能否安全地被读取，并通过语法与良构检查？
2. 协议的关键正常执行路径是否真实可达？
3. 保密性、认证性等安全性质的 Tamarin verdict 是否与 benchmark oracle 一致？

第四层“协议语义契约”尚未实现，因此前三层全部通过仍不等于模型完全忠实于自然语言协议。

## 2. 信任边界

评测器把以下内容视为不可信输入：

- LLM 生成的 `.spthy` 入口；
- 候选工程中的模块文件；
- 候选声明的 lemmas；
- 候选中的 `#include` 路径。

评测器信任：

- benchmark 案例 schema；
- `action_interface.yaml`；
- evaluator-held reachability 和 property lemmas；
- `oracle.yaml`；
- 固定版本的 Tamarin、Maude 和 Graphviz。

候选只负责实现协议规则和规定的 action facts。候选自带的同名安全 lemma 不参与评分，而且候选不得使用 `SylphTR_` 保留前缀。

## 3. 总体架构

```text
案例目录与候选目录
        │
        ├─ YAML schema、唯一 ID、文件 hash 校验
        │
        └─ 候选入口解析
                ↓
        include 闭包与路径安全检查
                ↓
        临时目录隔离副本
                ↓
    ┌───────────┼────────────────┐
    │           │                │
第 1 层      第 2 层          第 3 层
原始候选     注入 reachability  注入 properties
语法/良构    exists-trace      all-traces
    │           │                │
    └───────────┴────────────────┘
                ↓
       oracle 对照、指标与报告
```

pipeline 采用顺序门禁：上游 `failed` 或 `unknown` 时，下游记录为 `skipped`。单个案例的异常不会终止其他案例。

## 4. 安装和环境

要求：

- Python 3.10 或更高版本；
- Tamarin Prover；
- Tamarin 所需的 Maude；
- Graphviz；
- PyYAML，由项目依赖自动安装。

安装：

```bash
python -m pip install -e .
```

验证命令：

```bash
sylph-tr --version
sylph-tr benchmark --help
sylph-tr benchmark validate benchmark/cases
```

Tamarin 不在 `PATH` 时，可以传递绝对路径：

```bash
sylph-tr benchmark run benchmark/cases \
  --tamarin /home/user/.local/bin/tamarin-prover
```

也可以设置：

```bash
export TAMARIN_PROVER=/home/user/.local/bin/tamarin-prover
```

## 5. 最常用的运行方式

### 5.1 参考模型自检

```bash
sylph-tr benchmark run benchmark/cases \
  --output-dir artifacts/reference-run \
  --timeout 120 \
  --fail-on-case-failure \
  --fail-on-unknown
```

省略 `--candidates` 时，评测案例中的 `reference.spthy`。

### 5.2 评测模型输出

```bash
sylph-tr benchmark run benchmark/cases \
  --candidates runs/generated \
  --output-dir artifacts/model-run \
  --jobs 4 \
  --timeout 120
```

候选入口支持：

```text
runs/generated/case_id.spthy
runs/generated/case_id/main.spthy
runs/generated/case_id/reference.spthy
```

### 5.3 CI 严格模式

```bash
sylph-tr benchmark run benchmark/cases \
  --candidates runs/generated \
  --fail-on-case-failure \
  --fail-on-unknown
```

- oracle 不一致时，`--fail-on-case-failure` 返回退出码 1；
- timeout、工具错误或无法判定时，`--fail-on-unknown` 返回退出码 2；
- 案例 schema、候选布局或命令参数错误返回退出码 2。

## 6. 第一层：语法、良构与候选安全

### 6.1 include 闭包

评测器从候选入口递归解析：

```tamarin
#include "modules/role.spthy"
```

只复制真实可达的 include 闭包，不复制整个候选目录。工程 hash 由排序后的相对路径和文件内容共同计算，因此文件内容或模块布局变化都会改变 hash。

### 6.2 include 安全策略

拒绝：

- 绝对路径；
- `../` 路径穿越；
- 非 `.spthy` 文件；
- Windows `\` 分隔符；
- 越出候选工程根目录的符号链接；
- 非标准或无法审计的 include 行。

这些规则防止候选读取 benchmark oracle、隐藏 lemma 或宿主机其他文件。

### 6.3 临时目录隔离

每个 stage 都创建新的 `TemporaryDirectory`，复制候选 include 闭包，并把 Tamarin 的工作目录设为临时入口所在目录。stage 结束后自动删除。

第一层不注入任何 evaluator lemma，只检查原始候选语义。

### 6.4 状态

- `passed`：Tamarin 返回成功，语法和良构检查通过；
- `parse_error`：parser 失败；
- `wellformed_error`：arity、binding、guardedness 等良构检查失败；
- `unsafe_include`：候选 include 违反安全规则；
- `reserved_name`：候选使用 `SylphTR_` 前缀；
- `invalid_theory_boundary`：入口没有唯一的最终 `end`；
- `timeout`：超过 wall-clock timeout，进程树被终止；
- `tool_error`：Tamarin 无法启动或异常退出；
- `stage_error`：评测器自身异常，需要视为基础设施问题。

## 7. 第二层：隐藏可达性门禁

### 7.1 为什么使用隐藏 lemma

如果让候选自己定义 `exists-trace`，LLM 可以写一个过弱事件或永真条件来获得通过。v0.3 只信任 benchmark 持有的 reachability lemmas。

候选实现：

```tamarin
--[ InitiatorComplete(A,B,sid) ]->
```

评测器注入：

```tamarin
lemma SylphTR_Reach_InitiatorComplete: exists-trace
  "Ex A B sid #i. InitiatorComplete(A,B,sid) @ i"
```

### 7.2 多目标可达性

一个案例可以声明多个 obligations，例如：

- 发起方完成；
- 响应方完成；
- 双方针对同一会话参数完成；
- 泄露分支可执行；
- 重同步或恢复分支可执行。

每条 lemma 使用独立 Tamarin 进程。所有 mandatory obligations 必须为 `verified`，案例第二层才通过。

正式案例的可执行性 oracle 只能期待 `verified`。不可执行变体应放在 Repair 或 evaluator 测试中，不能伪装成通过的 ModelGen 案例。

### 7.3 action interface

注入前，评测器从候选规则 action block 中提取 fact 名称和元数，并与 `action_interface.yaml` 对照。缺失或元数错误时返回 `interface_error`，避免隐藏 lemma 因接口漂移而产生误导性结果。

## 8. 第三层初版：安全性质 oracle

### 8.1 evaluator-held all-traces lemmas

第三层把 `hidden_properties.spthy.inc` 注入新的临时副本。候选无法覆盖使用 `SylphTR_` 前缀的 lemma。

示例：

```tamarin
lemma SylphTR_SessionKeySecrecy:
  "All key #i. SessionKey(key) @ i
   ==> not (Ex #j. K(key) @ j)"
```

### 8.2 verified 和 falsified 都可能正确

安全参考模型通常期待 `verified`；带已知漏洞的配对案例可以期待 `falsified`。第三层评分标准是：

```text
observed verdict == oracle expected verdict
```

而不是无条件把 `verified` 当作正确。

### 8.3 初版支持的性质组织

oracle 可使用任意非空 `category`，推荐：

- `secrecy`
- `authentication`
- `injective_authentication`
- `replay_resistance`
- `forward_secrecy`
- `compromise_resilience`

当前初版保存 verdict、步骤数、运行时间、命令和 stdout/stderr。攻击轨迹结构化 JSON、语义解释和跨 lemma 依赖仍待后续实现。

## 9. 案例契约

```text
case_id/
├── spec.md
├── protocol_plan.yaml
├── reference.spthy
├── action_interface.yaml
├── hidden_reachability.spthy.inc
├── hidden_properties.spthy.inc
├── oracle.yaml
├── semantic_contract.yaml
└── provenance.yaml
```

完整字段示例见 [Benchmark v2 案例契约](../benchmark/cases/README.md)。

案例加载阶段会聚合报告：

- 缺失文件；
- schema 版本错误；
- case ID 与目录名不一致；
- obligation ID 或 lemma 重复；
- reachability lemma 未声明 `exists-trace`；
- property lemma 错误声明为 `exists-trace`；
- lemma 未使用保留前缀；
- 正式可执行性期待 `falsified`；
- provenance hash 不一致。

## 10. 核心技术

### 10.1 Python dataclass 与 Protocol

案例、obligation、stage 结果和汇总使用 dataclass。stage 只需实现统一 `name + run(context)` Protocol，因此第四层可以在不重写 pipeline 的情况下接入。

### 10.2 PyYAML 安全读取与版本化 schema

使用 `yaml.safe_load`，并显式校验顶层类型、字段类型、唯一性和 `schema_version`。oracle v2 与 action interface v1 分别版本化，避免静默接受旧语义。

### 10.3 include 闭包与路径规范化

使用 `Path.resolve()`、`relative_to()` 和 `PurePosixPath` 校验候选文件边界；递归构建 include graph，只复制需要的源文件。

### 10.4 临时副本与隐藏 lemma 注入

使用 `tempfile.TemporaryDirectory` 创建 stage 级隔离目录。评测器定位入口唯一的最终 `end`，将 evaluator fragment 插入其前方。原候选文件从不修改。

### 10.5 SHA-256 内容寻址

报告记录：

- `source_sha256`：候选入口；
- `project_sha256`：include 闭包的路径与内容；
- `prepared_sha256`：注入后的临时入口；
- `oracle_sha256`；
- 每个隐藏 fragment 的 SHA-256；
- Tamarin 二进制 SHA-256。

这些 hash 用于确认两次运行是否评测了相同代码、相同裁判和相同工具。

### 10.6 进程隔离、timeout 与进程树终止

每条 lemma 使用独立 `subprocess.Popen`。POSIX 创建独立 session，Windows 创建新 process group；超时后终止整个进程树，避免 Tamarin 或子进程残留。

当前实现提供 wall-clock timeout 和输出大小上限；跨平台硬内存限制尚未实现，生产运行仍建议放入容器、受限 VM 或作业调度器。

### 10.7 Tamarin 摘要解析

解析器绑定“精确 lemma 名 + 精确 trace quantifier”，识别：

```text
Lemma (exists-trace): verified (2 steps)
Lemma (all-traces): falsified - found trace (3 steps)
Lemma (all-traces): analysis incomplete
```

不会把正常退出但缺少目标 lemma 摘要的运行猜成成功。

### 10.8 Oracle 驱动评分

每条 proof 记录 `expected`、`observed` 和 `matched`。mandatory mismatch 使 stage 失败；timeout、tool error 和 incomplete 使 stage 未知；上游失败阻断下游。

### 10.9 结构化报告

- `summary.json`：工具链指纹、运行参数和汇总指标；
- `per_case.jsonl`：逐案例、逐 stage、逐 obligation 数据；
- `results.csv`：表格分析；
- `logs/<case_id>.log`：命令、诊断和 Tamarin 完整输出。

单个证明输出超过 `--max-output-chars` 时保留头尾并标记 `output_truncated`。

### 10.10 双层测试

- fake Tamarin：快速覆盖状态机、报告、路径攻击和 oracle 逻辑；
- Oracle VM 真实 Tamarin：验证真实 parser、proof summary 和工具链兼容性。

## 11. 指标定义

设总案例数为 \(N\)：

\[
PR = \frac{\text{语法通过案例}}{N}
\]

\[
WFR = \frac{\text{语法与良构通过案例}}{N}
\]

\[
ER = \frac{\text{全部 mandatory reachability 通过的案例}}{N}
\]

对第 \(i\) 个案例：

\[
V_i =
\frac{\text{property oracle 匹配数}}
{\text{property 总数}}
\]

\[
VRA = \frac{1}{N}\sum_i V_i
\]

\[
PSR =
\frac{\text{预期 verified 且实际 verified}}
{\text{预期 verified}}
\]

\[
ADR =
\frac{\text{预期 falsified 且实际 falsified}}
{\text{预期 falsified}}
\]

第四层完成前，不报告 FCR，避免把三层通过误称为“完全正确”。

## 12. 输出解释

```text
[PASSED ] case:
  syntax_wellformed=passed,
  executability=verified,
  property_verification=matched
```

表示：

- 候选工程安全检查、语法和良构通过；
- 所有 mandatory 可达性目标验证成功；
- 所有 mandatory 安全性质与 oracle 一致。

如果第三层显示 `oracle_mismatch`，应查看：

```text
artifacts/<run>/per_case.jsonl
artifacts/<run>/logs/<case_id>.log
```

确认是哪条 lemma 的 observed verdict 与 expected 不同。

## 13. 真实 Tamarin 验证基线

开发时已在 Oracle VirtualBox VM 验证 smoke 案例：

- Tamarin 1.12.0；
- Maude 3.5.1；
- Linux 7.0.0-28；
- 两条 reachability lemmas 均 `verified`；
- 私密值性质 `verified`；
- 公开值保密性质按 oracle `falsified - found trace`；
- PR、WFR、ER、VRA、PSR、ADR 均为 100%。

该结果证明三层链路和最小案例可运行，不代表 benchmark 已具有统计显著性。正式实验需要更多真实协议、漏洞配对案例和 ID/OOD split。

## 14. 已知限制

1. 当前只有最小 smoke 黄金案例；
2. 第三层尚未导出结构化攻击轨迹；
3. action interface 提取器是面向 Tamarin action block 的受限解析器，不是完整 Tamarin AST；
4. 尚未实现跨平台硬内存上限；
5. 尚未实现第四层语义契约；
6. 公开开发案例的 evaluator files 对仓库读者可见，正式盲测必须在受控环境中保管；
7. Tamarin 输出格式变更时需要增加真实输出回归 fixture。

## 15. 开发与回归

本地测试：

```bash
python -m unittest discover -s tests -v
```

没有配置真实 Tamarin 时，真实集成测试会显示为 `skipped`。在 Tamarin 环境中运行：

```bash
TAMARIN_PROVER=/absolute/path/to/tamarin-prover \
python -m unittest discover -s tests -v
```

提交前检查：

```bash
sylph-tr benchmark validate benchmark/cases
python -m compileall -q src tests
python -m pip check
git diff --check
```

真实环境至少应运行：

```bash
sylph-tr benchmark run benchmark/cases \
  --tamarin /absolute/path/to/tamarin-prover \
  --fail-on-case-failure \
  --fail-on-unknown
```

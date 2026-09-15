# Sylph-TR 四层验证与评测说明手册

## 1. 手册范围

本文说明 Sylph-TR benchmark 四层评测器的安装、使用、案例制作、结果解释和核心实现技术。

当前评测器回答四个问题：

1. LLM 生成的 Tamarin 工程能否安全地被读取，并通过语法与良构检查？
2. 协议的关键正常执行路径是否真实可达？
3. 保密性、认证性等安全性质的 Tamarin verdict 是否与 benchmark oracle 一致？
4. 模型使用的密码学原语、新鲜值、状态线性、签名绑定和敏感数据流是否符合协议语义契约？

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
- `semantic_contract.yaml`；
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
    ┌───────────┼────────────────┬────────────────┐
    │           │                │                │
第 1 层      第 2 层          第 3 层          第 4 层
原始候选     注入 reachability  注入 properties  AST-lite 解析
语法/良构    exists-trace      all-traces       结构与数据流契约
    │           │                │                │
    └───────────┴────────────────┴────────────────┘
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
sylph-tr benchmark validate benchmarks/sylph_tr_legacy/cases
```

Tamarin 不在 `PATH` 时，可以传递绝对路径：

```bash
sylph-tr benchmark run benchmarks/sylph_tr_legacy/cases \
  --tamarin /home/user/.local/bin/tamarin-prover
```

也可以设置：

```bash
export TAMARIN_PROVER=/home/user/.local/bin/tamarin-prover
```

## 5. 最常用的运行方式

### 5.1 参考模型自检

```bash
sylph-tr benchmark run benchmarks/sylph_tr_legacy/cases \
  --output-dir artifacts/reference-run \
  --timeout 120 \
  --fail-on-case-failure \
  --fail-on-unknown
```

省略 `--candidates` 时，评测案例中的 `reference.spthy`。

### 5.2 评测模型输出

```bash
sylph-tr benchmark run benchmarks/sylph_tr_legacy/cases \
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
sylph-tr benchmark run benchmarks/sylph_tr_legacy/cases \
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

## 9. 第四层：语义契约

第四层对应 `semantic_fidelity`。它读取 `semantic_contract.yaml v2`，对候选的
规则、事实和项进行平衡括号解析，提取 builtin、`Fr` 新鲜值、线性/持久事实、
action 参数、`Out` 数据流、函数调用和签名载荷元数。检查不依赖空白、注释或
规则名称，也不会通过简单全文字符串相等来判断。

当前支持的约束类型：

- `required_builtin`：必须声明指定密码学 builtin；
- `action_arg_fresh`：action 参数必须直接来自同一规则的 `Fr`；
- `action_arg_derived_from_fresh`：action 参数必须依赖新鲜值；
- `action_arg_directly_output`：指定公开值必须直接进入 `Out`；
- `action_arg_not_directly_output`：指定秘密不得直接进入 `Out`；
- `action_args_in_function`：身份、nonce 等 action 参数必须被签名等函数绑定；
- `fact_arg_not_directly_output`：长期密钥事实的敏感参数不得直接公开；
- `required_linear_fact`：一次性状态事实不得持久化；
- `function_payload_min_arity`：签名载荷必须包含足够的绑定字段。

每条 constraint 记录 `expected`、`observed`、`matched`、诊断和结构化 evidence。
漏洞变体可在 `variants.yaml` 中用 `semantic_overrides` 声明预期的语义偏差，
因此评测器自检可以证明“正常模型通过，同时已知缺陷被准确识别”。

第四层只做有界、可解释的结构语义判定；它不能替代第三层 Tamarin 证明。
两层组合后，既防止“语法正确但协议偷换”，也防止“结构看似正确但性质不安全”。

## 10. 案例契约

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

完整字段示例见 [Benchmark v2 案例契约](../benchmarks/sylph_tr_legacy/cases/README.md)。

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

## 11. 核心技术

### 11.1 Python dataclass 与 Protocol

案例、obligation、stage 结果和汇总使用 dataclass。stage 只需实现统一
`name + run(context)` Protocol；第四层通过相同接口接入，没有改写门禁编排。

### 11.2 PyYAML 安全读取与版本化 schema

使用 `yaml.safe_load`，并显式校验顶层类型、字段类型、唯一性和
`schema_version`。oracle v2、semantic contract v2 与 action interface v1
分别版本化，避免静默接受旧语义。

### 11.3 include 闭包与路径规范化

使用 `Path.resolve()`、`relative_to()` 和 `PurePosixPath` 校验候选文件边界；递归构建 include graph，只复制需要的源文件。

### 11.4 临时副本与隐藏 lemma 注入

使用 `tempfile.TemporaryDirectory` 创建 stage 级隔离目录。评测器定位入口唯一的最终 `end`，将 evaluator fragment 插入其前方。原候选文件从不修改。

### 11.5 SHA-256 内容寻址

报告记录：

- `source_sha256`：候选入口；
- `project_sha256`：include 闭包的路径与内容；
- `prepared_sha256`：注入后的临时入口；
- `oracle_sha256`；
- 每个隐藏 fragment 的 SHA-256；
- Tamarin 二进制 SHA-256。

这些 hash 用于确认两次运行是否评测了相同代码、相同裁判和相同工具。

### 11.6 进程隔离、timeout 与进程树终止

每条 lemma 使用独立 `subprocess.Popen`。POSIX 创建独立 session，Windows 创建新 process group；超时后终止整个进程树，避免 Tamarin 或子进程残留。

当前实现提供 wall-clock timeout 和输出大小上限；跨平台硬内存限制尚未实现，生产运行仍建议放入容器、受限 VM 或作业调度器。

### 11.7 Tamarin 摘要解析

解析器绑定“精确 lemma 名 + 精确 trace quantifier”，识别：

```text
Lemma (exists-trace): verified (2 steps)
Lemma (all-traces): falsified - found trace (3 steps)
Lemma (all-traces): analysis incomplete
```

不会把正常退出但缺少目标 lemma 摘要的运行猜成成功。

### 11.8 Oracle 与契约驱动评分

每条 proof 记录 `expected`、`observed` 和 `matched`。mandatory mismatch 使 stage 失败；timeout、tool error 和 incomplete 使 stage 未知；上游失败阻断下游。

### 11.9 结构化报告

- `summary.json`：工具链指纹、运行参数和汇总指标；
- `per_case.jsonl`：逐案例、逐 stage、逐 obligation 数据；
- `results.csv`：表格分析；
- `logs/<case_id>.log`：命令、诊断和 Tamarin 完整输出。

单个证明输出超过 `--max-output-chars` 时保留头尾并标记 `output_truncated`。

### 11.10 双层测试

- fake Tamarin：快速覆盖状态机、报告、路径攻击和 oracle 逻辑；
- Oracle VM 真实 Tamarin：验证真实 parser、proof summary 和工具链兼容性。

## 12. 指标定义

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

\[
SC = \frac{1}{N}\sum_i
\frac{\text{第 i 个案例语义约束匹配数}}
{\text{第 i 个案例语义约束总数}}
\]

当前 `pipeline_pass_rate` 要求四层全部通过；它是工程上的完全通过率。论文中若
使用 FCR，应同时说明语义约束覆盖范围，避免把有限约束误称为完整自然语言等价。

## 13. 输出解释

```text
[PASSED ] case:
  syntax_wellformed=passed,
  executability=verified,
  property_verification=matched,
  semantic_fidelity=matched
```

表示：

- 候选工程安全检查、语法和良构通过；
- 所有 mandatory 可达性目标验证成功；
- 所有 mandatory 安全性质与 oracle 一致。
- 所有 mandatory 语义约束与契约预期一致。

如果第三层显示 `oracle_mismatch`，应查看：

```text
artifacts/<run>/per_case.jsonl
artifacts/<run>/logs/<case_id>.log
```

确认是哪条 lemma 的 observed verdict 与 expected 不同。

## 14. 真实 Tamarin 验证基线

开发时已在 Oracle VirtualBox VM 验证 smoke 案例：

- Tamarin 1.12.0；
- Maude 3.5.1；
- Linux 7.0.0-28；
- 两条 reachability lemmas 均 `verified`；
- 私密值性质 `verified`；
- 公开值保密性质按 oracle `falsified - found trace`；
- PR、WFR、ER、VRA、PSR、ADR、SC 均为 100%。

当前 7 个参考模型和 6 个最小漏洞变体共 13 个目标通过四层自检。该结果证明
评测链路可运行，不代表 benchmark 已具有统计显著性。正式实验仍需要更多真实
协议、漏洞配对案例和 ID/OOD split。

## 15. 已知限制

1. 当前只有 7 个参考案例和 6 个最小漏洞变体，规模仍小；
2. 第三层尚未导出结构化攻击轨迹；
3. action interface 提取器是面向 Tamarin action block 的受限解析器，不是完整 Tamarin AST；
4. 尚未实现跨平台硬内存上限；
5. 第四层是 AST-lite 受限解析器，不覆盖完整 Tamarin 语法，也不证明自然语言等价；
6. 公开开发案例的 evaluator files 对仓库读者可见，正式盲测必须在受控环境中保管；
7. Tamarin 输出格式变更时需要增加真实输出回归 fixture。

## 16. 开发与回归

本地测试按依赖边界执行；完整命令见
[稳定工程基线](engineering-baseline.md)：

```bash
python tools/testing/run_test_group.py core
python tools/testing/run_test_group.py search
python tools/testing/run_test_group.py vector
python tools/testing/run_test_group.py api
```

没有配置真实 Tamarin 时，真实集成测试会显示为 `skipped`。在 Tamarin 环境中运行：

```bash
TAMARIN_PROVER=/absolute/path/to/tamarin-prover \
python tools/testing/run_test_group.py real-tamarin
```

提交前检查：

```bash
sylph-tr benchmark validate benchmarks/sylph_tr_legacy/cases
python -m compileall -q src tests tools/testing
python -m pip check
git diff --check
```

真实环境至少应运行：

```bash
sylph-tr benchmark run benchmarks/sylph_tr_legacy/cases \
  --tamarin /absolute/path/to/tamarin-prover \
  --fail-on-case-failure \
  --fail-on-unknown
```

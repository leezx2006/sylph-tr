# 结构化全流程 CoT 设计与小规模实验

> 历史方案：该线性流程仍保留为 `structured_cot` 实验基线，但不再是默认工作流。
> 当前默认实现见 [VOST-CoT：验证器引导的义务搜索树](vost-cot.md)。

## 1. 设计目标

这里的 CoT 不是保存或展示模型的自由文本“思维过程”，而是把生成过程拆成可检查、可哈希绑定、可复用的结构化工件。后端只相信确定性校验器和 Tamarin，不相信模型自报 `verified`。

主流程如下：

```mermaid
flowchart LR
    A[自然语言需求] --> B[RequirementAnalysis]
    B --> C[按计划进行混合检索]
    C --> D[Protocol IR]
    D --> E[TamarinPlan]
    E --> F[生成 spthy]
    F --> G[静态硬门]
    G --> H[Tamarin 1.12.0]
    H --> I{义务闭包}
    I -- 失败 --> J[RepairDiagnosis]
    J --> F
    I -- 成功 --> K[证书与可追溯证据]
```

该历史实验使用 `structured_cot`；当前默认工作流已改为 `vost_cot`。`structured_cot` 与 `two_stage` 均保留为配对实验基线。

## 2. 结构化工件

- `RequirementAnalysis`：角色、顺序步骤、原样安全目标、威胁假设、歧义处理和 2–8 条聚焦检索计划。
- `Protocol IR`：固定 action/state fact 符号表、消息顺序、状态生命周期、goal/lemma 与 witness 映射。
- `TamarinPlan`：规则名、覆盖步骤、消费/产生状态、动作、fresh 值、网络输入输出、lemma 和义务证据来源。
- `RepairDiagnosis`：失败义务、错误类别、允许修改范围与必须保持的 hash/消息顺序/目标映射。

每个工件最多重试三次，校验不通过就失败关闭。修复时复用已经通过并哈希绑定的上游工件，避免修一个语法错误却偷偷改变协议或安全目标。

## 3. 新增硬门

除原有理论边界、符号表、状态生命周期、动作覆盖、目标映射和 lemma 时间点检查外，本次增加：

- 用括号平衡扫描检查带嵌套密码项的 action，而不是易误判的简单正则；
- 非公共规则变量必须由 premise、`Fr` 或合法绑定导出；
- witness 中不同诚实动作不能被强制放在同一个 trace node；
- 持久事实必须在每个规则位置使用 `!Fact(...)`，禁止伪造 action/state/persistent 声明；
- API 网络瞬时失败和 HTTP 429/5xx 最多重试三次；HTTP 402 等非瞬时错误不重试。

真实 Tamarin 仍是权威检查器。静态门的作用是尽早淘汰明显坏候选，不替代语法、良构、可执行性与性质证明。

## 4. 接口和页面

生成工作流请求使用：

```json
{
  "reasoning_mode": "structured_cot"
}
```

结果会携带 `requirement_analysis`、`retrieval_plan`、`confirmed_ir`、`tamarin_plan`、各自 validation、`repair_diagnosis`、`repair_history` 和 `generation_pipeline`。页面会按需求分析、计划检索、IR、TamarinPlan、代码生成展示阶段状态。

直接 `/deepseek-run` 为兼容旧客户端仍默认 `two_stage`；Web 工作流默认使用 `vost_cot`。显式传入 `structured_cot` 只用于复现本页历史线性方案。

## 5. 五题探索性配对实验

实验固定五个任务：nonce echo、签名挑战、对称密钥秘密、公钥秘密和签名 DH。两组使用相同模型、`temperature=0`、相同基础混合 RAG 和相同静态重试预算。真实验证命令为：

```text
tamarin-prover candidate.spthy --quit-on-warning --prove
```

环境为 VirtualBox Linux、Tamarin 1.12.0。证据位于 `benchmark/reproduction/evaluation/structured_cot_pilot/`。

最终结果：

| 条件 | 最终硬门通过 | Tamarin 完成分析 | 全部 lemma 通过 |
|---|---:|---:|---:|
| 旧 `two_stage` | 1/5 | 1/5 | 1/5 |
| `structured_cot` | 0/5 | 1/5（历史候选离线复核） | 0/5 |

结构化组曾有四个候选通过旧静态门；真实 Tamarin 发现三个良构错误，第四个的可执行性 witness 被 falsified。根据这些证据补强硬门后，五个结构化候选均被正确提前拒绝。因 DeepSeek 余额在重跑阶段耗尽（HTTP 402），本轮无法测量“补强硬门 + Tamarin 反馈修复”后的再生成成功率。

因此，这个小样本不能证明 CoT 提高了最终正确率。它显示出的工程收益是错误定位和失败关闭更清晰，但生成质量收益当前为负信号。样本量只有五题，McNemar 检验也没有统计功效；不能把 0/5 与 1/5 外推成总体正确率。

## 6. 复现实验

```powershell
.\.venv-vector\Scripts\python.exe tools\generation\evaluate_structured_cot.py generate --condition all --overwrite
python tools\generation\evaluate_structured_cot.py reassess
python tools\generation\evaluate_structured_cot.py summarize
```

真实 Tamarin 回放使用 `tools/crypformbench/run_tamarin_replay.py`。汇总同时区分：解析/良构状态、是否完成分析、是否存在 falsified lemma、是否全部 lemma 通过。不能再把“命令返回 0”或“analyzed”直接当作性质全通过。

## 7. 下一轮有效性门槛

充值后应先重跑这五题，确认新硬门触发定向修复并至少不低于旧基线；随后扩至不少于 30 个分层任务，每题至少 3 个固定 seed。主要指标必须是“所有要求 lemma 经真实 Tamarin 验证”，次要指标才是静态门通过率、调用数、token 和耗时。

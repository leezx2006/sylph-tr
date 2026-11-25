# 原生结构化输入到 Tamarin：V7 实验记录

## 任务与来源

输入为 requirement_semantic_plan 与 semantic_action_plan；输出为完整 Tamarin 模型。模型为 Qwen2.5-Coder-7B-Instruct，生成与修复分别训练 QLoRA Adapter。扩充数据、冻结测试及压缩包接口案例属于合成材料；不能记为真实 RAG 流程输出。

## 训练记录

- 生成 Adapter：352 次更新，最佳验证 loss 0.007659997135657834；smoke_only=False。
- 修复 Adapter：114 次更新，最佳验证 loss 1.8262439345253789e-06；smoke_only=False。

验证 loss 只用于开发验证集选择 checkpoint，两种任务的 loss 不直接比较。

## 冻结测试结果

| 方案 | 案例数 | 解析通过 | 严格检查通过 | 全部预期性质 verified |
|---|---:|---:|---:|---:|
| Base | 6 | 0 | 0 | 0 |
| V7 原始生成 | 6 | 3 | 1 | 1 |
| V7 + 学习式修复 | 6 | 3 | 1 | 1 |
| 检查 + 编译器回退 | 6 | 6 | 6 | 6 |

上述验证通过率按模型实际生成的性质计算，不等于完整语义符合率。V7 纯签名成功案例遗漏最后一个接收步骤的可执行性要求；已在后续独立诊断实验中恢复完整公式。

最终流程中编译器回退 6/6；不能据此声称神经模型优于编译器单独运行。

## 已核对的失败原因

- MAC 多消息生成遗漏后续 payload 初始化前提，并出现计算 MAC 与自身比较的错误。
- 混合签名/MAC 缺失对应密钥初始化事实。
- 多状态组合存在非法事实名称、函数声明与密钥引用错误。
- 学习式修复验证 loss 很低，但冻结测试没有增加完整通过数量；受控损坏训练与实际模型错误存在覆盖差距。

## 编译器辅助诊断与局部修复

六次签名案例只恢复完整可执行性公式，保持规则和原有认证性质不变。
该诊断实验 1/1 案例全部预期性质 verified，共 7 条 verified。这不是原始模型成功率，也不构成一般语义等价证明。

压缩包 SignedChallenge 案例原始神经输出解析失败；局部修复单参数 Fr、公私钥关系、验证成功条件和等式约束，保留最多一次注册策略，并补回原案例触发可达性检查。挑战与签名发送规则、原始认证和可执行性公式保留。
局部修复检查：{"parse": "completed", "validate": "completed", "prove": "completed"}；全部源性质 verified=True；whole_model_fallback=False。

该局部修复经过人工核对并使用编译器提供的约束，属于单案例开发证据；不能称为模型自动修复能力。

## 当前完成情况与限制

已完成 V7 生成与修复训练、冻结测试、错误诊断、编译器回退和两个专用辅助修复实验。仍未取得实际 RAG 流程生成的两模块配对，没有完成真实上游端到端验证；通用自动局部修复也未验证。已查看的测试案例今后作为开发材料，不能继续调参后仍称独立测试。

## 复现与证据

以下文件的 SHA256 记录于 evidence_summary.json；原始文件及 Adapter 保持原目录保存：

- `runs/native_qlora_v7_final/complete.json`
- `runs/native_repair_v7_final/complete.json`
- `runs/v7_final_base_checks/summary.json`
- `runs/v7_final_tuned_checks/summary.json`
- `runs/v7_final_repair_checks/summary.json`
- `runs/v7_final_pipeline_checks/summary.json`
- `runs/v7_final_pipeline/decisions.json`
- `runs/v7_complete_execution_probe/checks/summary.json`
- `runs/archive_v7_integration/summary.json`
- `runs/archive_v7_integration/local_repair_probe/summary.json`
- `runs/archive_v7_integration/local_repair_probe/audit.json`

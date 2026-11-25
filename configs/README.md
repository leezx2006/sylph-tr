# 配置目录

该目录用于保存 Sylph-TR 可复现实验所需的配置，而不是保存模型权重。

当前配置分为：

```text
configs/
├── model/         基座模型、tokenizer 与 revision
├── training/      LoRA/QLoRA、优化器、精度与随机种子
└── generation/    temperature、top-p、最大长度与停止条件
```

正式配置必须满足：

- 使用不可变的模型 revision，而不只写模型别名；
- 记录数据集 manifest 和 split 版本；
- 记录随机种子、精度、硬件假设和输出目录；
- 不在配置中写入令牌、密码或其他秘密；
- 尚未被训练代码消费的示例配置必须明确标记为 `example`。

当前已提交以下冻结配置：

- `model/qwen2.5-coder-1.5b-instruct.json`：固定模型与 tokenizer revision；
- `training/sylph-tr-qlora.json`：QLoRA 目标参数、数据 manifest、随机种子与烟雾测试入口；
- `training/v7-release.json`：独立 V7 7B/rank-16 实验的实际配置、四份 Adapter 与证据身份；
- `generation/typed-dsl-eval.json`：Typed DSL 评测的采样参数与预算。

1.5B 规划配置用于本地数据管线和微型烟雾测试。另有已完成并独立发布的 V7 7B QLoRA 实验，来源、实际结果及当前候选入口见 [V7 并入说明](../docs/development/lora-v7-integration.md)。该历史实验未记录基座 revision，尚未完成当前生产工作流部署验证；不能把两个配置混为同一模型或实验。

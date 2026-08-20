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
- `generation/typed-dsl-eval.json`：Typed DSL 评测的采样参数与预算。

这些配置支持本地数据管线和适配器烟雾测试，但不代表完整 GPU 训练已经完成。正式训练仍需下载固定 revision、准备 manifest 指向的数据集，并记录硬件与产物哈希。

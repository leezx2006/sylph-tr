# 配置目录

该目录用于保存 Sylph-TR 可复现实验所需的配置，而不是保存模型权重。

计划中的配置分为：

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

基座模型和训练框架尚未确定，因此当前不提交看似可运行但无法复现的占位训练配置。

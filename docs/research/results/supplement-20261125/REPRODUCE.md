# 离线复核

在此目录用已安装 NumPy 的 Python 运行以下命令。脚本只读取实验数据，无需模型账号或 Tamarin。

```console
python recompute.py
```

脚本从逐条盲评和逐轮结果重新计算开发集效应、八族试验的配对差与区间。它另核对 72 份旧首稿、144 份新首稿的原始字节、检索清单和验证日志，检查两项实验共享的首稿与回执。原生流程和敏感性分析各有一套结果，后者复用 92 份原生首稿。请勿将两套结果相加。

[逐案证据包](evidence.zip)使用原实验目录中的相对路径。其中 `holdout/` 和 `holdout/raw-plan-sensitivity/` 分别对应两种来源，`development/` 是旧开发集。可将包解压到独立目录，对照 [144 份新首稿哈希](results/source-to-verifier-hashes.csv)和[72 份旧首稿哈希](provenance/development-hashes.json)单独查看。原始 JSON 回执中标记的历史本机路径仅用于定位当时的运行。

当独立评阅者仍在打分时，只发给其对应的[空白盲包](review/human-templates/)。研究结果中的分组和两位模型读者的判断仅在独立评阅完成后使用。

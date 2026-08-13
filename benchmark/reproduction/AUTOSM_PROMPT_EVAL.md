# AutoSM 提示词外部评测

该评测固定使用 `zerrymore/AutoSM` 提交
`c0fd24320cbadea32e97012436395921a67f0516`，下载并校验论文的 18 个协议描述、
参考 Tamarin 模型和 CCG/Lambda 提示词。

首轮采用三个配对案例：`Example`、`Toy`、`NSPK`。每个案例运行两个条件：

1. `sylph_direct`：协议描述直接进入 Sylph-TR VOST；
2. `autosm_lambda_assisted`：先严格按 AutoSM 仓库的 CCG few-shot 消息顺序生成
   Lambda 草稿，再把草稿作为“不可信中间表示”交给同一个 VOST 流程。

参考 `.spthy` 仅用于事后验证，不进入模型上下文。检索器会过滤同协议家族的文件名、
理论名、事件名和 lemma 名，并在结果中记录每次被移除的命中。这样可以区分 RAG 的
一般建模帮助和直接检索到标准答案的污染。

```powershell
& '.\.venv-vector\Scripts\python.exe' tools/generation/evaluate_autosm_prompts.py prepare
& '.\.venv-vector\Scripts\python.exe' tools/generation/evaluate_autosm_prompts.py generate
& '.\.venv-vector\Scripts\python.exe' tools/generation/evaluate_autosm_prompts.py verify
& '.\.venv-vector\Scripts\python.exe' tools/generation/evaluate_autosm_prompts.py summarize
```

评测分层报告生成成功、确定性静态门、Tamarin 完成分析、全部 lemma 验证四级指标。
只有最后一级才算端到端正确；小样本结果只用于判断流程和效应方向，不用于宣称总体准确率。

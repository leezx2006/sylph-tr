# RARR 离线复现记录（2026-09-25）

## 结论与范围

已在本目录运行作者公开仓库的 `run_editor_one_instance()` 和原始命令行入口 `main()`。
固定回放的 3 个情形全部通过，命令行 1 条输入通过。此结果仅证明作者代码的
“生成问题 → 获取证据 → 一致性闸门 → 按需编辑 → 输出记录”控制流程在固定
响应下运行；**没有运行真实语言模型或搜索服务，没有复现论文的实验分数，
也没有验证协议语义正确性。**

作者代码：<https://github.com/anthonywchen/RARR>，固定提交
`51a1a10fe5bada837a368f98cb55288ac5168c9e`。仓库内容保持未修改。

## 重现命令

在 PowerShell 中运行：

```powershell
& 'D:\RARR-reproduction-20260925\.venv\Scripts\python.exe' 'D:\RARR-reproduction-20260925\offline_replay.py'
```

输入：`fixtures.json`。逐例输出：`offline-results.json`。作者命令行入口的
输入与输出：`cli-input.jsonl`、`cli-output.jsonl`；参数另见
`cli-output.jsonl_args`。回放不用任何 API 密钥，不访问模型或搜索服务。

## 替代项

| 组件 | 本次做法 | 对结论的影响 |
| --- | --- | --- |
| 作者的问题生成、一致性判断、编辑函数 | 原代码执行；把外部 API 的返回文本固定为 `fixtures.json` 中的响应 | 验证解析和编排，不验证模型能力 |
| 搜索结果 | 每例提供一段固定合成证据 | 不验证检索召回或证据可靠性 |
| 证据精选 | 固定返回该例的唯一证据 | 不验证作者的 CrossEncoder 排序 |
| 编辑距离 | 使用 Levenshtein 0.27.5 | 与作者固定的 0.20.9 版本不同，接口一致；三例判断已验证 |
| 原始模型与检索 | 不调用 | 无论文分数可比性 |

作者仓库的依赖针对 Ubuntu 20.04、Python 3.8；本机只有 Python 3.12。
其固定的 Levenshtein 0.20.9 在本机没有匹配的预编译包，源码构建失败，
因此仅离线环境改用 0.27.5。仓库示例还使用旧版 OpenAI Completion 接口、
`text-davinci-003` 与 Bing；论文实验中的 PaLM 和 Google Search 不能仅靠
这个仓库的默认命令原样重现。

作者脚本默认 `max_edit_ratio=100`。本回放显式给出 0.5 或 0.25，分别验证
可接受的局部编辑与超界编辑的拒绝；不能把默认值解释成严格的最小修改保护。

## 后续真实模型实验的准入

待用户配置 `DEEPSEEK_API_KEY` 后，需要新增兼容 Chat Completions 的适配，
因为作者的旧 `openai.Completion.create` 入口不能直接代表 DeepSeek 的运行行为。
协议复现实验应使用经核对的冻结原文片段作为证据，记录原始响应、证据、
每轮修订和独立语义审核；不得使用仓库的 `--hallucinate_evidence` 模式来宣称
证据归属。真实模型运行须另存结果，不能覆盖本次离线记录。

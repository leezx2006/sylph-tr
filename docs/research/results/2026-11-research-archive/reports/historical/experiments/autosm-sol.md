# GPT-6.2 Sol 复现 AutoSM

完成 16/16 份。取得非空 λ-DSL 初稿 16 份，作者流程输出 SAPIC+ 8 份，真实 Tamarin 解析通过 3 份，输出多集重写规则 3 份。

输入沿用 SylphTR 上一轮冻结的原始出处选段。按用户决定，SSH 和 EDHOC 暂缓，未消耗这两份的模型额度。

模型调用回执 58 份，输入 721,613 token，其中缓存输入 236,288；输出 54,586；合计 776,199。连通性测试另列。

| 协议 | 首稿表达式行数 | 修正阶段调用 | SAPIC+ | Tamarin 解析 / 转换 | 可比判定 / 登记查询 | 模型 token | 结果或停点 |
|---|---:|---:|---|---|---|---:|---|
| Example | 13 | 1 | 已生成 | 失败 / 失败 | 0/4 | 74,001 | 已输出文件，Tamarin 拒绝解析 |
| Toy | 17 | 0 | 已生成 | 通过 / 通过 | 3/3 | 61,925 | 完成作者流程 |
| NSPK | 15 | 1 | — | — / — | 0/3 | 26,538 | UnexpectedToken: Unexpected token Token('LPAR', '(') at line 1, column 11. |
| NSSK | 31 | 1 | — | — / — | 0/6 | 40,267 | UnexpectedToken: Unexpected token Token('LPAR', '(') at line 4, column 18. |
| sigfox | 15 | 1 | 已生成 | 失败 / 失败 | 0/4 | 89,365 | 已输出文件，Tamarin 拒绝解析 |
| LAK06 | 3 | 2 | 已生成 | 通过 / 通过 | 1/4 | 86,525 | 完成作者流程 |
| Naxos | 28 | 0 | — | — / — | 0/0 | 39,057 | UnexpectedCharacters: No terminal matches 'λ' in the current parser context, at line 1 col 24 |
| CCITT_X509_1 | 57 | 0 | — | — / — | 0/4 | 66,693 | SyntaxError: invalid syntax (<unknown>, line 23) |
| KEMTLS | 210 | 1 | — | — / — | 0/5 | 56,959 | RecursionError: maximum recursion depth exceeded |
| Yahalom | 38 | 1 | 已生成 | 失败 / 失败 | 0/6 | 51,026 | 已输出文件，Tamarin 拒绝解析 |
| Kao_Chow_v1 | 49 | 0 | — | — / — | 0/6 | 25,816 | SyntaxError: invalid syntax (<unknown>, line 42) |
| SPLICE | 24 | 1 | — | — / — | 0/6 | 27,550 | UnexpectedToken: Unexpected token Token('LPAR', '(') at line 1, column 9. |
| Otway_Rees | 29 | 1 | — | — / — | 0/8 | 28,007 | UnexpectedToken: Unexpected token Token('EQUAL', '=') at line 25, column 34. |
| Woo_Lam | 21 | 0 | 已生成 | 通过 / 通过 | 0/4 | 25,344 | 完成作者流程 |
| Denning_Sacco | 15 | 0 | 已生成 | 失败 / 失败 | 0/4 | 24,336 | 已输出文件，Tamarin 拒绝解析 |
| Neuman_Stubblebine | 48 | 1 | 已生成 | 失败 / 失败 | 0/6 | 52,790 | 已输出文件，Tamarin 拒绝解析 |

格式对照：4 份原始模型的顶层进程带有成对的 Markdown 代码围栏。仅删除两行围栏后，4 份经真实 Tamarin 转换成功（sigfox、Yahalom、Denning_Sacco、Neuman_Stubblebine）。这些副本单独保存在各协议的 evaluation/format-control 目录，未计入上表原始候选的通过数。

## 评分与解释

按 AutoSM 发布的 R 模型登记 73 条有明确参考判定的查询，剔除 sources 辅助引理。Naxos 的参考摘要没有可登记的判定。本次取得可比判定 4/73，其中原始候选自带的查询 0 项，经观测标注后实际取得判定 4 项。扩展 Generation 分为 10.38961038961039（百分制），ACC 为 1.0，F1 为 1.0。None 表示缺少相应观测。

本次 16 份实际输入与公开 SPTHY Generation 数据中的 51 条任务文本均无逐文本匹配。AutoSM-16 扩展分使用项目预先规定的 Generation 公式和外部参考，使用 CrypFormBench 的调和平均函数。公开工具包自带 Tamarin 适配器固定输出 unknown，聚合脚本使用占位计算。本实验以本机真实 Tamarin 检查实际候选。

先检查原始候选。能够确认角色、执行位置和各参数含义时，允许在单独的评测副本中增加事件，并附上预登记的原性质公式。每个标注对应候选哈希、插入位置和判断理由，位于 observations 目录。收发、运算、条件和进程保持原样。其余未取得可比较判定的查询计入覆盖率分母。ACC、F1 仅在获得判定的查询上计算。参考模型使用的假设可能与原始文献选段有差异。

例如，Woo–Lam 的参考判定区分了完成挑战值比对的 Commit_B 事件，也考虑了长期密钥泄露。候选中 B 解密得到 NB_from_S 后结束，未发现与此前 NB 比对的语句，也没有可对应的密钥泄露进程。把解密结束标成该认证事件会改变实验所问的问题，因此这组查询保留为无可比判定。

## 复现条件

固定 AutoSM c0fd24320cbadea32e97012436395921a67f0516 与 CrypFormBench b5540654533dbb7a491ece75e50c8da67defc604 快照。每个协议一轮，各自独立读取原文。用作者的 ccg_parser 提示、双换行分段、parse_doc、errs_report、T_transform、Rewriter、顶层进程生成与 SPEC_TEMPLATE。最多三轮修正；作者流程请求人工补充时保留问题。未给生成模型提供参考性质、参考模型或旧输出。

本地调用适配层把作者的多轮消息依序交给 Codex CLI，请求 gpt-6.2-sol、xhigh。CLI 回执报告 token，未独立返回实际部署身份；原 SDK 的 temperature 和输出 token 上限未由 CLI 强制执行。真实工具版本为 Tamarin 1.12.0、Maude 3.2.1。

两个长协议若沿用原分段，SSH 和 EDHOC 分别需要 79 和 246 次解译调用，另计修正和顶层生成。每段带上之前的消息，单纯按协议数外推用量会低估长文本开销。

评测登记及参考来源 · 逐查询与用量 · 模型与重写入口 · 评测程序

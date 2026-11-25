# GPT-6.2 Sol 直接生成 Tamarin · AutoSM-18

每个协议独立提交一次冻结的英文输入，xhigh，无检索、参考模型、返修或候选筛选。来源清单中 16 项标为一手文献，Kao–Chow v1 使用同作者会议版本，SPLICE 的目标英文版本仍待对版。CLI 回执记录了请求的模型、配置和 token 用量，未单独返回部署版本。

18 份输入，生成 18 份；Tamarin 1.12.0 解析 18 份，可导出 MSR 16 份。公开 CrypFormBench 版本 b554065 的 verify 与 aggregate 命令已运行；该版本的 Tamarin 适配器对所有文件固定返回 unknown。原样输出在 published-run 下。

先用 120 秒分别检查原始候选的语法和 MSR 导出。对能够运行且有对应关系的参考性质逐条调用 Tamarin，每条 600 秒，2 个 RTS 执行线程、2304 MiB Haskell 堆。SSH 的首次证明运行超过 11 GB 后停止，正式证明使用统一堆上限重新执行。核对角色、事件发生位置、事件参数和泄漏假设。只在评分副本的既有规则上添加动作标签。缺少对应事件、无法运行和超时均保留在总分母中。与参考判定相同包括正确复现一个不成立的性质。

| 范围 | 得到判定 / 登记性质 | 与参考一致 | ACC | F1 | Generation 扩展分 / 100 |
|---|---:|---:|---:|---:|---:|
| 全部 18 个协议 | 16 / 88 | 15 | 0.938 | 0.960 | 30.51 |
| 仅接受无警告判定，分母不变 | 11 / 88 | 11 | 1.000 | 1.000 | 22.22 |
| 与先前 AutoSM 运行重合的 16 个协议 | 16 / 73 | 15 | 0.938 | 0.960 | 35.61 |

按项目预登记定义，扩展分为 100 × HM(K/M, HM(ACC, F1))。verified 为正类，ACC、F1 只在 K 个明确判定上计算。分数衡量指定查询覆盖与判定一致性。

| 协议 | 生成 | 解析 | 导出规则 | 首条自带执行查询（60 秒） | 有判定 / 参考查询 | 与参考一致 |
|---|---:|---:|---:|---|---:|---:|
| Example | 是 | 是 | 是 | verified | 4/4 | 4 |
| Toy | 是 | 是 | 是 | verified | 3/3 | 3 |
| NSPK | 是 | 是 | 是 | timeout | 0/3 | 0 |
| NSSK | 是 | 是 | 是 | verified | 0/6 | 0 |
| sigfox | 是 | 是 | 是 | verified | 4/4 | 4 |
| LAK06 | 是 | 是 | 超时 | — | 0/4 | 0 |
| Naxos | 是 | 是 | 超时 | — | 0/0 | 0 |
| CCITT_X509_1 | 是 | 是 | 是 | falsified | 0/4 | 0 |
| SSH | 是 | 是 | 是 | timeout | 0/5 | 0 |
| EDHOC | 是 | 是 | 是 | timeout | 0/10 | 0 |
| KEMTLS | 是 | 是 | 是 | timeout | 5/5 | 4 |
| Yahalom | 是 | 是 | 是 | timeout | 0/6 | 0 |
| Kao_Chow_v1 | 是 | 是 | 是 | verified | 0/6 | 0 |
| SPLICE | 是 | 是 | 是 | timeout | 0/6 | 0 |
| Otway_Rees | 是 | 是 | 是 | verified | 0/8 | 0 |
| Woo_Lam | 是 | 是 | 是 | verified | 0/4 | 0 |
| Denning_Sacco | 是 | 是 | 是 | timeout | 0/4 | 0 |
| Neuman_Stubblebine | 是 | 是 | 是 | timeout | 0/6 | 0 |

### 结果解读

明确判定来自 Example、Toy、sigfox 和 KEMTLS。唯一不同的判定在 KEMTLS 的 false_secserv 查询。参考模型给出 falsified，本轮直接生成模型给出 verified。KEMTLS 的五个判定均伴有消息推导等良构性警告。只统计无警告判定时移除这五项，保留 88 项的总分母。

例如，Toy 的正常运行与两端密钥保密分别计分。参考结果是正常运行可达、两条保密性质均不成立，模型复现这三项时均记为一致。反过来，Yahalom 初稿虽然生成了密钥保密与认证查询，但没有提供参照公式中长期密钥泄漏的对应事件。因此相关查询记录为无法对齐。

参考查询的状态分布为 {"judged": 16, "no_reviewed_correspondence": 65, "msr_timeout": 4, "memory_limit": 2, "timeout": 1}。实际 CLI 回执合计输入 214,828 token（含缓存 75,392），输出 175,510 token（含推理 130,689），合计 390,338 token。

Naxos 计入生成与解析分母；冻结的参考记录里没有可用于评分的非辅助性质判定。自带的执行查询仅作补充，不计入固定参考分。结果反映单轮运行及已审查的事件对应关系；遗漏的可对应查询会影响覆盖率。论文原文与参考模型的抽象范围可以不同。配对的 16 项提供相同输入与参考分母，先前 AutoSM 运行没有使用这次的显式堆上限，直接比较还应核对资源设置和工具警告。

逐项真值、诊断及用量见 results.json；规则与事件对应见各 cases/*/evaluation/mapping.json；参考公式与哈希见 registry.json；原始输出、一次调用的回执、完整提示及候选均在 cases 下。

计分依据：[预登记设计](../../../../../autosm18-crypformbench-design-zh.md) · [CrypFormBench 原版适配器](https://github.com/Secbrain/CrypFormBench/blob/b5540654533dbb7a491ece75e50c8da67defc604/code/tools/adapters/tamarin.py)

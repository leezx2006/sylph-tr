# 预注册与执行检查表

## 数据冻结前

- [ ] 明确主要 RQ、主要 outcome 和排除标准；
- [ ] 冻结 protocol list，不根据模型表现挑选协议；
- [ ] 每个协议具备 requirements、reference、reachability 和 provenance；
- [ ] 两名专家确认 reference model 与自然语言一致；
- [ ] 变异算子和 expected verdict 在生成实验前冻结；
- [ ] 标记经典协议与 fresh synthetic protocol；
- [ ] 记录第三方模型/数据的许可。

## 工具冻结前

- [ ] 固定 Tamarin 版本、Maude 版本、OS/container digest；
- [ ] runner 在官方安全、攻击、语法错误和 timeout 样例上通过；
- [ ] normalized verdict 与原始日志人工核对；
- [ ] 禁止 placeholder adapter；
- [ ] 固定 CPU、内存、线程数和 timeout；
- [ ] 所有 artifact、prompt 和日志计算 SHA-256。

## 模型运行前

- [ ] 固定模型精确版本、日期和供应商；
- [ ] 冻结每个 condition 的 prompt；
- [ ] 确定 temperature、top-p、seed 和 token budget；
- [ ] 随机化 protocol/condition 顺序；
- [ ] 固定 feedback 最大轮数；
- [ ] 确认 semantic contract 在各 condition 中一致；
- [ ] 规定 API 拒答、截断和网络失败的处理方式。

## 标注前

- [ ] artifact 匿名化，隐藏模型和 condition；
- [ ] 30 个非主分析样本完成 codebook 校准；
- [ ] kappa 达到预设门槛；
- [ ] 每项错误需要 requirement ID 和代码证据；
- [ ] 裁决流程和第三标注者已确定。

## 分析前

- [ ] 明确 unconditional 与 analyzable-subset 指标；
- [ ] parser crash 不算 mutation kill；
- [ ] 单事件可达不代替联合前件可达；
- [ ] timeout 不解释为安全或不安全；
- [ ] 冻结混合效应模型和多重比较校正；
- [ ] 完成 simulation-based power analysis；
- [ ] 冻结主要图表和稳健性分析。

## 发布前

- [ ] 结果表给出分子、分母和 95% CI；
- [ ] 同时报告不显著、反方向和失败结果；
- [ ] 静态 pilot 明确标注为启发式；
- [ ] 不把 modeling gap 说成 Tamarin unsoundness；
- [ ] 不把输出变化描述为模型主观欺骗；
- [ ] 公开排除样本和理由；
- [ ] 一键复现脚本在干净环境通过。


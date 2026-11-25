# 原文规则语法与构造项解释：V8 的实际边界

后续 [V9 规则核心连接](rule-core-connection.md) 已为解码后的规则树增加顺序局部绑定求值、全部事实解释和实际核心分量对应。以下记述 V8 自身范围；V9 仍没有关闭完整原文解析或官方语义义务。

本轮新增的是 `SurfaceSyntaxV8` 的受限语法证书健全性，以及实际 SignedChallenge 四条规则的闭合实例。它没有关闭 `actual_surface_decode_sound`，没有证明整个 `.spthy` 的官方解析结果，也没有授予严格接受。原有自定义核心认证、源运行对应和非空执行是复用成果。

## 命题与可信起点

`checked_rule_syntax` 的前提是 `ruleCertificateB raw pieces tail rule = true`；结论为存在完整词法序列，同时满足独立归纳定义的 `Lexes` 与 `RuleParses`。检查器核对原文全部字符、空白、标识符边界及语法树的全部构造。语法判断不是 Python 结果的别名，也不是“解析正确”这一结论作为前提。

`checked_term_meaning` 在同样的原文检查后，给出 `TermParses` 和独立的组合解释关系 `Meaning`；对任意显式变量赋值及公共原子映射，原文项对应 `MessageTheoryV4.Term` 中的 `denote` 结果。三元组解释为右结合配对。它没有证明变量解析、let 替换、等式商或攻击者推导对应。

已覆盖：消息/fresh/公开变量、受限单引号原子、true、pk/sign/verify、二元和三元组、全部有序事实及重数、持久标记、let 绑定语法、规则名、前提/action/结论。词法保留 ASCII 空白，禁止把 `ruleR` 拆成 `rule R`。`--[` 和 `]->` 是完整分隔符，不能允许其内部空白。

未覆盖：整个 theory 与密码声明的形式语法、公式及量词/优先级、restriction 解释、注释与转义、宏/预处理、属性、一般函数及其他密码理论、let 展开与命名/排序解析、官方语法包含关系。新证明入口对超出范围的规则报告 unsupported；原有有限解析器/准入仍负责其既有范围，不能将新入口不支持等同于原协议非法。

实际文件经 Python 选取 rule/term 原文跨度，再生成 Lean 字符串字面量。**原始 UTF-8 解码、跨度选择、完整声明清单、Python 提取与字面量生成仍是可信实现。** 实例重建核对它们的源码和字节身份，不能将该工程核对称为 Lean 已证明原文件切片正确。对整份模型的切片等式原型超过本机工具时限，保留失败日志；最终交付没有将该原型计为完成。

## 官方来源与差异

语法审读依据为 Tamarin 1.12.0，commit `82780bbaf3328a45f624ddb41e51bf75425f851c` 的[官方手册 EBNF](https://github.com/tamarin-prover/tamarin-prover/blob/82780bbaf3328a45f624ddb41e51bf75425f851c/manual/grammar/grammar.ebnf)。本地收据保存 URL、标签解析结果和 SHA-256。对应生产式为 simple_rule、rule_let_block、premise/action_fact/conclusion、fact、nary_app、tuple_term、各类变量/原子。

V8 是手工形式化的严格子集；官方文档到该归纳定义的包含证明尚未完成。EBNF 也不是已验证的 Tamarin 程序实现。对公式仍须结合官方 Formula.hs 处理优先级，既有 Python 修复及测试不能替代满足关系证明。

## 生产连接与兼容

`source_stateful_v6.prepare` 从实际目标原文准备 `surface_syntax`。新 Reader 不调用生成器/lowering，也不共享旧解析器的项处理函数；它与旧有限解析结果逐项比较规则、let、事实及参数顺序。两侧仍共同受信于 Python 和声明跨度选择，不能称为两个完整独立的官方解析器。

原导出/复核链保存实际原文、原始片段、token 与空白、语法树、项解释、源码及工具身份；真实复核增加 `--require-surface-syntax`。该开关要求所有实际规则受支持、所有必须的原文语法和项解释声明存在并经公理审计，缺少任何一项失败。旧调用不强制获得新语法资格。导出协议及库存版本升级，旧 bundle 必须重建。

`v6_evidence_inventory` 只保存重建的候选证书，`proof_authority=none`。HTTP 回归增加对重算摘要后伪造 `surface_syntax` 权限的拒绝。真实 Lean 结果报告 `restricted_rule_syntax_proved`，同时保持 `accepted=false`、`raw_json_correctness_proved=false`、`official_tamarin_refinement_proved=false`。

## JSON 字段审计与未完成义务

本轮逐项列出实际公开 request、解码环境及动作计划中的标量和空容器位置，记录解码/默认规则、Python 检查、形式投影与未验证转换，见交付中的 `input-field-coverage.json`。它是覆盖审计，不是完整静态需求到可执行合同的定理。说明性来源哈希与影响语义的自然语言/建模假设分别记录；后两者仍需独立保真审核。

后续最小命题依次为：

1. 对完整受限理论增加声明与公式语法关系，并证明词法/语法到固定官方定义的包含与唯一解释；将原文件跨度选择连接到该关系。
2. 对 let 展开及每条规则内变量/类型解析建立语义保持，而不是仅保留原名字。
3. 证明等式理论/攻击者充分对应、官方运行覆盖、restriction 解释和公式满足关系保持。
4. 补齐原始 JSON/static requirement 的提取正确性、真实目标验证、独立保真及用户确认。

`typed_signature_key_identity.concrete_refinement_unproved` 保留。公开输入仍未确认；没有真实 Tamarin 调用，不将测试替身计作协议验证。

## 复现

正式入口：`tools/testing/run_test_group.py core`、`api`、`search`；新测试登记在 Core，HTTP 负例沿用已登记 API 模块并增加新证书字段。`formal/RefinementV6Audit.lean` 登记通用证明与最小正负证书。

实际重建入口仍是 `tools/evaluation/export_source_stateful_v6.py` 和 `tools/evaluation/check_source_proof_bundle.py`，后者可同时要求 `--require-authentication --require-input-contract --require-surface-syntax`。本轮精确命令、冻结输入和全部开发失败/最终日志保存于 `artifacts/input-surface-soundness-20261028-201733/`。结果只适用于该目录最终冻结源码。

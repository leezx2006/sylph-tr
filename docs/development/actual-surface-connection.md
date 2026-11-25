# 实际目标文本的消费合同

当前结论是有限目标语法的工程核对。它没有证明官方 Tamarin 解析器等价，也没有关闭官方执行语义或安全性质转移义务。

后续 [V8 原文语法证书](input-surface-soundness.md) 为实际四条规则和构造项增加了 Lean 检查的受限语法/组合解释。整份文本的跨度提取、声明/公式解析及官方包含关系仍未证明；这里的 Python 完整消费合同保持工程证据身份。

## 已确认并修复的公式解释错误

`canonical_formula_surface.parse_formula` 原先把 `==>` 与 `<=>` 置于同一优先级，并对二者使用左结合。对于实际模型中的 `"F ==> T ==> F"`，原 AST 为 `(F ==> T) ==> F`，真假值为假；Tamarin 1.12.0 的解析规则对应 `F ==> (T ==> F)`，真假值为真。这会改变被核对的目标公式，不只是显示格式。

修复保持已有有限语法，仅使蕴含右结合、等价低于蕴含，拒绝未加括号的等价链。显式括号仍决定分组。依据包括固定 `1.12.0` 标签的[官方语法说明](https://github.com/tamarin-prover/tamarin-prover/blob/1.12.0/manual/src/016_syntax_description.md#L173-L188)和[公式解析源码](https://github.com/tamarin-prover/tamarin-prover/blob/1.12.0/lib/theory/src/Theory/Text/Parser/Formula.hs#L84-L100)。源码中 `imp` 递归解析右侧，`iff` 的两侧分别解析一个 `imp`。这些引用是实现核对依据，不是数学正确性证明。

公开 SignedChallenge 已使用显式括号。保存的完整模型重新解析后，与其既有全部生成单元在既有合取/析取规范化后相同；本轮没有修改该模型、攻击者或目标。其他含未括号蕴含链/混合等价的输入可能改变解释，必须重验。解析器源码已经属于 `checker_sources.source_manifest` 的传递闭包，旧源码身份下的证据不能沿用。

## 原有拒绝行为与新增消费证据

低层 `parse_tamarin_surface` 专门解析规则，不独自承担公式或完整理论准入。主链的 `actual_units` 同时校验理论前缀、密码声明、全部规则、restriction、lemma 和终止符，独立源义务检查进一步检查所需规则和安全目标。审计确认：未知宏、方程、属性、不支持声明、结束后的代码及错误注释已有拒绝行为，不能将低层解析器的职责边界误报为主链忽略这些内容。

新入口 `prepare_surface(model, parsed_units=None, *, surface_mapping=None)` 提供以下证据：

- 引号感知的词法扫描独立枚举实际文本的规则、restriction、lemma 和唯一 `end`，与既有完整解析及规则解析结果逐项、按序核对。
- 原始 UTF-8 字节被连续源跨度覆盖，每段包含原字节摘要；注释和空白也保留在身份中。字符偏移与字节偏移分开记录。
- 消费全部受支持的理论及密码声明，绑定原始 AST、规范化后的 AST、显式命名映射和检查器源码。
- 若调用方传入已有解析结果，其完整内容必须与重新解析结果相同；缺项、增项、错序及旧左结合 AST 均拒绝。

扫描器负责完整清点，规则/项/公式正文继续由已有解析器处理；二者仍共享 `mask_comments`，并非两个完全独立的官方解析实现。正常声明被消费不等于语义获准：新增 `restriction Extra: "F"` 可被完整清点，但仍被独立源义务拒绝。该区别有贯穿实际编译与义务检查的回归。

合同明确返回 `proof_authority: none`、`official_parser_equivalence_proved: false`、`protocol_security_proved: false` 和空的 `discharged_blockers`。调用方应即时重建证据，不能信任磁盘中一个旧 `status` 字符串。

## 尚未闭合的连接

后续 [RuleCoreV9](rule-core-connection.md) 新增了实际解码规则树的 let/事实解释及核心分量对应。它缩小了该局部转换的可信边界，仍不证明整份文本、官方 let、官方运行或公式解释；下表五项义务继续阻断。

| 义务 | 本轮实际增加的依据 | 仍需完成 |
| --- | --- | --- |
| `actual_surface_decode_sound` | 原文全跨度清点、声明覆盖、真实语义偏差修复、AST 绑定 | 证明受支持文本按官方词法/语法解析后的结构与形式目标相对应；包括项、let、变量/排序、元数、声明与公式，Python 转换仍受信 |
| `admitted_equational_semantics_adequate` | 固定官方 signing、pairing 参考来源 | 构造项核心与官方签名/配对等式商之间的充分对应 |
| `official_core_run_coverage` | 实际规则清单完整性 | fresh、攻击者推导、线性重数、持久事实及内部步骤的官方运行覆盖 |
| `equality_restriction_guard_equivalence` | 既有核心内 guard/全局条件连接不变 | 将核心条件连接到官方 restriction 在全部轨迹上的筛选含义 |
| `official_formula_satisfaction_preserved` | 公式参数/顺序保留及优先级修复 | 在正确轨迹映射下证明官方公式满足关系对应，含严格先后及单射参数 |

Tamarin 1.12.0 的[密码消息说明](https://github.com/tamarin-prover/tamarin-prover/blob/1.12.0/manual/src/004_cryptographic-messages.md)用于核对 signing 与配对语义范围。引用手册、单元测试和字节清单均不关闭上表义务。未覆盖的官方语法继续拒绝或由既有准入限制，不能概括成“完整 Tamarin 解析器”。本轮没有执行 Tamarin `--parse-only` 或协议证明。

后续 [V11 参考连接](reference-syntax-equations.md)已证明完整受限文本到独立转录参考语法的嵌入，
以及限定 signing/pairing 项范围的归约和相等双向对应。转录到官方实现的正确性、官方 let/排序、
攻击者和运行连接仍开放，因此这两项义务仅取得分层进展，不等于官方语义已闭合。

后续 [V12 攻击者连接](intruder-execution-bridge.md)增加了独立 ground signing 参考推导到
不变核心的单向覆盖、带类型替换，以及参考输入限定的实际规则单步/有限运行覆盖。
该执行关系共享核心状态原语；固定官方 KU/KD 与 MSR 的充分性、辅助步骤和事件隐藏仍未证明。
实际候选另有满足原执行性公式的非空参考运行，不能用它替代全称认证或官方运行覆盖。

## 复现

在仓库根目录，使用已有环境：

```powershell
$env:PYTHONPATH='src;tests'
.venv/Scripts/python.exe -B -X utf8 -m pytest tests/unit/test_actual_surface_contract.py tests/unit/test_tamarin_surface_parser.py tests/unit/test_canonical_surface_normalization.py tests/unit/test_property_formula_hygiene.py -q
.venv/Scripts/python.exe -B -X utf8 artifacts/input-semantics-bridge-20261028-185734/surface-work/record_surface_evidence.py
```

`surface-work/` 保存修复前反例、修复后 AST、公开模型清单、兼容性比较、固定官方文本摘要及原始测试日志。首轮测试夹具错误和 Windows 超长测试 ID 的失败日志也保留；后续修正了夹具绑定和测试 ID，未削弱目标断言。Core/API/Search 与实际 Lean 证据由本轮总交付分别登记，不能从这里的定向测试推定全部通过。

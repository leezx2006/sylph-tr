# Transcript 构造进入实际 Lean 局部块重放

日期：2026-09-05。完整目标继续进行，认证门未解除。

## 本轮推进

上一轮补了实际 transcript 构造漏检。本轮将 build_transcript、bind_identity、bind_context 接入原 Lean 局部块导出器，复用已有 SourceExpr.pair、TargetExpr.binary 和具体块编译／执行定理，不增加第二套生产协议语言。

- 源侧按固定源动作提取字段或“前缀＋新增身份／上下文”。
- 目标侧解析实际 let 绑定，不复制源侧表达式。
- 多字段 tuple 以右结合二元 pair 表示；已解析的显式嵌套子项保持完整，不递归拍平。
- transcript 作为已有 assign 指令进入原局部块；普通赋值继续清除同槽位旧验证标记。
- 报告新增 transcript_bindings，记录源位置、components、实际构造文本及块内指令位置。每项保留 tamarin_normalization_proved=false。
- 逐个构造产生独立负控，即使它不是块的最后一条指令，也篡改其实际目标 tuple 操作数并要求 Lean 拒绝。

报告版本为 `sylph-tr.lean-block-export/1.5`。没有修改生产编译器输出；网络、fresh 分配、状态、MAC 操作等原未证明执行边界没有因此被消除。

## 锁定 Tamarin 的 tuple 语义探针

先运行独立语义探针，再依据结果扩展解析。证据：[tuple-probe-6opopoxw/summary.json](../../artifacts/tuple-probe-6opopoxw/summary.json)。

| 探针 | 结果 |
|---|---|
| 存在观察到 tuple 的执行 | verified |
| `<a,b,c>` 与 `<a,<b,c>>` 相等 | verified |
| `<a,b,c>` 总与 `<<a,b>,c>` 相等 | falsified |
| `<a,<b,c>,d>` 与 `<a,<<b,c>,d>>` 相等 | verified |
| `<a,<b,c>,d>` 总与 `<a,b,c,d>` 相等 | falsified |

5 项目标调用均退出码 0，3 verified、2 falsified，无 timeout／unknown／tool_error。输入字段通过网络输入模式绑定，并非只选几组固定字符串。实际输出显示良构通过，Tamarin 1.12.0、Maude 3.2.1；工具树仍报告未提交修改。

这是锁定工具的语义探针，不是安全协议实验，也不是完整解析器 refinement。不同 tuple 表面写法可能表示同一右结合二元项，不能据此将它们算成不同协议结构。

## Lean 重放与负控

两份真实 canonical 保存输入：[lean-bridge-ws6np8o6](../../artifacts/lean-bridge-ws6np8o6/summary.json)。
分阶段构造的确定性开发样本：[lean-bridge-qaclt1qw](../../artifacts/lean-bridge-qaclt1qw/summary.json)，完整输入保存在其 `0/input.json`。该样本不是 LLM 盲测，亦未声称本轮新经 Tamarin 证明其安全。

| 输入 | 局部块 | 源操作覆盖 | 指令数 | 未证边界操作 | Transcript 构造／负控 |
|---|---:|---:|---:|---:|---:|
| 保存的签名状态模型 | 2 | 5 | 5 | 11 | 2／2 拒绝 |
| 保存的 MAC 状态模型 | 3 | 3 | 3 | 13 | 2／2 拒绝 |
| 分阶段身份／上下文绑定 | 3 | 13 | 14 | 8 | 8／8 拒绝 |

全部见证由新建 Lean 依赖目录检查，退出 0，无警告或 sorryAx；打印依赖只出现 propext、Quot.sound。12 个 transcript 负控、8 个块末操作数负控、1 个验证守卫删除负控和 30 个状态声明负控均按具体等式失配被拒绝。见证文件字节哈希与导出报告一致。

分阶段样本中的 8 个构造为 2 个 build_transcript、2 个 bind_identity、4 个 bind_context。相较上轮同两份保存签名／MAC 输入，覆盖源操作从 4 增至 8、未证边界从 28 降至 24，仅对应新增的 4 个 transcript 构造；不是整个协议已被证明。

本轮没有新增通用 Lean 定理，使用已有任意有限表达式／块对应定理生成具体实例。MAC 输入仅有其 transcript 和部分事件进入已支持片段，MAC 原语与状态来源仍在边界中。

## 测试与复现

先观察到四种多字段 tuple 解析失败、缺少 transcript 导出，以及平铺／分阶段真实重放缺少构造记录，再实现。5 项既有拒绝行为测试确认单字段 tuple、尾逗号、缺失字段／闭合符及尾部垃圾不会被宽松解析。

新增 12 项专项测试通过；最终 20 个相关组件测试文件 **319 passed、0 failed、0 skipped，189.08 秒**，见 [JUnit](../../artifacts/lean-transcript-regression-20260905.xml)。不是全仓库测试；没有调用 LLM 或修改冻结实验。

实际修改：

- `src/sylph_tr/verification/lean_block_export.py`
- `tools/evaluation/run_lean_block_bridge.py`
- `tests/test_lean_transcript_blocks.py`
- `tests/fixtures/transcript-tuple-semantics.spthy`
- `tools/evaluation/run_tuple_encoding_development.py`
- 本报告及总状态文档。

对应原目标的消息／密码项结构保留、transcript 绑定和具体编译证据。沿用本地技术路线的有限明确语义、原有 IR 和实际后端验证原则；未把文献结论直接当作本项目已证定理。

仓库根目录：

```powershell
$env:PYTHONPATH='src;tests'
$env:PYTHONIOENCODING='utf-8'
& 'C:/Users/Leezx/AppData/Local/Programs/Python/Python312/python.exe' tools/evaluation/run_tuple_encoding_development.py
& 'C:/Users/Leezx/AppData/Local/Programs/Python/Python312/python.exe' tools/evaluation/run_lean_block_bridge.py --evidence artifacts/verified-state-8_m6m6ai/signature/event-compilation-input.json --evidence artifacts/verified-state-8_m6m6ai/mac/event-compilation-input.json --evidence artifacts/lean-bridge-qaclt1qw/0/input.json --negative-control
& 'C:/Users/Leezx/AppData/Local/Programs/Python/Python312/python.exe' -m pytest tests/test_lean_transcript_blocks.py -q
```

Lean 4.33.0；其二进制与依赖源码哈希在重放 summary。Git HEAD `40542017b67da64916caa342f77213570c0f45e4`；保留已有工作区修改，没有清理或提交。

| 文件 | SHA256 |
|---|---|
| lean_block_export.py | `b291d0ff566bc7bcdb5a64cfed19906f108999b2f117dd2bb9029c7a3e398df9` |
| run_lean_block_bridge.py | `3f1ea2774628a8eaddbc2f10a38417aa467171b70cd24f85426ac58b415acfde` |
| test_lean_transcript_blocks.py | `48ed097ed6d21ad041b2063cce758dafdd14df98a688e5851718ddbb325f52fb` |
| transcript-tuple-semantics.spthy | `8de8ece68a745043b379f26089611ca821c0086daadaf4bc206aa96361b5a68f` |
| run_tuple_encoding_development.py | `6166d548ea35645ac7df43c59b03b839c16e989614e981eed34bfdb35ce31c1a` |

## 未完成义务

Lean 检查的是两侧提取后的有限块。Python 提取器、tuple 表面语法到二元项的完整语义对应、实际 Tamarin 析构／限制、规则原子性、变量替换、初始化和状态来源等仍未证明。语义探针不能替代这些普遍命题。

full_refinement_proved 与 certification_unlocked 继续为 false。保存协议本轮没有重跑安全证明；唯一新 Tamarin 运行是 tuple 语义探针。自然语言保真、完整状态执行对应、受约束搜索与隔离 RAG 修复仍在原目标内。未读取 blind-oracle。**LLM 生成成功率提升：尚未验证。**

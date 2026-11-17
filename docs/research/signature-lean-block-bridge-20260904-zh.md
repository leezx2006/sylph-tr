# 真实保存产物到 Lean 局部块的实验桥接

日期：2026-09-04。完整目标仍进行中；本轮是离线开发重放入口，未接成生产主链的强制认证门。

## 实际接通的部分

新增 `src/sylph_tr/verification/lean_block_export.py`，读取原主链保存的完整需求、源动作计划和实际编译产物。
先验证需求／源动作并重新运行独立编译证据检查，不相信保存的 passed 字段，也不重新调用编译器生成一份替代目标。

之后分别提取：

- 源侧：从 build_pair、encrypt_registered、sign_registered、decrypt_owned、project_pair 构造 SourceInstruction；
- 目标侧：从实际 codegen rule 的 let-binding 文本解析 TargetInstruction，保留实际参数、嵌套和密钥引用；
- 名字映射：保存值槽位、公有原子槽位、精确 owner/key 槽位；
- 不支持部分：逐操作记录为 boundary_operations，切断局部块，不静默拼接边界两侧的执行。

每个候选局部块输出两条 Lean 特化结论：实际提取的目标块等于源块编译结果；其执行满足上一阶段 run_compilation。
第一条由 Lean 对具体两个独立提取的 AST 进行定义归约核对，不以一个未证明的“目标块正确”布尔值代替。
导出的 Lean 源码只含数字及固定构造器，不直接将用户标识符或原始项文本插入可执行 Lean 代码。

导出报告仍为 exported_unchecked，lean_executed=false、full_refinement_proved=false、certification_unlocked=false。
只有随后真实运行的重放清单才记录 candidate_block_proofs_checked；该字段不签发协议或保真证书。

## 真实产物重放

最终证据：[lean-bridge-ncdlq1_r/summary.json](../../artifacts/lean-bridge-ncdlq1_r/summary.json)。

| 保存的开发模型 | 局部块 | 覆盖的源赋值操作 | 明确列出的边界操作 |
|---|---:|---:|---:|
| Sigfox identity-observed | 2 | 6 | 10 |
| Sigfox public_key-observed | 2 | 6 | 11 |
| encrypted-only | 2 | 2 | 5 |
| Sigfox identity-corrupt | 2 | 6 | 11 |

共四份原主链保存输入、八个局部块、二十个赋值操作；不是八个新协议或完整程序证明。
全部八个块的两个特化结论通过，四份有意改坏目标块的负控均以具体 rfl 不匹配错误被拒绝。
负控保留源块，只把首块最后一个实际目标表达式替换为公开原子；没有把编译器报错、导入失败或超时算作成功拒绝。

错误 nonce 交付模型的计算片段同样能通过：其错误行为位于未覆盖的 fresh／事件边界，
这直接说明“局部计算对应”不是“整个模型安全”或“认证字段正确”的充分证据。

重放只读取前期开发目录 `event-binding-a_732jii` 与 `decrypt-guard-ju5fbqog` 内保存的输入，
没有调用 LLM、没有重新调用 Tamarin，没有读取 blind-oracle 或修改冻结实验。
旧 Tamarin 结果仍属于原模型／原运行，不能冒充本轮新调用。

运行工具 `tools/evaluation/run_lean_block_bridge.py` 为每次运行创建独立目录，复制 Lean 依赖源码、Python 导出器和运行器快照，
从这些 Lean 源码重新生成依赖，再检查每个 Witness.lean；保存完整 stdout/stderr、退出码、输入、导出报告和负控。
Lean 4.33.0 的实际版本输出和二进制哈希已保存。未使用旧 olean 验证被改过的源文件。

## 测试与证据修复

首批四个 Python 测试先因导出功能缺失失败，实现后通过。
覆盖源／目标分别提取、实际目标项被篡改时拒绝、未知／尾随项语法拒绝，以及导出不冒充内核检查。
首次三份产物试跑的 Lean 结论通过，但字节审计发现 Windows 默认换行转换使 Witness 文件哈希与导出文本哈希不一致。
中间目录 `lean-bridge-33bsl4fd` 原样保留，不作为最终哈希绑定证据。

新增失败测试后，统一以显式 LF 写入 Witness／Negative 文件。
最终四份产物独立重跑，实际文件字节 SHA256 与导出报告一致；同时核对完整输入、编译证据、报告及复制源码哈希。
正例输出没有 sorryAx 或 error；负例确为 Lean 定义等式失配。

最终五个组件文件共 68 passed、0 failed，3.99 秒：
[lean-block-export-final-regression-20260904.xml](../../artifacts/lean-block-export-final-regression-20260904.xml)。
其中新文件含五个测试。没有声称重新运行全仓库测试；本轮没有修改既有生产管线代码或原编译器。

## 不能跨越的边界

这是把**真实产物中的计算片段**送入已有形式化模型，不是完成整个 Python→Lean→Tamarin refinement。

- 目前只提取五类赋值操作；verify、compare、derive_public_key、事件、fresh、收发、状态和终止都明列为边界。
- 每个块从独立的编码源状态开始。没有证明块间边界如何生成下一块的输入、密钥快照或权限。
- Python 提取器、字符串解析、槽位映射仍是未证明的桥接代码；单元测试与实例核对不能替代其普遍可靠性证明。
- adec／fst／snd 被抽象为已检查的构造项操作，依赖此前 Python 对必要 Eq／Equality 的检查；
  该抽象与完整 Tamarin 总析构项、等式重写、任意替换之间的语义对应仍未证明。
- 没有完整事件向量、Property AST、自然语言保真、MSR 状态、fresh 唯一性或跨规则轨迹结论。
- 不解锁认证，不把部分覆盖报告变成完整通过；MAC／DH 等其他语义仍需扩充。

上述边界保留为完整目标的后续义务，不把本轮切取的片段重新定义成项目最终验收范围。
下一步需连接校验和事件，再建立边界状态／权限与完整规则语义的对应；受约束搜索、隔离 RAG 与公平实验仍未完成。
**生成成功率提升尚未验证。**

## 复现与源码

```powershell
$env:PYTHONPATH='src;tests'
$env:PYTHONIOENCODING='utf-8'
python -m pytest tests/test_lean_block_export.py tests/test_event_compilation_check.py tests/test_mac_comparison_compilation.py tests/test_event_argument_correspondence.py tests/test_semantic_asymmetric_encryption.py -q --tb=short
python tools/evaluation/run_lean_block_bridge.py --evidence artifacts/event-binding-a_732jii/identity-observed/event-compilation-input.json --evidence artifacts/event-binding-a_732jii/public_key-observed/event-compilation-input.json --evidence artifacts/decrypt-guard-ju5fbqog/encrypted-only/event-compilation-input.json --evidence artifacts/event-binding-a_732jii/identity-corrupt/event-compilation-input.json --negative-control
```

| 本轮实现 | SHA256 |
|---|---|
| src/sylph_tr/verification/lean_block_export.py | f10628f0202d7c99c89e71ebc9f81a3ae9959c13d547c46c22e6aa49aecdcbbb |
| tools/evaluation/run_lean_block_bridge.py | db5ef399409dd5546b76928c982fedf3e8d8dd6271c88297efc9da303ac026be |
| tests/test_lean_block_export.py | 6b31c8a6d84d8fe69ee966055602eb8018c96e565016dcd27ffb61144caf8d04 |

Git HEAD 40542017b67da64916caa342f77213570c0f45e4；保留用户未提交工作区，未提交或清理无关文件。
理论基础与范围见[上一阶段块语义证明](signature-block-semantics-20260904-zh.md)及资料包技术路线 §5–§6。

# 事件验证前置条件与未证明边界的失败关闭

日期：2026-09-05。阶段性进展；完整目标尚未完成，认证门保持关闭。

## 本轮修正

上一阶段已把实际验签输出提取为 verifyBind，但事件导出仍只含参数，未包含 Requirement Environment 的 guard_verified。本轮修正这一缺口，继续使用原生成链保存的产物与已有 SignatureBlock 定义，没有新增协议设计管线。

修改三个文件：

- `src/sylph_tr/verification/lean_block_export.py`：导出格式 1.3；每个受保护事件前生成 requireVerified。只接受同一个局部块中较早的、已提取的 verifyBind 作为来源，并核对实际规则中的非持久 Eq(output,true)。记录事件、源操作位置、验证生产者位置、实际 Eq 参数与所属块。
- `tools/evaluation/run_lean_block_bridge.py`：增加逐项删除目标 requireVerified 的真实 Lean 负控，并将任何负控未被有效拒绝视为运行失败。
- `tests/test_lean_block_export.py`：新增事件前置条件、跨边界拒绝、源操作计数及真实 guard 删除负控测试；当前该文件 20 项测试。

跨 fresh、收发或其他尚未证明的边界时，清空局部验证来源。后续事件若仍需要该来源，则记录为 boundary_operations，附 unresolved_verified_refs，不将其简化为无条件事件。

一个源事件现在可能导出多条指令。covered_operation_count 按唯一源操作计数，exported_instruction_count 单独记录指令数，避免把增加的检查算作新增协议操作覆盖。

对应原任务第五、六节的验证证据、事件依赖及具体执行对应义务。沿用本地文献资料中的显式语义与确定性编译路线，不直接挪用外部定理。

## 新鲜验证结果

最终证据：[lean-bridge-4iiahyi2/summary.json](../../artifacts/lean-bridge-4iiahyi2/summary.json)。

| 保存输入 | 局部块 | 覆盖源操作 | 边界操作 |
|---|---:|---:|---:|
| identity-observed | 2 | 12 | 4 |
| public_key-observed | 2 | 12 | 5 |
| encrypted-only | 2 | 3 | 4 |
| identity-corrupt | 2 | 11 | 6 |
| equal comparison | 2 | 2 | 4 |
| unequal comparison | 2 | 2 | 4 |
| 独立验签 Receipt 测试变体 | 3 | 10 | 7 |
| 合计 | 15 | 52 | 34 |

52 个源操作导出 57 条局部指令，包含 5 个有明确同块来源的验证前置条件。15 个具体翻译等式与 15 个执行对应特化结论通过 Lean；15 个操作数篡改负控和 5 个前置条件删除负控均产生具体 rfl 不匹配，合计 20 个有效拒绝。

相较上一阶段 55 个源操作覆盖，本次少 3 个：identity-corrupt 的一次交付事件，以及 Receipt 测试变体的两次事件。它们并非已证明错误，而是验证来源跨过本导出器尚未证明的边界，不再计入已覆盖。实际源模型和其安全结果没有因此改变。

本轮未修改 Lean 形式定义。重新构建依赖、运行全部 24 个形式例子，并复核 14 条定理公理输出，无 sorryAx、用户公理或错误输出。此次实例继续依赖既有具体 run_compilation，而非未经证明的模拟假设。

五个相关 Python 组件共 **83 passed、0 failed、0 skipped，30.46 秒**，见 [JUnit 报告](../../artifacts/lean-event-guards-regression-20260905.xml)。先观察缺少 guard 指令、跨边界事件未拒绝以及缺少 guard 负控的失败，再分别实现并验证。不是全仓库测试。

逐份核对了源操作／边界计数、指令计数、guard 链接的生产者顺序和同块位置、实际 Eq 参数存在性，以及输入、编译证据、报告、Witness、负控和工具源码快照的哈希。实际 Lean 4.33.0，提交 `d8b18978322de05a8f3dba51ef03cf5461676c17`，二进制 SHA256：

`dd86e9b24990b1da425ea4af910f016e4db8f9a25c9ddad27bc6bee3690e677f`。

没有调用 Tamarin 或 LLM；旧模型安全结论仅属于旧运行。Receipt 是显式桥接测试变体，不是冻结协议的自动修复，也不计作协议安全实验。未读取 blind-oracle，未更改冻结实验。

## 复现与源码

在仓库根目录：

```powershell
$env:PYTHONPATH='src;tests'
$env:PYTHONIOENCODING='utf-8'
& 'C:/Users/Leezx/AppData/Local/Programs/Python/Python312/python.exe' -m pytest tests/test_lean_block_export.py tests/test_event_compilation_check.py tests/test_mac_comparison_compilation.py tests/test_event_argument_correspondence.py tests/test_semantic_asymmetric_encryption.py -q
& 'C:/Users/Leezx/AppData/Local/Programs/Python/Python312/python.exe' tools/evaluation/run_lean_block_bridge.py --negative-control --evidence artifacts/event-binding-a_732jii/identity-observed/event-compilation-input.json --evidence artifacts/event-binding-a_732jii/public_key-observed/event-compilation-input.json --evidence artifacts/decrypt-guard-ju5fbqog/encrypted-only/event-compilation-input.json --evidence artifacts/event-binding-a_732jii/identity-corrupt/event-compilation-input.json --evidence artifacts/mac-compare-o_5hzuqc/equal/event-compilation-input.json --evidence artifacts/mac-compare-o_5hzuqc/unequal/event-compilation-input.json --evidence artifacts/lean-bridge-6_r9lr7i/0/input.json
```

Git HEAD `40542017b67da64916caa342f77213570c0f45e4`，既有脏工作区保留，未提交或清理。

| 文件 | SHA256 |
|---|---|
| lean_block_export.py | `07662bcd8528278c286986c4a3fcde6fc6dca76c45ff209b8b370449082af593` |
| run_lean_block_bridge.py | `3ab7c1842f6df81231861903eb3f11b712ec4461a690d05a79a31c07aacd71aa` |
| test_lean_block_export.py | `345baf9b93d28276f03e7b36283a4cfdcef3f6e696610883293a89492038383a` |

## 边界与下一步

本轮证明对象仍是分别提取的局部源／目标块。Python 提取器、Eq 到内部布尔标记的规范化、源 guard 位置到原子 MSR 动作的对应、事件向量打包和变量／密钥槽位映射仍未普遍证明。guard 链接保留 normalization_proved=false。

Tamarin 同规则事件共享时间点；此处列表顺序不表示不同协议时间点。任意编码初始状态中的 true 也不证明它来自真实历史验签。本次只接受同块来源，是保守覆盖策略，不是已经解决全部跨规则来源问题。

后续必须连接网络／fresh／状态边界、Verified 的实际存储及来源、完整规则／轨迹对应。完整自然语言保真、受约束搜索、隔离 RAG 修复和公平新协议实验仍在原目标中，不能用此次 15 个局部块替代最终验收。

**没有解锁认证；生成成功率提升尚未验证。**

# 类型化签名 guard 接入表层规则与共享轨迹

日期：2026-09-05。阶段四的增量工作；完整目标尚未完成。

## 解决的断点

上一轮证明了 round-trip-checked 签名 guard 的单向可靠性，但实际表层规则仍只运行
`executeRuleWithGuards`。新的检查此前没有参与规则准入或整段轨迹执行。

本轮新增规则/轨迹适配器，复用现有 `executeRule` 的前提匹配、替换和状态池执行，
只替换 guard 求值；Out 入队、In 交付复用原 `stepTrace`，没有另建协议生成生产线。
Python 导出的实际共享轨迹同时运行新检查，并要求非空成功和完整最终状态一致。

## 有限 guard 语义

- `projectedTrue`：接受 true 原子或通过已证明可靠的还原检查的签名验证表达式。
- `projectedGuardFact`：非 Eq 事件按原执行器处理；Eq 必须正好有两个参数。
- 两个完全相同的原始项可直接比较相等；其他 Eq 必须两边都独立计算为 true。
- `Eq(verify(...),true)` 与反向排列均支持。
- 错消息、错密钥、原子投影碰撞、未映射项和 Eq 参数错误不能通过验签检查。

这是保守子集，不是任意 Tamarin 等式归约器。两个不同项可能在完整等式理论中相等而被此检查拒绝；
拒绝不表示协议存在攻击。普通签名仍不提供攻击者消息恢复能力。

## 新增 Lean 证明

1. `projected_true_sound`：新检查接受的真值表达式在表层 normalizeTerm 中为 true。
2. `projected_guard_fact_sound`：新 guard 接受蕴含原表层 guard 接受。
3. `execute_projected_rule_refinement`：新规则执行接受时，原执行器产生同一个完整 RuleExecution，
   包括 substitution、actions、produced 和 nextPool。
4. `step_projected_trace_refinement`：每个接受步骤在原执行器中产生同一个 TraceState。
5. `run_projected_trace_refinement`：对任意有限步骤列表和初末状态，上述关系按列表归纳保持。

没有假设整个模拟关系成立。逐层依赖的是上一轮已证明的投影验签可靠性，以及本轮对具体执行函数的证明。
所有新定理的标准依赖为 `propext`、`Quot.sound`；没有 sorry、admit 或用户公理。

必须限定结论：两边共用表层规则匹配器和同一个状态表示。这是 **guard 替换适配器的轨迹单向可靠性**，
不是完整类型化 `SignatureStateMachine` 到原始 Tamarin 的状态关系证明，也不是官方 MSR refinement。

## 工程接入

修改文件：

- `formal/experimental/TamarinSurfaceSignatureBridge.lean`
- `formal/experimental/TamarinSurfaceSignatureBridgeTests.lean`
- `src/sylph_tr/verification/lean_block_export.py`
- `tools/evaluation/run_lean_block_bridge.py`
- `tests/test_lean_machine_segments.py`

导出 Witness 新增 `raw_surface_projected_trace_result`，直接使用实际五条解析规则、共享初态和九步轨迹，
并检查结果非空及其与原执行器最终状态完全相等。还实例化通用 `raw_surface_projected_trace_refinement`。
runner 必须同时通过原项桥与新轨迹定理检查才报告该候选桥通过。非签名案例仍为 unsupported。

实际导出测试另外破坏映射或移除逆映射，要求整段新轨迹返回 none，不仅检查孤立签名函数。

## 本轮验证

测试先于实现：新增规则 API 与轨迹 API 的 Lean 测试分别因缺失功能退出码 1。
实现及具体证明后，独立 Lean 测试返回码 0。第一轮集成回归为 13 passed、1 failed（320.49 秒），
失败为签名案例触发整组检查外层 180 秒时限，不是 Lean 判定某个目标为假。
原始失败记录保留在 `artifacts/signature-bridge-rule-trace-20260905.xml`。
同一正向 Witness 独立重验返回码 0、无错误或警告，耗时 2.269 秒。

发现实际导出对整段轨迹重复计算后，将最终状态相等的检查改为复用非空定理与通用单向对应定理，
减少重复内核计算；没有放宽原 180 秒整组门限、60 秒单次 Lean 门限或删减负例。
第二轮使用独立 JUnit 文件，最终 **14 passed、0 failed、0 errors、0 skipped**，
退出码 0，用时 324.49 秒（5 分 24 秒）。签名、非签名和共享状态回归全部完成。
这不是生成成功率实验；时间也不能与首次提前失败的套件总时间直接作性能比较。

第二轮签名案例通过原门限，隔离证据为 `artifacts/lean-bridge-z9aqneue/`：
12/12 依赖模块、11/11 Lean 测试组和实际 Witness 均返回码 0，46/46 结构负控拒绝。
`raw_surface_projected_trace_refinement` 由内核检查；完整 refinement 与认证标志均为 false。

| 文件 | SHA-256 |
|---|---|
| `TamarinSurfaceSignatureBridge.lean` | `9b27cd580d46cd7e9391fa38f81e91bd36c688abcff8cd70c6f50ba68e7a243c` |
| `TamarinSurfaceSignatureBridgeTests.lean` | `258211ce0beafe191c4eef63eab8b311c37d38aac60fcce3ec7f101d3093b1d1` |
| `lean_block_export.py` | `2ff19c796bf39f9f11fb94ced7983477f1fcf5862938707b3f613c6804ff32b5` |
| `run_lean_block_bridge.py` | `06d194a7a56cf3ca37cc4b84c75312211f34df9f1e818f9ff771c865f5c7682e` |
| `test_lean_machine_segments.py` | `2977eb7efe109de8f3f5123d0404e7cda86e8545c6f003f09cd37cbbe41c303d` |
| `lean-bridge-z9aqneue/summary.json` | `4f138ea13dd8dc1f74dd3f73d42c099e54019b5f31e7869eec5be2d19c091719` |
| `lean-bridge-z9aqneue/0/Witness.lean` | `07400f4e4e2d0baae933cbd23e9a0ecbfcce1c215151db85dcc72c9c2ff6c3ff` |
| 最终 JUnit | `0a60b62b7cec5d6dae3218cbb0736e901c615bd3ac12ee64a73d4fd540bb6a9d` |

工具链为 Lean 4.33.0；二进制 SHA-256
`dd86e9b24990b1da425ea4af910f016e4db8f9a25c9ddad27bc6bee3690e677f`。
最终 JUnit 套件时间为 324.291 秒；签名测试（含 runner 与后续独立探针）为 134.195 秒。
所有编译产物位于隔离 artifacts 目录，`formal/experimental` 没有 `.olean`；`git diff --check` 通过。

复现（仓库根目录，PYTHONPATH=src）：

```text
python -m pytest tests/test_lean_machine_segments.py -q --junitxml=artifacts/signature-bridge-rule-trace-final-20260905.xml
```

本轮不运行 Tamarin 或 LLM；不读取盲测 oracle，不改变冻结预算，不签发证书。
完整 refinement 与认证继续关闭。此前 34/34 和 350/350 只代表相应历史版本，不冒充本轮结果。

## 文献与下一步

沿用资料包 L2 的逐候选检查与 L5 的显式状态关系/逐步证明方法，不继承原论文定理。
本轮没有增加新的外部文献结论。

下一步需要建立类型化状态机的局部槽位、状态帧、验证证据与表层 fact pool 的真正跨表示关系，
同时补足加密嵌套的对应。不能把当前同池执行证明替代这项工作。完整 Tamarin 语义、全局新鲜性、
自然语言保真和公平生成实验仍未完成；生成成功率提升尚未验证。

Git HEAD：`40542017b67da64916caa342f77213570c0f45e4`；已有脏工作区保留，无 commit/reset/清理。

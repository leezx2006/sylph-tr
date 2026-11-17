# 实际状态事实与类型化帧的有限桥接

日期：2026-09-05。状态：增量实现与验证；完整目标尚未完成。

## 本轮改进

此前状态声明、类型化帧和表层共享轨迹分别有检查，但缺少直接比较实际状态内容的证据。
本轮新增 `TamarinSurfaceStateBridge`，将实际 GroundFact 投影到既有 `Frame Target`，不引入新生产 IR。

- 核对事实符号、持久性、owner 原始项、字段数量与顺序。
- 普通消息字段使用 round-trip-checked 项投影。
- Verified 字段必须是实际签名验证表达式，不能只凭裸 `true` 恢复验证标记。
- 验签表达式必须对应本状态中指定索引的 transcript 和指定 Key(owner,id)。
- 多余/缺失字段、缺失绑定、越界索引、错误 transcript、错误密钥或 owner 均拒绝。

特别加入一个“签名确实正确但签的是其他消息”的负例：单独 `projectedTrue` 为 true，状态桥仍拒绝。
这避免把“任意验签通过”混同于当前状态的验证证据。

## 具体证明与边界

Lean 新增：

1. `verified_marker_sound`：接受的 marker 验证指定原始消息，公钥投影对应指定 Key，且表层验签成功。
2. `project_state_header_sound`：投影成功时，事实符号、持久性、owner 参数、帧 header 与 layout 满足 schema。

依赖只有标准 `propext`、`Quot.sound`，无 sorry、admit 或用户公理。
这些定理不证明 Python schema 提取器本身正确，也不证明任意外部输入事实具有可达性或合法来源。
当前只对实际生成的两类状态检查完整 cells 与类型化执行结果相等；任意 schema 的逐字段全局来源定理、
状态选择/线性消费的跨表示模拟和全轨迹关系仍未完成。

Header 没有额外 session 字段。本例挑战值作为消息字段保留，不能据此声称已证明全局 session freshness。
owner 原始项与类型化 owner 的对应依赖独立编译核对及显式 schema，不由数值恰好相同推断。

## 实际编译与执行接入

新增 Python helper 从已有编译证据提取 schema，不从目标事实的 `true` 字面量猜测 Verified 类型。
对每个源 Verified 槽查找唯一实际 typed `verifyBind`，再定位同一 state layout 内对应的 message 槽和注册公钥。
缺少 transcript、生产者有歧义或初始化状态尚不支持时，返回 unsupported，不能生成空成功。

签名开发模型实际映射：

| 状态 | 保存规则 | 原轨迹前缀长度 | Verified 绑定 |
|---|---|---:|---|
| PendingChallenge | Step_BobChallenge | 1 | 无 Verified 字段 |
| VerifiedPending | Step_BobVerify | 7 | 槽 5 → 数据索引 3（transcript），Key(0,0) |

两份 ground 状态从 `runProjectedTrace` 实际前态及 `executeProjectedRule` 的 produced 中取得，
不是直接写入预期结果。实际导出 Witness 检查投影非空与 header/layout 性质。
集成测试进一步运行已有类型化机器和消息交付，比较：

- 生成挑战后的实际 typed pool = PendingChallenge 的表层投影；
- 验签保存状态后的实际 typed pool = VerifiedPending 的表层投影。

比较发生在 Commit 消费状态之前，避免“两边最后都为空池”的无信息成功。
runner 对需要状态桥的签名案例强制检查 schema 数量、正向 Lean 结果和投影定理，失败则不能报告候选桥通过。
已有各类负控继续检查原对应义务；为避免每个无关负控重复重算完整检查点，轻量负控渲染不附加新的
状态检查点。新增状态语义负例由专用 Lean 测试及实际 typed-pool 比较覆盖；没有删减原负控。

## 修改文件

- `formal/experimental/TamarinSurfaceStateBridge.lean`
- `formal/experimental/TamarinSurfaceStateBridgeTests.lean`
- `src/sylph_tr/verification/surface_state_bridge_export.py`
- `src/sylph_tr/verification/lean_block_export.py`
- `tools/evaluation/run_lean_block_bridge.py`
- `tests/test_surface_state_bridge_export.py`
- `tests/test_lean_machine_segments.py`

## 测试与证据

使用测试先行：新 Lean/Python 模块尚不存在时，测试分别因缺失模块退出码 1。这是新增功能缺失，
不是已观察到生产系统接受错误状态的证据。实现后 3 项 Python schema 测试通过，Lean 正反例通过。
初次 Lean 编译的一项 unused simp 参数警告已清理。

本轮实际签名隔离证据：`artifacts/lean-bridge-syww0wwj/`。
13/13 模块、12/12 Lean 测试组、正向 Witness 返回码为 0；两个 schema 检查通过；
46/46 既有结构负控拒绝。完整两文件回归 **17 passed、0 failed、0 errors、0 skipped**，
退出码 0，用时 174.75 秒（2 分 54 秒）。状态帧的实际跨表示比较也在此轮运行中通过。

| 关键证据 | SHA-256 |
|---|---|
| `TamarinSurfaceStateBridge.lean` | `0c4409cf714de28bf47254c8c91f037143ad5bb1a8189b3ad3cca14e9671f948` |
| `TamarinSurfaceStateBridgeTests.lean` | `64d35639e058dee5314b3dec707e0124d1fac68548b8426f89cc14190bed9ae0` |
| `surface_state_bridge_export.py` | `fd73d782293950b4ec72125bd7a0cf91a8ebdf6289f1e47610f993b0c0c59152` |
| `lean-bridge-syww0wwj/summary.json` | `26403910b524c16e0e502beb67ec57e84f9db9ac9e14a01727b9143ce9a1a262` |
| `lean-bridge-syww0wwj/0/Witness.lean` | `0e3978ba44a5d3470163b52dfa47d1e19d4b5403c3dd1a83bbbf8ccf7275c1bc` |
| 本轮 JUnit | `a3c90dcb5769fdd5e15c403c4df0bb5b71cde2401aa4f05b94de4adebe09cd44` |

JUnit 套件时间为 174.739 秒。`git diff --check` 通过；正式源码目录中无 `.olean` 遗留。

复现（仓库根目录，PYTHONPATH=src）：

```text
python -m pytest tests/test_surface_state_bridge_export.py tests/test_lean_machine_segments.py -q --junitxml=artifacts/signature-surface-state-bridge-20260905.xml
```

## 版本与结论限制

工具为 Lean 4.33.0，二进制 SHA-256
`dd86e9b24990b1da425ea4af910f016e4db8f9a25c9ddad27bc6bee3690e677f`。
源码及产物 hash 保存在隔离 summary；Git HEAD 为 `40542017b67da64916caa342f77213570c0f45e4`，
已有脏工作区保留，无 commit、reset 或清理。

方法对应资料包 L5 的显式状态关系与 L6 的带来源契约；这些文献的定理不归属于本项目。
完整跨表示轨迹证明、初始化准入、访问授权、全局新鲜性、Python refinement 和官方 Tamarin 语义仍有缺口。
签名/加密嵌套尚未进入此状态桥的全部语义范围；后续需扩展并验证，不能将不支持改写成弱协议。

本轮没有 LLM/Tamarin 调用、没有读取 blind oracle 或改变冻结预算。
`full_refinement_proved=false`，`certification_unlocked=false`；生成成功率提升尚未验证。

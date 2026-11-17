# 签名证明桥：投影碰撞修复

日期：2026-09-05。范围：目标阶段四的具体密码项编译对应；未完成完整目标。

## 发现与复现

旧 `projectGround` 的 `messageAtom : Nat → Nat` 可以把不同消息映射成同一值，
`keyOfAtom` 同样可能合并不同原始密钥。旧定理只描述消息、密钥原本相同的正例，
不能证明对任意输入不存在投影引入的假验签。

先加入两项 Lean 反例：原子 7 与 8 映射到 107；密钥原子 9 与 10 映射到同一 Key。
表层 guard 对错消息、错密钥均为 false，旧投影 guard 却为 true。真实 Lean 测试退出码为 1，
两处均报告 `Tactic decide proved that the proposition ... = false is false`，不是工具不可用。

## 修复与定理

1. `SignatureBridge` 新增消息原子和密钥的显式反向映射。
2. `reifyGround` 将有限目标构造项还原为表层项。它是检查器元操作，不是网络攻击者的消息恢复操作。
3. `checkedProjectGround` 仅在目标项可以精确还原成输入项时返回成功。
4. `projectedSignatureGuard` 和实际 Python 导出的三个投影断言均改用 checked 投影。

Lean 已检查：

- `checked_projection_roundtrip`：被接受的项还原为原项。
- `checked_projection_injective`：两个接受项投影相等，则原项相等；无需假设映射函数单射。
- `projected_signature_guard_sound`：对任意桥、签名、消息、公钥，checked guard 成功蕴含表层 guard 成功。
- 原 canonical 正向对应定理现在显式要求消息和密钥能还原；实际导出 Witness 逐项检查这些前提。

前三项不是假设模拟成立再推出模拟。证明从具体函数执行和还原结果推导，未添加用户公理。
`#print axioms` 的依赖限于 Lean 标准 `propext`、`Quot.sound`。

文献落点沿用资料包 L2 的逐候选独立检查、L5 的明确源/目标关系，以及 L7 的签名等式语义边界。
此处定理由本项目实际定义证明，不继承这些文献的安全结论；没有新增文献主张。

## 实现文件

- `formal/experimental/TamarinSurfaceSignatureBridge.lean`
- `formal/experimental/TamarinSurfaceSignatureBridgeTests.lean`
- `src/sylph_tr/verification/lean_block_export.py`
- `tests/test_lean_machine_segments.py`

实际导出器显式产生有限逆映射，对未知目标 atom/key 返回 none。测试还检查缺失逆映射、
原始恒等回退碰撞、消息碰撞、密钥碰撞与实际导出正例。非签名案例保留 unsupported。

## 本轮验证

独立 Lean 模块与测试已返回码 0。两文件 Python/实际导出集成回归新鲜完成：
34 passed，退出码 0，用时 444.28 秒（7 分 24 秒），没有失败或跳过。
JUnit 保存在 `artifacts/signature-bridge-roundtrip-20260905.xml`；这是本次修改后的结果，不复用旧 350 项结果。
实际签名隔离产物 `artifacts/lean-bridge-59r9uisx/` 已记录：12/12 依赖构建、11/11 Lean 测试组、
正向 Witness 均返回码 0；46/46 结构负控拒绝（另有单项负控），完整 refinement 与认证标志仍为 false。
运行命令（仓库根目录，设置 PYTHONPATH=src）：

```text
python -m pytest tests/test_lean_machine_segments.py tests/test_lean_block_export.py -q --junitxml=artifacts/signature-bridge-roundtrip-20260905.xml
```

本轮源码及隔离证据 SHA-256：

| 文件 | SHA-256 |
|---|---|
| `TamarinSurfaceSignatureBridge.lean` | `5a3484a5e78cfac17eff91b0a62f805d77e3e62dba5a0fb950e22f7d2ff65bc7` |
| `TamarinSurfaceSignatureBridgeTests.lean` | `e87f10141b5d54b752817755e91430ebd6fd9a5d39b6ed61bbd86cb262267aca` |
| `lean_block_export.py` | `75c8c37d2c25a7d6adc5c753ac85e52e460fde651305e8818b2cc2d4f454fb83` |
| `test_lean_machine_segments.py` | `96377180a505dc56a871de4e52fcb5e2234cd0585e7558fbcbcdab19ef31862b7` |
| `lean-bridge-59r9uisx/summary.json` | `78289c04f9ccc7cd0d1a116584579a590777571e63831d432ff7f68b48e0c343` |
| `lean-bridge-59r9uisx/0/Witness.lean` | `f170f92763ca5638b28ffeed7f8a6d569e0d41116c15c390316d275df5e0e70a` |
| 本轮 JUnit | `41a6ea87fbce707ce9296ce4ee6e7667bac242c517fd91189b2780fa66dfb0b7` |
| Lean 二进制 | `dd86e9b24990b1da425ea4af910f016e4db8f9a25c9ddad27bc6bee3690e677f` |

工具版本：Lean 4.33.0，commit `d8b18978322de05a8f3dba51ef03cf5461676c17`；
构建在 artifacts 下隔离，未向 `formal/experimental` 写入 `.olean`。

## 边界与剩余工作

此处 surface guard 是本项目有限构造语义，不是官方 Tamarin 解析、等式统一、restriction 或 MSR 引擎。
投影拒绝不蕴含协议不安全；它可能只表示映射缺失或此桥不支持。全轨迹模拟、Python 提取器 refinement、
全局新鲜性、自然语言合同完整保真仍是单独义务。认证保持关闭。

本轮没有调用 LLM 或 Tamarin，没有读取盲测答案、修改冻结预算或签发证书。生成成功率提升尚未验证。
工作区已有未提交修改全部保留；Git HEAD 为 `40542017b67da64916caa342f77213570c0f45e4`，不代表干净发布。

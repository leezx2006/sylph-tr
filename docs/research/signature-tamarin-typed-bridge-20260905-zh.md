# Tamarin 表层签名项到类型化签名块的有限桥接

日期：2026-09-05。状态：有限签名构造与验签对应已由 Lean 4.33.0 检查；完整 Python→Tamarin refinement、认证安全和自然语言保真仍未完成。

更正：本报告以下计数及哈希记录的是最初的桥接版本。后续复核发现其原始 `projectGround` 允许
不同消息或密钥发生重命名碰撞；原来的同消息、同密钥正向定理不排除这种误接受。因此下面的
“失败关闭”不能理解为任意映射下的验签可靠性。修复引入反向还原检查及通用单向可靠性定理，详见
[投影碰撞修复](signature-bridge-roundtrip-20260905-zh.md)。旧证据保留，不冒充本轮验证。

## 本阶段解决的问题

此前共享 `TraceState` 已能执行最终 `.spthy` 中的五条实际规则，并对
`verify(sign(m,sk),m,pk(sk)) = true` 做窄化检查；既有 `SignatureBlock` 又能执行类型化
`Target` 签名与 `verifyBind`。两者此前没有共同的项解释，因而不能排除“表层轨迹验证一组项、类型化块验证另一组项”。

本阶段新增 `TamarinSurfaceSignatureBridge.lean`，显式给出：

- 表层 tuple、sign、pk 的符号编号；
- 表层 ground key atom 到 `Key(owner,id)` 的唯一映射；
- 表层消息 atom 到既有类型化消息 atom 的重命名；
- 一个失败关闭的部分函数 `projectGround`；
- 表层签名 guard 与现有 `verifyTarget` 的对应定理。

投影只识别 atom、二元右结合 tuple、signature 和 public-key construction。未知构造、三元 destructor、
无唯一 key 身份、未映射消息原子或冲突符号均不能进入该桥。

## 先失败后实现

测试首先导入尚不存在的 `TamarinSurfaceSignatureBridge`，Lean 以 unknown module 拒绝。最小实现第一次编译又留下
两个未闭合目标：它没有要求 tuple 与 sign 使用不同符号。这不是证明脚本问题，而是配置歧义；若两者相同，
`app2` 无法确定投影成 pair 还是 signature。实现因此把
`signSymbol ≠ pairSymbol` 变成 `canonical_signature_projection` 与
`canonical_signature_guard_refinement` 的显式前提，并加入冲突配置返回 `none` 的负例。

独立测试覆盖：正确 transcript、正确签名、正确公钥、错消息、错公钥、冲突构造符号以及两个公开定理的
`#print axioms`。正向源码没有 `sorry`、`admit`、用户公理或 `sorryAx`；输出只包含 Lean 标准
`propext` 与 `Quot.sound`。

## 实际签名开发模型的映射

导出器不从符号名称猜测最终项，而从已完成独立 `.spthy` 交叉核对的表层规则和共享轨迹提取实际签名输出。
本轮实际映射为：

| 表层对象 | 类型化对象 |
|---|---|
| tuple symbol `5` | `Target.binary pair` |
| sign symbol `7` | `Target.binary sign` |
| pk symbol `6` | `Target.publicKey` |
| key atom `1000003` | `Key(owner=0,id=0)` |
| public atom `2` (`alice_id`) | message atom `0` |
| public atom `3` (`bob_id`) | message atom `1` |
| fresh atom `1000002` (`challenge`) | finite fresh witness atom `1000000` |

由此，最终表层 transcript
`pair(2,pair(3,1000002))` 投影为类型化
`pair(atom 0,pair(atom 1,atom 1000000))`；实际签名和 `pk` 使用同一个 `Key(0,0)`。

导出的正向 Witness 同时检查三层事实：

1. `projectGround` 对实际 transcript、signature 和 public key 给出预期类型化项；
2. 表层签名方程与 `verifyTarget` 对同一消息和密钥均返回 true，并由
   `raw_surface_signature_guard_refinement` 联系；
3. 实际抽取的发送端 `target_0` 在有限 challenge 输入上算出同一 transcript/signature，接收端
   `target_1` 在收到该签名后把实际 `verified_auth` 槽位置为 true。

第三项不是重新手写一个协议：`target_0`、`target_1` 是既有确定性 elaborator/DSL 编译证据中已经导出的实际块。
如果没有唯一匹配的签名赋值或 `verifyBind`，桥返回 `unsupported`，不会生成空成功。

## 负控与隔离 runner

隔离产物：`artifacts/lean-bridge-5e_brofr/`。

| 检查 | 结果 |
|---|---:|
| Lean 依赖模块 | 12/12 构建成功 |
| 正式 Lean 测试组 | 11/11 返回码 0 |
| 实际正向 Witness | 返回码 0 |
| `candidate_surface_shared_trace_checked` | true |
| `candidate_surface_signature_bridge_checked` | true |
| 共享轨迹负控 | 3/3 拒绝 |
| 原子投影篡改负控 | 1/1 拒绝 |
| 全部结构负控 | 46/46 拒绝 |
| `full_refinement_proved` | false |
| `certification_unlocked` | false |
| LLM 调用 | 0 |
| Tamarin 调用 | 0 |

桥的专用负控只把一条表层消息原子映射改到不同类型化 atom，而保留表层签名、类型化预期项和实际块不变。
Lean 因投影等式不成立而拒绝，说明 Witness 没有用被篡改的同一映射同时生成等式两边。

非签名开发夹具明确得到 `surface_signature_bridge.status=unsupported`，runner 不把缺失桥当成成功，也不为其生成
无意义的空负控。

## 广泛回归与哈希

相同的 23 个相关测试文件完成一次新鲜广泛回归：

- 350 passed；
- 0 failed；
- 0 errors；
- 0 skipped；
- 792.07 秒（JUnit 记录 792.055 秒）；
- JUnit：`artifacts/signature-lean-surface-signature-bridge-final-20260905.xml`。

| 文件 | SHA-256 |
|---|---|
| `TamarinSurfaceSignatureBridge.lean` | `75d79a0f3d26c2f0f3f6f0f52b52a61f06eecb9a252695d04bfd03a74cd9e818` |
| `TamarinSurfaceSignatureBridgeTests.lean` | `6783daf5994e93613db8eb7af760a0833603ec4f3412db265540198eac07b727` |
| `lean_block_export.py` | `06f020f63444798e875faa25ddca6b374d0574d4e984f1420eed15f69dcbeb48` |
| `run_lean_block_bridge.py` | `7559a52f5809e748cc27ffe342aa897c8fa738478c70c87cc007e58f80868087` |
| `test_lean_machine_segments.py` | `9299678180d408627eb25be7f6f6afed934401f8c19376583ecc56afba7c8169` |
| JUnit | `11106b813e1dda256bd419c5539d4ab0ace5826102388625f256e7a86cc8284a` |
| artifact summary | `f4decb99e33d0800459ef7efb0ae9c0645601da614c409bb7c2382c2822fc0fc` |
| positive Witness | `ee5ea46e9e28b7b1b2b81466b25132bc47457e33361b2bf8f85243c3f3660eb8` |

`formal/experimental` 中没有遗留 `.olean`。工作区保留原有未提交修改；没有 commit、reset 或清理用户文件。

## 可以声称与不能声称的结论

现在可以声称：在当前签名试点的有限构造子集内，最终 `.spthy` 的实际签名项、窄化 Eq guard、既有类型化签名块
和实际 `verifyBind` 块使用同一个显式消息/密钥解释；该解释由 Lean 正例和独立篡改负控检查。

仍不能声称：

- Python 提取器本身已被 Lean 验证；
- 该投影等价于 Tamarin 官方 term algebra 或 equational engine；
- 共享轨迹与状态机的每一步已经形成通用前向模拟；
- `VerifiedStateFlow` 与实际 State fact 的全局来源 refinement 已闭合；
- 认证、保密性、自然语言保真或陌生协议生成率因此成立。

下一步应把当前“签名项 + 两个实际类型化块”的终态对应扩展成逐操作关系：对 apply-rule、Out 入队、In 交付、
Verified State 保存/恢复和事件观察分别证明关系保持；随后加入持久攻击者知识、截获、复制与重放，再处理官方
Tamarin parser、等式统一、restriction 和 MSR 调度边界。

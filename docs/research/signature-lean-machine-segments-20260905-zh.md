# 实际编译产物的有限状态片段重放

日期：2026-09-05。实验桥接进展；完整目标仍未完成，没有解锁认证。

## 本轮改变

复用前一轮 SignatureStateMachine，在现有离线编译见证导出器中，组合相邻的已提取密码块和状态操作。
没有新建生产 IR、生成流程或成功端点。源侧读取原计划与状态声明；目标侧读取实际 rule 的 State_* 事实、
头部、字段和引用形式。源顺序是本轮显式采用的有限归一化，不宣称已经恢复 Tamarin 的执行顺序。

此前状态头／字段可以核对，但没有进入同一个执行见证；公开常量被当作槽位布局时，也不能直接假设本地变量已提供其值。
本轮按两侧各自的引用数据处理：

- 保存时，将公开常量显式物化为消息槽位，再 capture/save。
- 读取时，先 load，再对公开常量位置执行相等检查。不能先覆盖成正确常量，从而错误接受不匹配帧。
- 线性／持久性继续由已有机器和帧头控制；帧选择下标是符号参数，不伪造实际攻击者调度。
- 网络、fresh、未支持密码操作、未覆盖事件等仍切断片段；初始化状态不并入片段。

与目标文件第六节“具体执行对应、新鲜性和状态”相关，沿用资料包 L5 的状态／帧对应方法方向。
没有直接移植或继承 Tamgram、SAPIC+ 等上游定理。

## 修改文件

- `src/sylph_tr/verification/lean_block_export.py`：版本 1.6；增加 machine_segments、连续片段分组、公开常量写入／匹配和独立源／目标执行见证。
- `tools/evaluation/run_lean_block_bridge.py`：在原入口编译 Machine 依赖、运行其原测试，为每个片段增加删除目标状态动作的负控。
- `tests/test_lean_machine_segments.py`：分段、不能跨接收边界、真实 Lean 及常量操作测试。
- 本报告和总体状态记录。

本轮没有改生产编译器、生成请求、合同、目标引理、Rule Seal 或任何冻结实验。

## 证明精确范围

每个片段分别输出独立 source_machine_i 与 target_machine_i。目标中的密码块仍来自实际 let／事件解析；
状态 save/load 取自实际事实所在 conclusion/premise，头部、布局、常量引用取自实际目标事实。
对应关系由 Lean 的具体 translation 等式检查，再应用已证 run_machine_compilation。

```text
target_machine_i frameIndices = (source_machine_i frameIndices).map compileOp

runTargetMachine policy contexts (target_machine_i frameIndices) (encodeMachine m)
  = (runSourceMachine policy contexts (source_machine_i frameIndices) m).map encodeMachine
```

量化任意编码初态、同一固定外部 policy/key contexts 及帧选择参数，不假设待证编译模拟关系。
这是两份提取后有限操作序列的执行对应，不是“至少存在一次协议成功执行”的证明。
不新增通用 Lean 定理模块；新增的是具体编译产物的实例化见证。

`covered_operation_count` 和原边界清单不变；不能把进入实验机器片段的状态动作计入完整已证覆盖。
`execution_refinement_proved`、`full_refinement_proved`、`certification_unlocked` 仍为 false。

## 新鲜执行证据

独立重放目录：`artifacts/lean-bridge-8ywxt4s9/`。
输入是此前保存的签名／MAC 开发产物，不是新协议、盲测或本轮新 Tamarin 证明。

| 输入 | 原局部块 | 原覆盖操作 | 原边界操作 | 新有限片段 | 删除状态动作负控 |
|---|---:|---:|---:|---:|---:|
| signature | 2 | 5 | 11 | 4 | 4/4 拒绝 |
| mac | 3 | 3 | 13 | 4 | 4/4 拒绝 |

签名输入的四个片段为：BobChallenge 保存状态；BobVerify 读取状态；BobVerify 的 transcript→验签→保存；
BobCommitLater 读取状态。BobVerify 中的 receive_message 明确保留为两片段之间的边界。
最后的 Commit 因跨状态的 Verified 来源尚未完整归一化，仍不是本轮已证明事件。
MAC 算子不在现有 SignatureBlock 支持片段内，MAC 相关状态见证不证明 MAC 验证本身。

4 个依赖模块构建、原 Block/Frames/Machine 测试及两份候选 Witness 都返回 0，无 warning。
候选见证公理打印只含 propext、Quot.sound，没有 sorryAx 或新用户公理。
9 份源码快照哈希核对一致。原有 5 个块负控、24 个状态声明负控、4 个 transcript 负控与新增 8 个片段负控，
合计 41 个均得到预期的 `rfl` 失败；不是把任意工具错误当作正确拒绝。

公开常量测试产物：`artifacts/lean-bridge-slkllrkl/0/`。
PublicRead.lean：正确常量可读、错误常量的源／目标读取均失败。
PublicSave.lean：本地变量全空时，源／目标都能保存确切的公开消息值。
这 5 个具体 example 经真实 Lean 检查，两个文件还独立重跑并返回 0；不要求签名或网络前置条件。

测试先行：新片段字段的两个测试先因字段缺失失败；真实重放先因隔离构建尚未包含 Machine 模块失败。
补齐入口后，4 项专项测试曾通过；随后补充了上述目标读取和公开写入例子，并纳入下述完整回归。
中间依赖缺失和未使用形参 warning 的产物保留，不作为最终干净证据。

相关回归：323 passed，0 failed，0 errors，0 skipped，389.31 秒，进程返回 0。
输出：`artifacts/lean-machine-segments-regression-20260905.xml`；包括新增真实内核与常量读写检查。

## 复现

在项目根目录执行：

```powershell
$env:PYTHONPATH='src;tests'
$env:PYTHONIOENCODING='utf-8'
& 'C:\Users\Leezx\AppData\Local\Programs\Python\Python312\python.exe' tools/evaluation/run_lean_block_bridge.py --evidence artifacts/verified-state-8_m6m6ai/signature/event-compilation-input.json --evidence artifacts/verified-state-8_m6m6ai/mac/event-compilation-input.json --negative-control
& 'C:\Users\Leezx\AppData\Local\Programs\Python\Python312\python.exe' -m pytest tests/test_lean_machine_segments.py -q
```

广泛回归沿用上一报告列出的 20 个文件，另加入 tests/test_lean_machine_segments.py，
以 pytest -q 运行，JUnit 输出到上述 XML。记录的是软件回归数量，不是协议生成成功样本数。

## 版本与边界

Git HEAD：`40542017b67da64916caa342f77213570c0f45e4`，原脏工作区保留，未提交。
Lean 4.33.0，revision `d8b18978322de05a8f3dba51ef03cf5461676c17`；
二进制 SHA-256：`dd86e9b24990b1da425ea4af910f016e4db8f9a25c9ddad27bc6bee3690e677f`。

| 文件 | SHA-256 |
|---|---|
| lean_block_export.py | a1af0f6961c079dc02df93ca3e4106f3f02be769eba263458957a51e08c4c323 |
| run_lean_block_bridge.py | 981d2d054cbc4acbecf948bcfda84cd5100ced76fdb81e91000ca687313c420e |
| test_lean_machine_segments.py | daa5af085eafa2c6997804f6e8b7a7041e33b5c14ec187e982e8b2fe45302c0f |

必须保留的未完成义务：

1. Python 提取器到 Lean 构造的完整 refinement 尚未证明，来源、语法与编码等式核对不自动证明其完备性。
2. Frame.restore 的局部赋值并非 Tamarin 通用模式统一。多个前提共享变量、已经绑定变量的匹配、
   substitutions、scope、session 和具体权限准入仍需接入证明；不能借本轮常量匹配声称这些均已覆盖。
3. 每片段使用任意对应初态，未证明该初态来自此前真实网络／状态轨迹；没有跨接收、fresh 或未证事件的完整组合。
4. Typed verified cell 不等于原始 Tamarin true／MAC marker；全局合法生产来源与事件准入仍未连通。
5. 顺序 save/load/block 不是 Tamarin 同规则原子执行。并发调度、线性事实多重集语义、持久初始值和新鲜值的对应仍未完成。
6. 未运行新的 Tamarin 或 LLM，不声称新增协议安全证明；生成成功率提升仍为“尚未验证”。

下一步优先补齐共享／已绑定状态字段的匹配和全局验证标记来源，再连接规则原子执行及实际轨迹。
保持原 canonical workflow 与认证失败关闭，不以有限片段替代完整任务验收。

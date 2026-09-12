# 实际事件与显式比较的 Lean 局部块重放

日期：2026-09-04。状态：阶段性开发证据，完整目标尚未完成，不解锁认证。

## 本轮修改与目标对应

延续已有草图 → 类型化动作 → 原 DSL/IR 路径，不新增生成管线。修改：

- `src/sylph_tr/verification/lean_block_export.py`：开发导出格式升为 1.1，在原有五类赋值外接入显式比较、Running／Commit／Secret 事件。
- `tools/evaluation/run_lean_block_bridge.py`：对每个局部块分别构造真实 Lean 负控，保留完整错误输出。兼容旧 `negative_control` 字段，同时输出 `negative_controls`。
- `tests/test_lean_block_export.py`：14 个测试，包含真实 Lean 子进程验证。

对应目标第四、六节的消息依赖、事件字段和具体编译对应义务。方法承接本地文献包中“显式语义、确定性编译、清楚列出语义边界”的路线；未直接借用任何上游定理作为本项目证明。此阶段没有扩充协议库或修改协议设计。

源事件参数从 Requirement Environment 提取，目标参数从实际 rule actions 独立解析。记录事件编号和参数个数，以右结合二元项打包非空参数向量，单参数保留原表达式。空参数向量明确拒绝，不伪造编码。

逐规则检查实际源事件的序列化顺序、重复次数和参数个数；只过滤 Eq 和该规则确切命名的 HostStepReached 辅助事件。不把未知事件、额外事件或字段偷偷改成预期值。参数内容差异保留在目标 AST 中，交由 Lean 的具体编译等式拒绝。

比较从实际存在的 Eq 参数提取；必要 Equality 限制仍先由原独立编译检查器核对。相同的重复 Eq 在匹配时视为幂等约束，不据此宣称完整限制集合相同或执行时序等价。

## 新鲜运行证据

最终目录：[lean-bridge-27xbmuld](../../artifacts/lean-bridge-27xbmuld/summary.json)。

| 保存的开发模型 | 局部块 | 覆盖操作 | 边界操作 | Lean 负控拒绝 |
|---|---:|---:|---:|---:|
| Sigfox identity-observed | 2 | 11 | 5 | 2 |
| Sigfox public_key-observed | 2 | 11 | 6 | 2 |
| encrypted-only | 2 | 3 | 4 | 2 |
| Sigfox identity-corrupt | 3 | 11 | 6 | 3 |
| equal comparison | 2 | 2 | 4 | 2 |
| unequal comparison | 2 | 2 | 4 | 2 |
| 合计 | 13 | 40 | 29 | 13 |

13 个具体翻译等式和 13 个执行对应特化结论均经 Lean 检查通过。13 个负控分别修改目标侧一个操作数：10 个事件、2 个比较、1 个赋值；全部产生具体 `rfl` 等式失配，未将导入错误、超时或其他工具失败当作有效拒绝。

编译对应检查通过不表示源程序能成功执行，也不表示它满足安全目标：

- unequal comparison 的源／目标都允许检查失败；证明的是失败对应，而非成功执行。
- identity-corrupt 在源计划中已明确交付错误的新 nonce。忠实编译这种行为本来就应当通过对应检查，原安全反例不能因此消失。

每次运行都新建目录、复制 Lean 依赖源码并重新编译，不复用旧 olean。实际 Lean 为 4.33.0，提交 `d8b18978322de05a8f3dba51ef03cf5461676c17`；二进制 SHA256：

`dd86e9b24990b1da425ea4af910f016e4db8f9a25c9ddad27bc6bee3690e677f`。

执行特化定理的内核输出仅列出 `propext`、`Quot.sound`；本轮未增加公理或修改形式定义。本轮证据复核了 Witness 原始文件字节、导出报告、完整编译输入、原保存输入、复制源码和每份负控的哈希。正例全部退出码 0，无 sorryAx 或错误输出。

本轮没有调用 Tamarin 或 LLM。输入是此前真实 Tamarin 开发运行保存的产物；相关 Tamarin 结果只归属于此前运行，不冒充本轮证明。没有读取 blind-oracle，也没有改动冻结实验。

## 测试与复现

先扩充测试，观察到原导出器不覆盖事件／比较、也不拒绝事件顺序／重复／多余字段，随后实现。负控运行器另经真实失败测试确认原来只检查首块，再改为逐块检查。

最终五个组件测试文件：77 passed，0 failed、0 skipped，10.95 秒。
报告：[lean-event-block-regression-20260904.xml](../../artifacts/lean-event-block-regression-20260904.xml)。没有声称重跑全仓库。

在仓库根目录执行：

```powershell
$env:PYTHONPATH='src;tests'
$env:PYTHONIOENCODING='utf-8'
& 'C:/Users/Leezx/AppData/Local/Programs/Python/Python312/python.exe' -m pytest tests/test_lean_block_export.py tests/test_event_compilation_check.py tests/test_mac_comparison_compilation.py tests/test_event_argument_correspondence.py tests/test_semantic_asymmetric_encryption.py -q
& 'C:/Users/Leezx/AppData/Local/Programs/Python/Python312/python.exe' tools/evaluation/run_lean_block_bridge.py --negative-control --evidence artifacts/event-binding-a_732jii/identity-observed/event-compilation-input.json --evidence artifacts/event-binding-a_732jii/public_key-observed/event-compilation-input.json --evidence artifacts/decrypt-guard-ju5fbqog/encrypted-only/event-compilation-input.json --evidence artifacts/event-binding-a_732jii/identity-corrupt/event-compilation-input.json --evidence artifacts/mac-compare-o_5hzuqc/equal/event-compilation-input.json --evidence artifacts/mac-compare-o_5hzuqc/unequal/event-compilation-input.json
```

Git HEAD：`40542017b67da64916caa342f77213570c0f45e4`，工作区有既有修改，未清理、提交或覆盖历史证据。

| 本轮源码 | SHA256 |
|---|---|
| lean_block_export.py | `37da9791ef57c4b15ecaa562f3d352f43579a499b59d96fb475d33e781ee47a9` |
| run_lean_block_bridge.py | `fc3cd6ead814c7dcce68a4fd88e10952e52c3bdc04b38cd5a5bdbccfa2f94e77` |
| test_lean_block_export.py | `c2522b69423816f3e680a569a7a21371d91fda9c73219c43c01de7071e0d21d8` |

## 未完成义务与下一步

这是离线开发桥接，不是 canonical 主链的完整认证门。`full_refinement_proved` 和 `certification_unlocked` 继续为 false。

1. Python 提取、名称／密钥槽位映射、参数个数索引的向量编码还没有普遍可靠性证明。
2. 同一 Tamarin 规则内所有 action facts 共享一个时间点。此处事件列表顺序只核对序列化，不能解释为独立时间点或完整时序证明。
3. let 绑定与显式比较按源操作位置规范化；受检查构造项析构与实际 Tamarin 等式、限制、替换和原子规则执行之间的对应仍待证明。
4. verify_registered_signature 的实际 Verified 输出标记还未进入局部形式状态，明确保留为边界，不能只证明验签布尔条件后忽略该输出。
5. derive_public_key、MAC、fresh、收发、状态、终止仍未在本导出器覆盖；29 个边界操作没有被计入已证范围。每个块从独立编码初始状态开始，未证明跨块连接。
6. 尚未完成完整规则／轨迹 refinement、独立自然语言保真、受约束搜索／RAG 修复和公平新协议实验。

下一步优先补 Verified 证据及能力快照的具体状态对应，再连接规则边界；不是继续增加能通过的模板来替代完整目标。生成成功率是否提升：**尚未验证**。

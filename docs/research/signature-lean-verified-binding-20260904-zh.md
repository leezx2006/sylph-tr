# 验签结果绑定的局部状态与真实产物重放

日期：2026-09-04。完整目标继续进行中；此阶段不解锁协议／保真认证。

## 实际修改

- `formal/experimental/SignatureBlock.lean`：扩展原局部状态，增加与普通消息分离的 Verified 成功标记，新增 verifyBind、requireVerified 两类指令。
- `formal/experimental/SignatureBlockTests.lean`：在原 14 个例子之外增加 10 个正反例；初始化明确为空验证状态。
- `src/sylph_tr/verification/lean_block_export.py`：导出格式 1.2，从实际 `verify(signature,message,key)` 绑定提取验签指令，保留输出槽位、消息、签名和公钥参数，不重建替代目标。
- `tools/evaluation/run_lean_block_bridge.py`：新建隔离目录后重新编译依赖，并运行、保存完整形式测试和公理审计；验签负控修改实际 message 参数，而非不被渲染的 expression 字段。
- `tests/test_lean_block_export.py`：17 项测试，包括真实内核调用以及独立验签块的负控。

这落实目标第五、六节中“区分成功验证后的证据”“接收／验证／认证不能混同”和具体执行对应的部分义务。继续沿用已有 IR／编译链及原形式模块；不是引入第二套生成管线。文献依据沿用本地资料包的显式语义、类型化中间表示和可审计编译路线；没有把上游论文定理直接归属于本实现。

## 定义与已证范围

`State` 增加 `verified : Nat → Bool`，与消息 locals 分开：

- verifyBind 只有在消息和签名可求值、公钥可用、签名精确匹配该消息与密钥时成功，写入指定验证槽位，并清除该槽位的普通消息。
- 普通赋值清除同槽位的验证标记，不能用公开常量伪造 Verified。
- requireVerified 只检查指定内部槽位，错误槽位、从未验证、被覆盖后的标记均不能通过。
- 已验证标记不是消息；不能通过 `.ref` 把它作为协议消息发射。

原 eval、step、run 及成功双向对应／失败等价定理重新证明并通过。新增：

1. `encode_markVerified`：写入标记与状态编码交换。
2. `verifyBind_success_iff`：验签绑定成功，等价于两个输入求值成功、注册公钥存在、签名精确匹配，以及结果状态恰为该槽位的标记更新。

共 14 条公开定理的公理审计仅列出 propext、Quot.sound（部分更少）；24 个可执行例子通过。没有 sorry、admit 或用户公理。一般执行对应不以未经证明的编译模拟关系为假设。

标记记录“该槽位经过成功检查”，本身不存完整消息／密钥来源历史。因此不能从任意初始状态中的 true 推导真实验签已发生，也不能从此标记独自推导认证关系。源计划的类型、SSA／作用域和身份绑定，以及跨规则标记来源仍需单独对应证明。

## 最终真实检查

证据：[lean-bridge-ds4rdck_/summary.json](../../artifacts/lean-bridge-ds4rdck_/summary.json)。

| 保存输入 | 局部块 | 覆盖操作 | 边界操作 |
|---|---:|---:|---:|
| Sigfox identity-observed | 2 | 12 | 4 |
| Sigfox public_key-observed | 2 | 12 | 5 |
| encrypted-only | 2 | 3 | 4 |
| Sigfox identity-corrupt | 3 | 12 | 5 |
| equal comparison | 2 | 2 | 4 |
| unequal comparison | 2 | 2 | 4 |
| 独立验签块的 Receipt 测试变体 | 3 | 12 | 5 |
| 合计 | 16 | 55 | 31 |

16 个具体翻译等式和 16 个执行对应特化结论通过。16 份逐块篡改负控均因具体 rfl 等式失配被拒绝，其中包含一个真正改变验签 message 参数的负控。

第七项是单元测试内部显式增加 Receipt 输出、将验签与后续计算切开的桥接测试变体，输入来自 `lean-bridge-6_r9lr7i/0/input.json`。不是对冻结 Sigfox 原模型的修复，不是标准模型或盲测，未运行 Tamarin，也不计入安全成功率。该中间目录原先的负控漏改验签参数；最终运行只读取其保存输入，用修正后的导出器、运行器和新编译的 Lean 模块重新验证，未把旧结果冒充新证明。

其余六份输入来自前期开发验证保存产物。本轮也未对它们重新运行 Tamarin；不覆盖原攻击／证明结果。identity-corrupt 的编译对应通过仍不表示安全性质通过。没有 LLM 调用或读取 blind-oracle。

新回归结果为 80 passed，0 failed、0 skipped，20.23 秒，见 [JUnit 报告](../../artifacts/lean-verified-block-regression-20260904.xml)。其中五个测试文件覆盖桥接、独立编译检查、MAC／比较、事件字段与非对称加密；不是全仓库测试。

已复核依赖／测试源码快照、输入、导出报告、Witness 原始 UTF-8 字节、负控哈希，以及每次 Lean 退出码／完整输出。最终目录保存 formal_tests 输出，不仅检查依赖能否编译。实际 Lean：4.33.0，提交 `d8b18978322de05a8f3dba51ef03cf5461676c17`，二进制 SHA256 `dd86e9b24990b1da425ea4af910f016e4db8f9a25c9ddad27bc6bee3690e677f`。

## 复现与版本

仓库根目录：

```powershell
$env:PYTHONPATH='src;tests'
$env:PYTHONIOENCODING='utf-8'
& 'C:/Users/Leezx/AppData/Local/Programs/Python/Python312/python.exe' -m pytest tests/test_lean_block_export.py tests/test_event_compilation_check.py tests/test_mac_comparison_compilation.py tests/test_event_argument_correspondence.py tests/test_semantic_asymmetric_encryption.py -q
& 'C:/Users/Leezx/AppData/Local/Programs/Python/Python312/python.exe' tools/evaluation/run_lean_block_bridge.py --negative-control --evidence artifacts/event-binding-a_732jii/identity-observed/event-compilation-input.json --evidence artifacts/event-binding-a_732jii/public_key-observed/event-compilation-input.json --evidence artifacts/decrypt-guard-ju5fbqog/encrypted-only/event-compilation-input.json --evidence artifacts/event-binding-a_732jii/identity-corrupt/event-compilation-input.json --evidence artifacts/mac-compare-o_5hzuqc/equal/event-compilation-input.json --evidence artifacts/mac-compare-o_5hzuqc/unequal/event-compilation-input.json --evidence artifacts/lean-bridge-6_r9lr7i/0/input.json
```

Git HEAD `40542017b67da64916caa342f77213570c0f45e4`，既有脏工作区保留，未提交、清理或覆盖历史产物。

| 修改源码 | SHA256 |
|---|---|
| SignatureBlock.lean | `ae8749021bf27072e0bbcc22cdd0681687ef6ef65ac871bfb65bf22690820d1b` |
| SignatureBlockTests.lean | `1b42718ec2d85b6f7a6c72a87fe40c89d75829dbea3d0802f05ebbd6533e4e1c` |
| lean_block_export.py | `9d5f35d6d61701a74c1054a10305da14816e54da6db311a18cf2d873ae89ec18` |
| run_lean_block_bridge.py | `a60cf5380316ea813076de6f5f104869880bf9942d69e723d58586fa04d77140` |
| test_lean_block_export.py | `97ed35bfc3a13a7a7b0a16ab642609267d83d1076d3e56b194f18156ba91afb4` |

## 未完成义务

- verify＋Eq(output,true) 到分离布尔槽位的规范化仍由 Python 结构检查支持，没有完整 Tamarin MSR 语义证明。
- 新 requireVerified 已有形式语义和测试，但本导出器尚未连接 event.guard_verified 的消费者；不得声称事件验证依赖已完整对应。
- 网络携带公钥与注册公钥的比较、从私钥派生公钥、MAC、fresh、收发、状态生命周期仍为本导出器的边界或未证义务。
- 每个局部块仍从独立编码状态开始，没有跨块／跨规则来源与权限快照的连接定理。
- 同一规则内事件共享时间点，序列化顺序不能替代时间语义；向量打包、字符串解析、槽位映射和完整 Python refinement 也未完成。
- 未接成主链强制认证门；完整自然语言保真、受约束搜索／RAG 修复与公平泛化实验继续保留在目标中。

下一步连接事件验证依赖与实际存储边界，逐步建立规则级对应。**生成成功率提升尚未验证，完整目标尚未完成。**

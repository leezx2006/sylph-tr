# Transcript 构造漏检：修复及真实攻击对照

日期：2026-09-05。完整目标继续进行，未解锁认证。

## 发现的问题

核对“成功验证→写入状态→恢复证据”的链路时发现：独立检查器已核对 sign／verify／MAC 的实际计算、校验和状态事实，但没有核对这些计算依赖的 build_transcript、bind_identity、bind_context 构造式。

因此，可以只改实际 let 绑定中的 transcript，将双方的 auth_transcript 替换为公开常量，保持签名／验签语句、状态字段名、事件字段名和引理不变；重新渲染模型并更新哈希后，旧检查仍 passed=true。删除 nonce、调换字段及删除分阶段绑定的追加字段也未被拒绝。

这不是哈希失效造成的假负例，也不是要求协议自动变得安全：它是实际编译产物不忠实于固定源动作，却被独立检查放行的缺口。

## 修复

在原 `event_compilation.py` 中把三类 transcript 构造加入同一个检查表：

- build_transcript：按源 components 的顺序逐项构造期望 tuple。
- bind_identity：保留已有 transcript 前缀，并追加明确身份字段。
- bind_context：保留已有 transcript 前缀，并追加明确上下文字段。
- 每个引用保持公开常量／本规则 fresh／已绑定变量的原有形式。
- 实际输出绑定必须唯一，实际项必须与源构造一致；不能以“仍是 Transcript 类型”代替字段核对。

不调用编译器的 lowering/helper 来生成期望项。CHECKED_OPERATION_KINDS 的统一入口也覆盖这些动作，未创建旁路。报告版本升为 `sylph-tr.event-compilation-check/1.4`，完整 refinement 标志仍为 false。

对应目标中的 transcript／身份绑定、密码操作数据依赖和失败关闭要求。延续本地技术路线的显式语义、确定性 lowering 与独立产物核对原则；不借用文献定理替代本项目证明。

## 测试与修改前证据

新增 8 项测试先全部失败：2 项正常构造检查覆盖，3 种实际 transcript 篡改，2 种分阶段绑定删除，1 项 canonical 主链在 Tamarin 前拒绝。随后修复并通过，既有 staged binding 测试也通过。

修改前快照：[transcript-c_p9ub72/summary.json](../../artifacts/transcript-c_p9ub72/summary.json)。保存了旧检查器源码、完整源输入／实际编译产物、正常与故障模型、实际检查结果。旧检查器对签名／MAC 两个常量 transcript 模型均 passed=true。

最终 19 个相关组件测试文件：**307 passed、0 failed、0 skipped，128.73 秒**。见 [JUnit](../../artifacts/transcript-binding-regression-20260905.xml)。不是全仓库测试或 LLM 泛化实验。

## 真实 Tamarin 对照

本轮新运行证据：[transcript-vi6mbv5s/summary.json](../../artifacts/transcript-vi6mbv5s/summary.json)。

| 模型 | 旧检查 | 修补后检查 | 完整可执行性 | 注入认证 |
|---|---|---|---|---|
| 正常签名 | 放行 | 放行 | verified | verified |
| 签名、双方 transcript 改为常量 | 放行 | 拒绝 | verified | falsified |
| 正常 MAC | 放行 | 放行 | verified | verified |
| MAC、双方 transcript 改为常量 | 放行 | 拒绝 | verified | falsified |

合计 8 项目标引理调用，6 verified、2 falsified；无 timeout、unknown、tool_error 或缺失目标结果。所有目标调用退出码 0；单次调用输出中未选择的其他引理显示 analysis incomplete，不纳入该次目标的成功计数。

两个正常模型通过原 canonical workflow，各完成 5 条非缓存 Rule Seal、完整静态检查和 2 项目标证明。10 条 Seal 均 accepted=true、cache_hit=false、退出码 0。正常模型 accepted=false、semantic_fidelity_passed=false，保留 `verified_state_transfer.concrete_refinement_unproved`。

故障模型有意通过独立开发实验调用 Tamarin，以检验其真实行为，不是给生产主链增加绕过检查器的入口。主链拒绝发生在工具调用前，已有专项测试覆盖。

签名反例的文本证据包含对 `sign('fixed_transcript', …)` 的知识目标，以及 Step_BobVerify／Step_AliceResponse 相关分支；MAC 有对应认证反例。证据保留于各故障目录的 InjectiveAgreement.json，包括 counterexample formula、文本提取的规则分支和 proof excerpt。这些不是完整重建的带时间戳攻击依赖图，不把文本分支顺序冒充执行时间顺序。

这组对照说明：此次漏检允许丢失会话相关签名／MAC 绑定，而不一定破坏诚实可执行性；修补后的检查能拒绝这两份实际不忠实产物。不能据此声称所有错误编译均已被封死。

## 文件、复现与哈希

实际修改：

- `src/sylph_tr/verification/event_compilation.py`
- `tests/test_transcript_compilation_check.py`
- `tools/evaluation/run_transcript_binding_development.py`
- 本报告及总状态文档。

仓库根目录：

```powershell
$env:PYTHONPATH='src;tests'
$env:PYTHONIOENCODING='utf-8'
& 'C:/Users/Leezx/AppData/Local/Programs/Python/Python312/python.exe' -m pytest tests/test_transcript_compilation_check.py tests/test_signature_staged_binding.py -q
& 'C:/Users/Leezx/AppData/Local/Programs/Python/Python312/python.exe' tools/evaluation/run_transcript_binding_development.py --captured-dir artifacts/transcript-c_p9ub72
```

`--capture-only` 可生成新的开发输入，但当前检查器会拒绝故障模型；不得将新快照冒充旧检查器放行证据。原目录保存不覆盖。

四个本轮实际模型文件与修改前捕获哈希逐一相同；正常 canonical 重新生成的模型也保持相同。源码副本哈希已回查一致。

| 模型 | SHA256 |
|---|---|
| signature-correct | `77088dfe159156fdf1a169b53d2d1d173506a4a4a3a7e17669c16b590737d45a` |
| signature-constant-transcript | `e907243ac52ab87ef518f2eb4f21bdd312032d10b862f1dd74baa074fbc4bf5a` |
| mac-correct | `cabe9054fa6572d56b156c6a8173dec1befdb6663b766c5cabbd6de77784b4be` |
| mac-constant-transcript | `a9fe4e97ee992f44018fb8b3e349f74f65660d828863887c73b719d735359ccc` |

| 源码／工具 | SHA256 |
|---|---|
| 修补后 event_compilation.py | `0517ec939bea113a85e9318470c55956ecee6d7aff0852bc649d794399241ebf` |
| 修改前 event_compilation.py | `867b5d15dcba1aaa65c4116aee2e345686fc089d4bb9553eedc989c9998bb3a2` |
| test_transcript_compilation_check.py | `b9c7635fdc5e50c6f3be3e3a6628d389b7cfc66f4b4f635ac299ea59249e04bc` |
| run_transcript_binding_development.py | `a9c7cd449104f414c7314fb1c5b109af53cec9d16f1f264cd80aa73f7591c5f2` |
| Tamarin 二进制 | `9d3fcbaa65aeea244cff5b8074338d129427161cc8b02e5aee72d30ee072acc9` |
| Maude 二进制 | `9eded3b48756c9a38c130fdf9616d193a4e28e1f118e066f32908353adef7698` |

实际工具输出：Tamarin 1.12.0、Maude 3.2.1，Tamarin revision `82780bbaf3328a45f624ddb41e51bf75425f851c`，并标注存在未提交修改，不能称为干净上游工具树。沿用既有 WSL 工具，没有重新部署。Git HEAD `40542017b67da64916caa342f77213570c0f45e4`；保留用户修改，未清理或提交。

## 未完成范围

本轮是具体产物检查修复，没有新增 Lean 通用定理，也没有证明 Python 检查器普遍可靠。实际 transcript tuple 构造／别名规范化、任意其他未核对计算和额外绑定、状态标记来源、合法生产／消费、完整 MSR 轨迹与性质传递仍需继续完成。上轮状态声明核对也不能替代这些义务。

正常模型的 Tamarin 通过不等于自然语言保真、标准合规、计算安全或实现安全。未读取 blind-oracle，未改变冻结实验设计／预算，未调用 LLM。**生成成功率提升：尚未验证。**

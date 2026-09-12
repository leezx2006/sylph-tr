# 有限局部执行块的具体编译对应证明

日期：2026-09-04。完整目标继续进行。本轮只改变实验形式化文件与报告，不改生产生成管线或认证条件。

## 从项编码推进到执行

之前的 SignatureCryptoTerms 证明密码项编码，SignatureKnowledge 证明有限配方的可推导性，
EventArgumentCorrespondence 证明已观察事件参数的编码性质；这些不能单独说明一个带赋值、校验与失败分支的程序执行对应。

新增 [SignatureBlock.lean](../../formal/experimental/SignatureBlock.lean) 定义具体源／目标表达式、局部状态、指令、编译函数和执行函数。
它复用现有 Message/Target 与精确 Key(owner,id) 定义，不引入第二条生产生成管线。

局部状态由可缺失的变量槽位及带标签的观察序列组成；密钥上下文是显式的私钥／注册公钥快照。
表达式包含变量、公开原子、注册公钥、二元组、签名、加密、受检查的解密和元组投影。
指令包含赋值、相等校验、验签校验和事件观察。失败返回 none，后续指令不继续执行。
整个块失败时没有成功提交的块结果；这不代表已经建立多规则的事务／回滚语义。

有限是指每段表达式和程序长度有限，而不是将消息深度、原子数量或程序长度限制为几个测试常量。
源和目标执行函数是分别定义的；没有把“编译模拟已经成立”作为定理前提。

## 核心结论

对于任意该语言中的有限程序 p、显式密钥上下文 ctx、源初始状态 s，Lean 已检查：

```text
runTarget(ctx, map compileInstruction p, encodeState s)
  = map encodeState (runSource(ctx, p, s))
```

这里右侧 map 是 Option.map，因而同时覆盖成功与失败，不仅是“假设程序通过”的情形。
由此另行证明：

- 源成功执行一定产生对应的目标最终状态；
- 从编码初始状态出发，编译块的目标成功结果一定来自一个源成功结果；
- 目标失败当且仅当源失败。

双向结论只针对这个具体编译函数的输出及编码初始状态，不针对任意目标程序或任意目标状态。
状态对应包含局部值与有序观察输出；没有 Tamarin 时间点、Running/Commit 量词或跨规则调度的结论。

模块共 12 条定理，包括表达式、赋值、观察、验签、解密、投影、单步及整块对应的辅助与主要结果。
全部依赖只有 propext／Quot.sound 的子集，没有用户公理、sorry、admit、native_decide 或未证编译模拟假设。

## 正反例与实际运行

[SignatureBlockTests.lean](../../formal/experimental/SignatureBlockTests.lean) 共 14 个 example，包括通用接口和闭合正反例：

- encrypt-then-sign，经验签、解密、比较、字段提取后观察预期字段；
- sign-then-encrypt，解密后验签并保留签名观察；
- 缺失变量失败；
- 错误解密密钥失败，且错误密钥确实在可用私钥快照中，避免被“密钥缺失”掩盖；
- 把普通签名当元组提取失败；
- 不相等校验后不得继续成功输出观察；
- 签名与被验消息不一致失败；
- 没有私钥权限时不能签名；
- 故意将目标的不等比较弱化为恒等比较后会继续输出，说明错误编译确实改变执行结果。

新增测试接口先因缺少模块／定理失败，然后完成定义与证明。
证明开发中的未闭合目标没有作为通过结果交付。
最终使用新目录重新编译依赖与新模块，并执行旧密码项测试和新块测试，全部退出码 0，无警告。
12 条新定理的依赖均已由 Lean 打印核验。

证据：[block-final-cd2a8b3f/build-evidence.json](../../artifacts/block-final-cd2a8b3f/build-evidence.json)。
Lean 4.33.0，revision d8b18978322de05a8f3dba51ef03cf5461676c17；使用现有 D 盘安装，无新增工具。
本轮未重新调用 Tamarin 或 LLM。上一轮真实 Tamarin 数据仍属其原运行，不当成本轮形式化的实测结果。

## 必须保留的证明缺口

最重要的区别：这里的目标 checkedDecrypt／checkedProject 是**受检查的构造项操作语义**，
不是完整 Tamarin 的总析构项及任意等式重写。它们预期对应 adec／fst／snd 加必要 Eq 与 Equality，
但这个对应本身仍需证明；不能因为前几轮已经加了独立 checker，就视为完成。

以下也未完成：

- 实际 Python AST、名字／密钥映射与本模块槽位语义的对应；
- 任意源码校验器与这里的执行定义一致、完整类型／作用域保持；
- 多重集状态、fresh 分配、会话生命周期、网络调度及妥协；
- 任意攻击者替换、跨规则轨迹及完整目标等式理论；
- MAC、DH、hash 等其他操作的块语义；
- 自然语言保真、Property AST 编译与最终安全性质传递；
- 完整生产输入的机器可验证导出与重放桥接。

因此当前结论是“具体 Lean 局部块编译具有已证执行对应”，不是“实际 Python 编译器／Tamarin 全链路 refinement 已完成”。
这些定义不进入正式认证清单，不清除任何实验功能阻断，不以新增定理数量替代主链集成义务。

## 复现

```powershell
$blockBuild = New-Item -ItemType Directory -Path ('artifacts/block-check-' + [guid]::NewGuid().ToString('N'))
$env:LEAN_PATH = $blockBuild.FullName
$leanExe = 'D:/Lean4/lean/bin/lean.exe'
& $leanExe -o "$blockBuild/SignatureCryptoTerms.olean" formal/experimental/SignatureCryptoTerms.lean
if ($LASTEXITCODE -ne 0) { throw 'Terms failed' }
& $leanExe -o "$blockBuild/SignatureBlock.olean" formal/experimental/SignatureBlock.lean
if ($LASTEXITCODE -ne 0) { throw 'Block semantics failed' }
& $leanExe formal/experimental/SignatureCryptoTermsTests.lean
if ($LASTEXITCODE -ne 0) { throw 'Term tests failed' }
& $leanExe formal/experimental/SignatureBlockTests.lean
if ($LASTEXITCODE -ne 0) { throw 'Block tests or axiom audit failed' }
```

| 本轮源码 | SHA256 |
|---|---|
| formal/experimental/SignatureBlock.lean | b892e1017b8448c28f1c5da7f8bc69a8a6e83aef8665e9445bbd407d7db3229f |
| formal/experimental/SignatureBlockTests.lean | 4b6107517c80e097da6317fffc49717c11c4a22ff7a7023335a9470efb09bfdb |

文献方法依据仍为既有资料包技术路线 §6 的具体源／目标语义与模拟证明义务；不归用外部论文定理。
工作区维持已有未提交状态，未清理或提交。完整目标中的受约束搜索、隔离 RAG 修复和公平生成实验仍未完成。
**生成成功率提升尚未验证。**

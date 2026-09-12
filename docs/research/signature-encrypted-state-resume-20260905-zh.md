# 从实际状态检查点恢复类型化执行

日期：2026-09-05。实验性有限对应检查；完整目标尚未完成，认证关闭。

## 本次连接的缺口

此前已经能把实际有限规则轨迹产生的状态事实投影为 `Frame Target`，但后续机器编译定理的输入
要求是 `encodeMachine` 的源状态。不能直接假定任意投影帧都是所需源帧的编码。

本轮沿用已有状态表示和导出器，增加受检查的反向还原，然后接入已证明的具体机器执行对应：

实际有限生产轨迹 → 状态事实 → 检查 marker/字段的目标帧 → checkedDecodeFrame → 源帧
→ 现有 source_machine / target_machine 提交段。

这不是新的生成后端。反向还原是验证器的元层操作，不给协议参与者增加知识，不允许从普通签名
恢复消息，也不将任意外部 `Cell.verified` 视作真实验签来源。

## 修改与定理

- `formal/experimental/SignatureStateFrames.lean`：新增布局敏感的字段解码和
  `checkedDecodeFrame` / `checkedDecodePool`，仅接受重新编码后与原帧精确相等的结果。
  `checked_frame_roundtrip`、`checked_pool_roundtrip` 分别证明单帧和有序帧池的精确还原。
- `formal/experimental/SignatureStateMachine.lean`：新增 `resume_checked_pool_compilation`。
  对通过上述检查的帧池及任意有限源操作列表，源执行与编译后执行对应，包含失败结果。
  它调用已有具体操作归纳证明，不以未经证明的编译模拟关系为前提。
- 对应两组 Lean 测试：签名/加密嵌套帧、多帧、字段类型错位及裸私钥项拒绝；打印新定理依赖。
- `src/sylph_tr/verification/surface_state_bridge_export.py`：每个实际状态 checkpoint 自动导出
  `raw_state_source_i`、非空性检查和源帧重编码往返定理。
- `tools/evaluation/run_lean_block_bridge.py`：独立记录 `candidate_surface_state_source_checked`；
  要求非空 schema、Lean 返回 0，且每个源帧非空/往返定理各唯一出现。有必需状态桥但缺少
  源帧检查时退出失败，不靠其他 guard 成功代替。
- `tests/test_encrypted_state_bridge.py`：从实际导出的状态帧恢复并运行实际导出的
  `BobCommitLater` 段，追加具体机器执行对应证明及正负例。

新通用定理依赖为 `checked_frame_roundtrip: [propext]`，其余两项为
`[propext, Quot.sound]`。未新增公理、sorry 或 admit。帧来源、策略来源、完整模型保真不包含在
这些往返定理的结论中。

## 开发输入与检查端点

使用已有两个研究者定义的开发变体：sign-then-encrypt 和 encrypt-then-sign，均把 Bob 验签与
Commit 分成两条规则，中间保存线性 VerifiedEncrypted 状态。不是新的盲测样本。

检查恢复后源端和目标端均产生唯一预期 Commit，参数完整保留 Alice、Bob、本次 challenge 以及
三字段 transcript；验签槽位为 true，消费后帧池为空。预期消息结构由 fixture 手工定义，而不是
调用被测编译器重新计算“答案”。具体对应证明使用实际 source_machine/target_machine，
不是手写替代提交程序。

负例覆盖：原始 marker 替换为裸 true、普通消息冒充 Verified 单元、Alice 未获授权访问、已有
challenge 与帧冲突，以及原始规则/类型化提交段的二次线性消费。

fixture 的 access_roles 明确只有 Bob；测试按该声明设置策略，不将 owner 自动等同于所有协议的
访问策略。此提交段不使用密钥，测试显式采用空 KeyContext。默认空帧不能掩盖缺失投影：
另有非空及精确 some 值检查。

## 测试驱动与证据状态

- `artifacts/encrypted-state-resume-red-20260905.xml`：1 failed，40.83 秒；自动源帧导出缺失，
  Lean 拒绝后续证明。失败输出里的 sorryAx 是 Lean 错误恢复产生的占位，不作为证明交付。
- `artifacts/encrypted-state-resume-field-red-20260905.xml`：1 failed，36.23 秒；实际 Lean
  提交检查已通过，但报告缺少独立源帧检查字段。
- `artifacts/encrypted-state-resume-final-20260905.xml`：最终串行 **47 passed，351.89 秒**，
  0 failed、0 errors、0 skipped。是开发/回归测试数，不是 47 个独立协议任务。

项目根目录设置 `PYTHONPATH=src` 后执行：

```powershell
python -m pytest tests/test_encrypted_state_bridge.py tests/test_encrypted_surface_trace.py tests/test_semantic_asymmetric_encryption.py tests/test_surface_state_bridge_export.py tests/test_lean_machine_segments.py tests/test_signature_state_frames.py -q --junitxml=artifacts/encrypted-state-resume-final-20260905.xml
```

保留旧失败、成功输出及本轮唯一临时目录；没有提高既有测试时限。

本轮两个实际检查输出：

| 开发变体 | 输出目录 | 状态/源帧/crypto guard | 追加提交证明 |
|---|---|---|---|
| sign-then-encrypt | `artifacts/lean-bridge-g697o0ff/` | 均 checked=true，2 schemas | Lean 返回 0 |
| encrypt-then-sign | `artifacts/lean-bridge-l2tvwqoa/` | 均 checked=true，2 schemas | Lean 返回 0 |

各目录的 `0/state-negatives.json` 保存追加 Lean 源码、命令、返回码及工具/模型/探针哈希。
两个 `actual_checkpoint_resume_correspondence` 的依赖均为 `[propext, Quot.sound]`。
模型 SHA256 分别为 `1a32c9c5da10ccec30b367a5d5def4e4d02b53305bda7ff6287a82205600ec5c`、
`e89314e8842609a2bad741eb10f830dd7ea5b518b952a098727655798045ddc8`；探针 SHA256 分别为
`2f8be3f556a6133e8a204fef506880d0eb868d2ed9d2d215f70013c5f3afe666`、
`db5d9f74229c501ab5e25727aeb03ea516d3787dd62ac0cb910e1c0f7af76431`。
Lean 二进制 SHA256 为 `dd86e9b24990b1da425ea4af910f016e4db8f9a25c9ddad27bc6bee3690e677f`。

## 仍未证明的内容

自动源帧还原已进入现有导出器，但具体提交后置条件仍由开发测试追加。当前不证明任意协议的
原始多重集消费与类型化状态池消费等价，也未闭合所有中间执行步骤、官方 Tamarin MSR、
等式统一、无界攻击者、真实新鲜性和 Python 提取器 refinement。

`resume_checked_pool_compilation` 是通用有限编译对应；两个 checkpoint 实例的成功检查不能
替代原始规则生产、授权、诚实行为与事件观察之间的通用跨表示轨迹关系。

本轮只运行本地 Python/Lean；没有新 Tamarin 证明或攻击实验，没有 LLM 调用、隐藏答案读取、
冻结预算更改或证书签发。`full_refinement_proved=false`、`certification_unlocked=false`。
生成成功率是否提高：**尚未验证**。

方法参考本地文献映射的 L2 逐候选验证、L5 帧/状态/轨迹关系及 L7 显式密码语义；未把上游论文
的 soundness 定理归属于本项目。下一步应连接原始消费产生的完整事件与恢复执行结果，并将
适用范围内的续执行检查接入自动 Witness，而不是仅积累手工探针。

## 后续增量：自动续执行与实际事件观察

2026-09-05 后续改动把上一轮的开发探针推进到现有 `export_lean_blocks` 自动路径，而不是再增加
一套独立后端。`surface_state_bridge_export.py` 新增消费者识别和渲染，`lean_block_export.py`
接入并导出 `state_consumer_bridge`；现有 runner 增加独立计数、未覆盖段列表和失败门。

当前自动检查范围是：一个状态 load 开始、之后只有本地 requireVerified/requireEqual/emit 的
有限提交段；原始规则必须只有一个匹配状态前提，无额外 bindings/conclusions，并有唯一生产检查点。
网络输入、多状态、密钥上下文及更多构造尚未涵盖，必须记录为 unsupported_segments，不计为通过。

自动生成的检查使用实际源/目标机器段和实际原始消费者规则，要求：

- 生产检查点的源/目标帧非空，默认空帧不能掩盖缺失数据。
- 既有 `resume_checked_pool_compilation` 适用于该实际机器段；对应定理不假定待证模拟关系。
- 原始消费者从该实际事实出发执行，目标机器恢复后执行；两边都必须非空。
- 实际规则动作经有限归一化、精确密码项投影及原有右嵌套 tuple 约定，与目标机器完整事件列表相等。
- 单状态资源池大小符合声明的 linear/persistent 行为。这不是任意池的状态选择或全池 refinement。

事件只观察环境中声明的事件。Eq 作为原始 guard 检查，精确命名的 HostStepReached 是辅助动作；
遇到其他未知动作、声明事件次序不匹配、空参数或持久事件，消费者不得进入可检查列表。
访问策略取需求环境的 access_roles；使用空 KeyContext，不补造任何密钥授权。

两种嵌套各有一个 BobCommitLater 自动消费者，BobVerify 因还需要网络输入明确留在未覆盖列表。
`candidate_state_consumers_checked=true` 只表示已列出的消费者通过，不表示未覆盖段通过或完整协议认证。
四类自动定理为 nonempty、correspondence、events、pool，runner 要求各唯一出现且 Lean 退出码为 0。

测试驱动：`state-consumer-auto-red-20260905.xml` 的 1 failed 源于自动消费者报告缺失；
接入后的首轮 `state-consumer-auto-first-20260905.xml` 为 4 passed、76.01 秒。
随后新增错误事件 label 的自动 Witness 负例：帧和机器对应仍可通过，但真实事件比较必须被 Lean 拒绝。
两个负例均返回 1，保存 `0/CorruptConsumerEvent.lean` 和 `0/consumer-event-negative.json`。
最终相关回归 `artifacts/state-consumer-auto-final-20260905.xml` 为 **49 passed，325.16 秒**，
0 failed、0 errors、0 skipped；是工程测试数量，不是协议生成成功率。

本增量复现命令（项目根目录，PYTHONPATH=src）：

```powershell
python -m pytest tests/test_state_consumer_bridge.py tests/test_encrypted_state_bridge.py tests/test_encrypted_surface_trace.py tests/test_semantic_asymmetric_encryption.py tests/test_surface_state_bridge_export.py tests/test_lean_machine_segments.py tests/test_signature_state_frames.py -q --junitxml=artifacts/state-consumer-auto-final-20260905.xml
```

当前正/负证据目录：STE 为 `artifacts/lean-bridge-xv3k_h2d/`，ETS 为
`artifacts/lean-bridge-gofr2fov/`；两者自动消费者 checked=true、count=1，认证关闭。
模型哈希与上一阶段相同；源码哈希随本次 summary/探针重新绑定，不能用旧源码哈希代表新检查器。

### 真实生成实验的预检查

本轮未启动 LLM 生成。只读检查发现：

1. `http://127.0.0.1:8788/api/health` 当前连接被拒绝，不是通过健康检查。
2. 旧 direct/CEGIS 实验脚本固定 gpt-5.6-sol、low 和 180 秒验证门限，但使用旧签名 Goal 或开发需求环境。
   `signature-structure-holdout-20260904.json` 自身明确是开发可见有限语法控制，不可重新包装成陌生协议盲测。
3. 两组脚本的输入不同，现有观测超时不等于模型调用/token 硬预算；直接重跑不能证明这次加密扩展的效果。

下一步应核对或恢复服务、固定同一候选接口和未用于开发的任务、明确调用上限及独立保真审核，
再运行有授权的小规模对照。不能向旧 Goal 填入加密描述后忽略拒绝结果，不能把两端点成功冒充
严格三端点成功。此次只有工程验证进展，生成成功率提升仍为“尚未验证”。

本增量未新增 Lean 公理/语义模块，未调用 Tamarin 或 LLM，未改变已冻结实验和预算。
通用跨表示轨迹、官方 Tamarin 语义、Python 提取器及自然语言保真证明仍未完成。

增量源码 SHA256：surface_state_bridge_export.py
`4d8872381a40d5d83df9f664d64a29b91c83c88da557608c8634959132bace6a`；lean_block_export.py
`fc196e56be148f2990bc09299f7124f51b798d71c6a57624ea9dcca985f0d15c`；run_lean_block_bridge.py
`5c510abebb9ae4bf85132c64f5f82cdef5b7eeeecf368c885b6bfcb8b528f38a`；test_state_consumer_bridge.py
`51b6709c707e9f413650ad4fd002fd15debc44b888ebd2bfa06e341b5ba26e59`；test_encrypted_state_bridge.py
`5c757ddcb65b84cd9f6f8f92c431f2c2101fb8db986027c5aacff6512fc0b5d8`。

## 上一轮版本身份

Git HEAD：`40542017b67da64916caa342f77213570c0f45e4`；工作区已有大量用户修改及未跟踪文件，
本轮保留，未提交。使用本机 Lean 4.33.0；模型及工具身份随每次桥检查单独绑定保存。

源码 SHA256：

- SignatureStateFrames.lean：`64cb7af305c95dfd7afad677835515a436373dafd1eb114d9d468a5c5d0efb2a`
- SignatureStateFramesTests.lean：`054474f618eaf4f001ed842b216278b2890eff44f29a84f09106af6e65697c9d`
- SignatureStateMachine.lean：`c9005eaf144141f80f8a5786a864fe1bcfb25bb073974479b6044b3b43c6bc56`
- SignatureStateMachineTests.lean：`4561f700ef3e53441038bbb22a96f3aa7b8bb2cc5ef7bb1840205da3437c81a2`
- surface_state_bridge_export.py：`d0541ab55c49303276f6026a8cb93fe646ab081dfb53f82b3e6e710da31811b9`
- run_lean_block_bridge.py：`e434e9da3e537cba5cfbe20bf30f6725b6892a0a77d0fd9e2ab9638b3ed76456`
- test_encrypted_state_bridge.py：`031c4d66110d25df9858b82cd8916d5f21d6a957b9fa787ffdb7c59720ff70e4`

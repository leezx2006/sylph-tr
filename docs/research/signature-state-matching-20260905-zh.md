# 共享状态字段的匹配语义

日期：2026-09-05。有限子目标已验证；完整项目目标未完成，认证保持关闭。

## 已复现的问题

实验 SignatureStateMachine.load 原先调用普通 restoreFrame；后一次状态读取可覆盖前一次绑定的同名槽位。
新加的源／目标共享字段冲突、预绑定消息冲突三个 Lean 例子，最初都被内核判为错误命题，确认旧机器错误接受冲突。
这是有限执行规格的缺口，不是已经证实生产 Tamarin 接受了这类错误匹配。

## 实现

- 新增 formal/experimental/SignatureStateMatching.lean：未绑定消息可绑定，已绑定消息须相等；消息／Verified 不能经匹配相互转换。
- 原 Machine.load 改用 matchFrame，复用原帧、状态池、权限和线性／持久机制；不另建生产管线。
- 新增 MatchingTests；原 MachineTests 加入共享变量、冲突及 load 保持定理测试。
- 原两个离线验证入口增加 Matching 构建依赖；原 formal-only 入口执行 MatchingTests。
- lean_block_export 报告版本 1.7，标注 ground-bound-slot-matching；完整 refinement 与认证字段仍为 false。
- test_lean_machine_segments 构造当前 DSL 支持的 fresh secret 同时进入线性状态和网络消息；核对实际 State_PendingSecret 与 In(secret) 使用同一变量。不伪造当前 DSL 不支持的多状态规则。

## 已完成的证据

`artifacts/verified-state-uy632phk/`：Matching 的 8 条定理与当时的依赖／测试通过，未见 warning。
其中包括 bindMessage/bindCell/matchRestore/matchFrame 编码对应、冲突拒绝，以及单元／字段列表／整个帧的已绑定消息保持。
证明由具体实现递归和编码单射性完成，没有加入待证模拟假设或用户公理。
当时 Machine 的三项冲突测试也已通过，旧线性／持久测试及负控保留。

`artifacts/state-matching-probe-7zlfbljv/`：真实 Tamarin ground-matching 语义对照，三个进程均返回 0：

| 目标 | 结果 |
|---|---|
| SameVariableExecutable | verified |
| DifferentSharedVariableExecutable | falsified |
| IndependentVariablesExecutable | verified |

分别对应同名变量相同值可执行、同名变量不同值不可执行、两个独立变量不同值可执行。
第二项是 exists-trace 不成立，不是认证攻击。这个小模型只检查匹配行为，不是新协议安全实验或完整 Tamarin refinement。
原始模型、运行器快照、哈希和逐目标输出均在该目录。

## 本轮收尾检查

上述通过之后，又增加了 Machine.load_preserves_bound 的提升定理与使用例。
formal-only 构建最终成功，输出目录为 `artifacts/verified-state-q5shvi29/`：12 次正向检查全部返回 0，
无 warning、无 sorryAx；14 份源码快照哈希一致。两个原有错误命题仍按预期被内核判假。
工具版本查询会话 34036 曾返回 WSL `HCS_E_CONNECTION_TIMEOUT`。回归结束后的新鲜健康检查返回 0，
确认 Tamarin 1.12.0 与 Maude 3.2.1；瞬态失败记录不删除、不计为证明成功。
此前三个证明输出自身记录了 Tamarin 1.12.0／Maude 3.2.1，且逐目标返回码为 0、目标唯一、良构检查成功；
不能把后续连接失败抹去，也不能把一个多命令诊断的最终 shell 返回 0 当作其中版本调用成功。
本地命令启动／返回明显变慢，未据观察等待超时认定进程死亡，也未重复启动这些命令。
专项 Python／Lean 集成最终为 6 passed、0 failed，80.05 秒；包括实际内核重放和 formal-only 入口。
一次错误的集成设计试图让单个规则读取两个状态，生产投影以 `projection.transition_cardinality` 失败关闭；
当前 DSL 明确只支持一个 pre-state 和一个 post-state。本轮没有扩大这一能力或绕过拒绝，失败记录保留。
现有签名正例的 In 事实只携带签名字节，challenge 并不直接出现，原测试假设被实测推翻并删除。
改用受支持的状态＋网络双路径 fresh secret 规则，验证实际目标前提共享同一变量。
广泛回归为 324 passed、0 failed、0 errors、0 skipped，331.42 秒，进程返回 0；
JUnit 证据位于 `artifacts/state-matching-regression-20260905.xml`。这些是软件测试，不是 324 个协议样本。

## 定理、版本与哈希

Matching 模块有 8 条定理：bindMessage／bindCell／matchRestore／matchFrame 编码对应，冲突拒绝，
以及 cell、列表和完整 frame 成功匹配时保持全部已绑定消息。Machine 在原 11 条定理上增加
load_preserves_bound。MatchingTests 有 11 个具体例子和 1 个通用使用例；MachineTests 新增 4 个共享值
正反例和 1 个通用 load 使用例。公理打印只含 Lean 标准 propext、Quot.sound 或无公理依赖。

Git HEAD `40542017b67da64916caa342f77213570c0f45e4`，原脏工作区保留、未提交。
Lean 4.33.0 revision `d8b18978322de05a8f3dba51ef03cf5461676c17`；二进制 SHA-256
`dd86e9b24990b1da425ea4af910f016e4db8f9a25c9ddad27bc6bee3690e677f`。

| 文件 | SHA-256 |
|---|---|
| SignatureStateMatching.lean | 34d96f26e28a25e11b33bfdbe2d5514d6ff0f43d025070baf6572decbd4130e0 |
| SignatureStateMatchingTests.lean | ee359cb95fb6f80a76af6afb322fdd114a2fdce365b7b228ba919b357d5460ab |
| SignatureStateMachine.lean | cd3b01b9f6ba24b52d7ab69ef271b736f7de6cbb4f7189604ecb473b7eaeb643 |
| SignatureStateMachineTests.lean | 7c11dedc3bf9522116556bfb302638419af4d555326e9cbf5b2357370bb93945 |
| lean_block_export.py | 68fb201658ce56c73e924b48e231ee7d52d7689f4ffc5e337459e4283be059d2 |
| run_lean_block_bridge.py | 302c3c873cded8a8c1af7f5066e62a3887f80ee123faec87ade2e06039324bb8 |
| run_verified_state_development.py | 38020b7ff00099dcaaa327beee8a9fe54a80d93822ae0bc10ae1760887ada29f |
| test_lean_machine_segments.py | 0be349b2ecd76fbbf7c8aaec740976b191d579e0103a6a02fa4f914055a790f0 |
| test_signature_state_frames.py | 1f8f998128e8d542bcc57622821b4e8511acc7d209ee0fd8b8cd7f1e27c5393d |
| state-variable-matching.spthy | 56bb9d69862b1b9ad053470bee238542127f2e28f9bce99c21f92c3b6558a098 |
| run_state_matching_development.py | 98dc409bc47f47ca251aee50a9837418c5d6b7706c9d8877c226dc517ad8e4db |

上述哈希已在广泛回归完成后重新计算；`git diff --check` 返回 0。

## 保留的边界

匹配针对已求值 ground 构造项和类型化单元，不是一般 Tamarin 等式统一、模式析构或完整 substitutions。
scope 如何从真实前提得出、规则原子性、fresh、初态来源、会话绑定与 Verified 全局来源仍未证明。
旧 restoreFrame 仍是单纯帧传输，只有 Machine.load 选择新 matcher；其历史定理不能改写成匹配定理。
本轮未调用 LLM、未读取盲测 oracle 或改变冻结实验；生成成功率提升仍未验证。

下一步：将 receive_message 作为显式输入绑定操作接入有限机器，并证明输入先绑定、状态再匹配的归一化；
随后连接实际 In(...) 项、规则原子执行与 Verified 全局来源。多 pre/post-state 仍是生产 DSL 明确不支持的能力。

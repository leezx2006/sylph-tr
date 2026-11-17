# 签名草图改造实施记录

日期：2026-09-04 起；最近更新：2026-09-05。状态：进行中，完整目标尚未完成。

最新进展：[状态恢复后的自动续执行与实际事件检查](signature-encrypted-state-resume-20260905-zh.md#后续增量自动续执行与实际事件观察)。
现有导出器自动识别适用的单状态本地消费者，核对真实规则与恢复执行的完整事件参数，并接入 runner
独立失败门；两种嵌套各一个消费者通过，网络输入段显式保留未覆盖。错误事件标签负控被 Lean 拒绝。
新鲜串行 49/49 回归通过（325.16 秒）。这仍不是 LLM 生成实验，也不解锁完整认证。
真实实验预检查发现 8788 当前拒绝连接，旧 Goal/开发任务脚本不能直接作为本次扩展的陌生协议对照；
接下来需恢复运行入口并冻结公平任务、输入与预算，不能用局部证明数量替代生成效果。

此前进展：[从实际状态检查点恢复类型化执行](signature-encrypted-state-resume-20260905-zh.md)。
实际目标帧通过布局敏感解码和精确重编码检查恢复源帧，接入既有具体状态机编译对应。
两种嵌套的真实提交段均保留完整 Commit 参数、验签证据和线性消费；错误角色、冲突 challenge、
普通消息冒充证据及二次消费负例被拒绝。自动 Witness 新增源帧非空/往返检查，runner 独立失败关闭。
新鲜串行 47/47 回归通过（351.89 秒）；不是 47 个协议。通用原始规则消费/事件对应、官方语义及
Python refinement 仍未完成；没有新 Tamarin/LLM 实验，不解锁认证，生成成功率提升尚未验证。

此前进展：[加密协议跨规则状态桥](signature-encrypted-state-bridge-20260905-zh.md)。
状态 marker 现支持保留来源的解密后验签，消息字段作有限归一化后的精确投影；自动状态导出可选择 crypto guard。
两个开发变体的 6 规则、10 步保存/消费轨迹、两个状态 checkpoint、裸 true 伪造及二次消费负例通过 Lean。
最终串行 46/46 回归通过（408.51 秒）。通用跨表示状态模拟及官方 MSR 等义务仍未闭合，认证继续关闭。

此前进展：[加密嵌套 guard 自动导出](signature-encrypted-automatic-guards-20260905-zh.md)。
解密后验签、明文比较和重加密检查已进入既有逐规则投影 guard；新增可靠性定理通过 Lean。
主机自动导出完整密钥/原子映射及有限轨迹 Witness，runner 对新增检查失败关闭。两种嵌套专项 4/4 通过，
错误解密密钥在原/新运行器中都被拒绝。仍共用有限匹配器与状态池；类型化状态桥、官方语义及保真义务未完成。
初版回归发现 truth 分支绕过映射检查及一次内存异常；修复并保留失败记录后，最终串行 44/44 通过
（313.79 秒）。认证仍关闭，尚无新协议生成成功率提升证据。

此前进展：[加密项双向投影与解密对应](signature-encrypted-typed-projection-20260905-zh.md)。
既有 Lean 投影器支持密文的精确反向还原，新增成功类型化解密到有限表层解密等式的对应定理。
两个真实编译样例的完整网络包、发送块输出、接收块解密与验签结果通过追加 Lean 检查；专项 4/4 通过，
旧加密、签名和状态机器段回归 40/40 通过（222.83 秒）。
追加探针尚由开发测试构造，自动候选导出仍不支持嵌套签名/解密 guard；认证关闭，不声称完整 refinement。

此前进展：[签名与加密嵌套的实际有限轨迹](signature-encrypted-surface-trace-20260905-zh.md)。
修复了持久公钥事实未落地绑定的问题，加入匹配密钥解密及错误密钥保留项的 Lean 定理。
两种嵌套的真实编译产物各通过 5 规则、9 步共享轨迹检查，错误密钥规则执行被拒绝；专项 4/4 通过，
旧加密、状态和机器段回归 40/40 通过（225.15 秒）。
这仍是有限表层解释器检查：两项的类型化签名/状态 bridge 仍 unsupported，本轮无 Tamarin 或 LLM 调用，
认证继续关闭，生成成功率提升尚未验证。

此前进展：[实际状态事实与类型化帧的有限桥接](signature-surface-state-bridge-20260905-zh.md)。
状态投影现在核对 owner、符号、持久性、字段顺序，以及 Verified 字段所绑定的实际 transcript 和密钥。
两个 schema 来自实际规则与 typed verifyBind；PendingChallenge 和 VerifiedPending 的真实状态事实投影
与类型化机器保存的帧一致。两个新 Lean 定理及 13 个模块、12 组 Lean 测试、46 个既有结构负控通过；
两文件回归 17/17 通过（174.75 秒）。这仍是有限检查点与 marker/header 证明，不是任意状态的完整轨迹
模拟，初始化、session freshness、访问授权及加密嵌套仍有缺口；认证继续关闭。

此前进展：[类型化 guard 接入实际规则与共享轨迹](signature-bridge-rule-trace-20260905-zh.md)。
已证明新 guard、规则、单步和任意有限列表执行的单向对应；实际导出五规则、九步骤轨迹使用新 guard 并
得到与原执行器相同的完整 TraceState。第二轮签名案例通过，46/46 结构负控拒绝。首次整组 180 秒超时
如实保留；减少重复证明计算后在原门限下重验。此处两边共用表层匹配器与状态池，不是完整类型化
状态机到官方 Tamarin 的跨表示模拟，认证继续关闭。本轮最终 14/14 回归通过（324.49 秒）。

此前进展：[签名桥投影碰撞修复](signature-bridge-roundtrip-20260905-zh.md)。
复现了消息/密钥重命名碰撞导致的假验签。已加入精确反向还原检查，实际 Python 导出同步接入；Lean
已证明接受项的还原性、单射性以及任意输入下的投影 guard 单向可靠性。实际签名导出 Witness 通过，
认证继续关闭。两文件新鲜回归 34/34 通过（444.28 秒）；下面 350 项为旧版本历史结果，不能替代新版本验证。

此前进展：[Tamarin 表层签名项到类型化签名块的有限桥接](signature-tamarin-typed-bridge-20260905-zh.md)。
在既有独立 `.spthy` 解析、5 条共享规则轨迹和类型化 `SignatureBlock` 之间新增失败关闭的部分投影；实际
transcript、signature、pk、key identity 和 fresh/public atom 重命名全部显式保存。Lean 已检查表层
`verify(sign(m,sk),m,pk(sk))=true` 与既有 `verifyTarget` 对应，并具体执行实际发送端 `target_0` 与接收端
`target_1`：前者产生同一 transcript/signature，后者产生实际 Verified 槽位。tuple/sign 符号冲突、错消息、
错密钥和篡改 atom 映射均被拒绝。最终隔离证据为 `artifacts/lean-bridge-5e_brofr/`：12/12 模块、11/11
正式测试组与正向 Witness 返回码均为 0，46/46 结构负控拒绝；23 文件回归 350/350 通过（792.07 秒）。
该结果仍是有限终态／guard 对应，不是逐操作通用前向模拟或官方 Tamarin MSR refinement，故
`full_refinement_proved=false`、`certification_unlocked=false`。

此前进展：[最终 Tamarin 表层交叉核对](signature-tamarin-surface-crosscheck-20260905-zh.md)。
独立有限 `.spthy` 解析器与全部 5 条 codegen 规则逐项核对，实际规则项树依次进入 Lean scope、substitution、
逐规则 fact-pool execution 和共享 fact-pool trace；共享轨迹包含两个 Fr witness、两次 Out→queue→In、窄化
签名 Eq、Verified 状态及 Running/Commit。三项完整轨迹负控拒绝。该阶段最终产物为
`artifacts/lean-bridge-rw7avf49/`；详细历史计数和边界保留在对应报告中。

此前进展：[签名协议诚实消息路由、状态化认证与有限新鲜值证据](signature-honest-routing-and-freshness-20260905-zh.md)。
导出器现在独立绑定实际 `Fr`、`Out`、`In` 和跨规则 `Verified` 状态槽位；有限 Lean 轨迹从空局部状态生成挑战，
经两次显式队列入队和调度交付、验签和状态传递后发射 Running/Commit；有限网络现支持按索引延迟或乱序交付，
实际 Verified 链还投影为
`verify→save→enterRule→restore→emit`，删除验证来源的负控被拒绝。签名开发 artifact 的正向 Witness 通过，
两条实际 Out/In 路由各有入队和攻击者观察 correspondence 定理；复制重放、有界 pair/projection/sign/aenc/adec
知识动作及有限闭包具有源／目标对应，实际 challenge 被观察后仅有公钥仍不能签名；
投影现绑定实际 Eq、状态事实和事件的 `codegen_units` 路径及事件参数；
28/28 项定向 Lean 负控均被拒绝，
另有实际 Eq 缺失的 Python 失败关闭负例；21 个文件 334 项回归通过。
全局 Fr、Dolev-Yao 最小不动点／任意包合成／无界轨迹、原始 MSR 和
typed marker refinement 仍未完成，`full_refinement_proved=false`、`certification_unlocked=false`，不声称生成率提升。

此前进展：[接收消息与状态字段的有限绑定证据](signature-receive-state-binding-20260905-zh.md)。
导出器现在独立对照源消息打包与实际 `In(...)` 项，并把规则开头唯一接收显式绑定到有限机器后再做状态匹配。
两份开发产物的 2+2 条接收声明、4+3 个机器片段经 Lean 通过，45/45 个篡改负控被拒绝；
签名方无状态接收也已与 transcript／签名块组合，并以有输入成功、缺输入失败的具体执行检查验证。
同范围 326 项回归通过（344.66 秒）。真实 Tamarin ground 对照为 2 verified／1 falsified，符合共享变量匹配预期。
网络攻击者语义、原始 substitution、完整 MSR 和全局 Verified 来源仍未完成；不解锁认证、不声称生成成功率提升。

此前进展：[共享状态字段的匹配语义](signature-state-matching-20260905-zh.md)。
修复实验机器用后一次状态读取覆盖已绑定消息的问题；8 条 Matching 定理及新的 load 保持定理通过，真实 Tamarin ground 对照得到预期结果。
12 次正向 Lean 检查无失败、warning 或 sorryAx，两个错误命题仍被拒绝；324 项相关回归通过（331.42 秒）。
一次 WSL 连接超时如实保留，随后 Tamarin 1.12.0／Maude 3.2.1 健康检查恢复。输入绑定、原始 MSR 和全局 Verified 来源仍未完成，不解锁认证。

此前进展：[实际编译产物的有限状态片段重放](signature-lean-machine-segments-20260905-zh.md)。
现有离线导出器组合相邻密码块与状态操作，分别从两侧引用执行公开常量写入／读取匹配；网络及其他未证边界仍切断片段。
两份保存的签名／MAC 产物共 8 个片段通过 Lean，41 个篡改负控被拒绝；没有新增通用定理或增加完整已证操作覆盖。
323 项相关回归通过（389.31 秒），结果位于 artifacts/lean-machine-segments-regression-20260905.xml。
原始 MSR、共享变量匹配、合法初态与全局 Verified 来源仍未完整连接；不解锁认证、不声称生成成功率提升，未调用 Tamarin／LLM。

此前进展：[有限密码块与状态池的具体执行对应](signature-state-machine-20260905-zh.md)。
复用原局部块与类型化帧，补上显式权限、线性／持久实例读取和有限程序执行；11 条新 Lean 定理、19 个例子通过。
线性实例重复消费的错误命题被内核判假，原公开数据伪造验证单元负控也被拒绝；没有假设编译模拟关系来证明自身。
319 项相关回归通过（228.96 秒），结果位于 artifacts/state-machine-regression-20260905.xml。
实际 Python 产物／原始 Tamarin MSR、合法初态与全局标记来源仍未完成对应；状态导出覆盖和认证门不变，未调用 Tamarin／LLM。

此前进展：[Transcript 构造进入 Lean 局部块重放](signature-lean-transcript-blocks-20260905-zh.md)。
核对锁定 Tamarin 的 tuple 右结合与显式嵌套；5 个语义探针得到预期 3 verified／2 falsified。
平铺与分阶段身份／上下文构造进入原局部块，三份开发输入 12 个构造及 12 个逐构造负控通过；319 项相关测试通过。
没有新增通用 Lean 定理或解锁认证；提取／解析、状态来源及完整 MSR refinement 仍未完成，未调用 LLM 或声称生成成功率提升。

此前进展：[Transcript 构造漏检修复与攻击对照](signature-transcript-compilation-check-20260905-zh.md)。
复现旧独立检查放行常量 transcript／字段删除／分阶段绑定删除，补齐三类构造的实际项检查；307 项相关测试通过。
真实 Tamarin：两个常量 transcript 故障模型仍可执行、认证均被反驳；修补后检查拒绝它们。正常签名／MAC 各 5 条非缓存 Seal、2 项引理通过，模型哈希不变。
未新增通用 Lean 定理或解锁认证；状态标记来源与完整 refinement 仍未完成，未调用 LLM 或声称泛化提升。

此前进展：[实际状态声明到 Lean 的可重放核对](signature-lean-state-declarations-20260905-zh.md)。
分别从需求／源动作与实际 State_* 事实提取头部、字段布局及 public／fresh／bound 引用形式，生成具体 Lean 见证，保留精确产物位置。
两份保存产物中 8 条状态声明通过、24 个状态篡改负控被拒绝；原 3 个局部块及其负控仍通过，282 项相关测试通过。
声明核对不增加执行覆盖：所有状态动作仍标未证边界，原始标记、合法生产者和完整 MSR refinement 尚未证明；未解锁认证或调用 Tamarin／LLM。

此前进展：[局部块之间的类型化状态帧对应](signature-state-frames-20260905-zh.md)。
复用现有 SignatureBlock，补齐消息／验证单元的保存、恢复及 owner／布局匹配；9 条具体 Lean 定理、16 个例子通过，公开数据伪造验证单元的错误命题被内核拒绝。
任意两段有限支持块通过类型化帧传递的执行对应已证明；270 项相关测试通过。原始 Tamarin 标记到类型化帧、合法状态生产者、并发线性消费与完整 refinement 仍未证明。
未改生产管线或解锁认证；本轮未调用 Tamarin／LLM，未宣称生成成功率提升。

此前进展：[实际状态事实独立编译检查](signature-state-compilation-check-20260905-zh.md)。
从源声明核对所有 State_* 生产／消费位置、owner、字段顺序、持久性与初始化来源；纯状态主链也启用同一检查门。
269 项相关测试通过；正常签名／MAC 模型 10 条新 Seal、4 项目标引理通过，模型哈希保持不变。
三份旧漏洞快照的反例回归保留；本轮未新增 Lean 定理，具体状态和完整 MSR refinement 仍未证明，认证门保持关闭。

此前进展：[Verified 状态证据伪造修复](signature-verified-state-provenance-20260905-zh.md)。
复现并拒绝网络／公开标记经状态被提升，以及初始化状态制造验证证据的三条路径；正常签名和 MAC 状态传递保留。
256 项相关回归通过；正常模型 10 条 Seal 和 4 项引理通过，三份旧漏洞模型均被真实 Tamarin 反驳认证，旧初始化模型完整可执行性也被反驳。
有限来源策略新增 4 条 Lean 定理、7 个例子通过；具体状态 refinement 尚未完成，主链新增 verified_state_transfer 认证阻断。
未宣称独立保真或生成泛化提升，完整任务继续进行中。

此前进展：[事件验证前置条件与边界失败关闭](signature-lean-event-guards-20260905-zh.md)。
导出事件的 guard_verified 消费者，只接受同块实际验签与 Eq 的来源；跨未证边界的事件明确降为未覆盖。
83 项相关测试通过，15 个局部块核对通过，15 个操作数负控及 5 个 guard 删除负控被拒绝。
覆盖源操作按唯一位置计数：52 个操作、57 条指令、34 个边界。比上一阶段少 3 个覆盖操作是纠正遗漏前置条件的口径。
跨规则状态、MSR 规范化和完整 refinement 仍未完成；未解锁认证或宣称生成成功率提升。

此前进展：[验签结果绑定的局部状态与重放](signature-lean-verified-binding-20260904-zh.md)。
Verified 与消息槽位分离，普通赋值不能伪造或保留同槽位的验证标记；14 条定理审计与 24 个例子通过。
七份开发／测试输入中十六个局部块、五十五个操作经 Lean 核对，十六份负控被拒绝；80 项相关回归通过。
新 requireVerified 尚未接入导出事件的 guard_verified 消费者；跨规则来源、Tamarin 存储及完整 refinement 仍未证明。
未解锁认证、未调用 Tamarin／LLM、未更改冻结协议或实验；成功率提升仍未验证。

此前进展：[实际事件与显式比较的 Lean 重放](signature-lean-event-block-20260904-zh.md)。
六份保存产物的十三个局部块经内核核对，覆盖四十个源操作；十三份逐块篡改负控均因具体等式失配被拒绝。
77 项相关测试通过；核对实际事件字段、序列化顺序、参数个数和显式比较，仍列出二十九个边界操作。
事件序列化顺序不等于 Tamarin 同规则内的独立时间点；Verified 标记、跨块状态和完整 refinement 仍未完成。
未解锁认证，未调用 Tamarin／LLM，生成成功率提升尚未验证。

此前进展：[真实编译产物到 Lean 局部块的实验桥接](signature-lean-block-bridge-20260904-zh.md)。
分别从源动作和实际生成计算式提取局部块；四份保存产物中的八个块经 Lean 核对，四份篡改负控被拒绝。
覆盖二十个赋值操作，另三十七个边界操作明确列出且不声称已证；68 项相关 Python 测试通过，文件哈希已复核。
这是离线开发入口，尚未成为主链强制认证门；提取器、校验／事件、跨块状态与完整 Tamarin refinement 仍未证明。
未改旧实验结果，未调用 LLM 或 Tamarin，未解锁认证。

此前进展：[有限局部块的具体执行对应证明](signature-block-semantics-20260904-zh.md)。
新增具体源／目标局部状态、密码表达式、赋值、校验与观察语义；12 条 Lean 定理和 14 个 example 检查通过。
已证编译块在编码初始状态下的成功双向对应与失败等价，不以编译模拟关系为未证前提。
该目标语义仍是受检查的构造项子集，实际 Python、Tamarin 总析构项／限制、跨规则状态和完整轨迹对应尚未完成。
本轮未改生产管线、未解锁认证，亦未进行新的 Tamarin／LLM 实验。

此前进展：[独立 MAC／显式比较核对与历史审计](signature-mac-comparison-check-20260904-zh.md)。
编译检查由源操作启用，新增 MAC 计算、验证、共享密钥来源和显式比较核对。477 项组件测试及 5 个子测试通过。
三个开发模型完成 8 个非缓存规则 Seal；10 项引理／探针中 5 verified、5 falsified，非法 MAC 与不等比较负控均有真实反例。
定向确认早期 P2／fm2 的 6 份完整模型副本（2 个不同哈希）缺少 Equality，已给历史报告补警示而未覆盖产物。
未新增 Lean 证明或验证 LLM 泛化提升；完整目标继续进行中。

此前进展：[实际密码计算核对与解密 Equality 修复](signature-crypto-compilation-check-20260904-zh.md)。
新检查核对签名／加解密／字段提取的实际计算、密钥来源和必要校验，发现并修复纯加密模型缺少 Equality restriction 的真实后端缺陷。
470 项组件测试及 5 个子测试通过。真实 Tamarin 对照中，修复模型拒绝公开非密文输入；仅删除 Equality 就出现反例。
六个主链开发模型合计 22 个非缓存规则 Seal、30 项引理调用：21 verified、9 falsified，原泄漏与重放反例保留。
旧的“含 Eq 但无 Equality”产物不再作为解密校验正确的证据；未重跑的历史受影响结果仍需审计。
未新增 Lean 证明或清除认证阻断；完整 refinement、受约束搜索／RAG 和公平 LLM 实验仍未完成。

此前进展：[事件编译产物独立核对与证据重放](signature-event-compilation-check-20260904-zh.md)。
原主链在 Tamarin 调用前核对源事件参数、字段绑定、完整公式和实际模型文本；拒绝候选也保存完整输入／编译证据。
459 项组件测试及 5 个子测试通过。4 个开发模型均完成真实 Seal 与静态检查，22 项引理得到 16 verified、6 falsified。
四套保存证据已在不调用编译器的情况下重放一致；原反例、独立保真与具体 refinement 认证阻断全部保留。
本检查仅覆盖显式事件字段对应，不是完整 Python→Tamarin refinement，亦未验证 LLM 生成成功率提升。

此前进展：[交付字段与认证事件的显式对应](signature-event-correspondence-20260904-zh.md)。
接收端本地字段可与发送端字段明确对应；只绑定查询变量，不改写运行时数据或假定相等。
449 项测试及 5 个子测试通过；真实对照显示：正常交付的字段性质通过，错误 nonce 交付被反例识别，而弱存在性公式仍会通过。
新增 3 条有限事件轨迹定理；原重放反例保留，完整 Python/Tamarin refinement 和独立保真审核仍未完成。

此前进展：[显式长期密钥注册策略](signature-key-initialization-20260904-zh.md)。
Requirement Plan → 私钥声明 → 原有 DSL → Tamarin 已区分 repeatable / at_most_once，旧默认模型保持不变。
最终 437 项测试及 5 个子测试通过；4 个模型各 4/4 Seal 通过。注册唯一性正反对照与非空注册探针均有真实结果。
Sigfox 新增单次注册解释仍有重复接收反例，未加入自动修复。6 条有限注册轨迹定理通过；完整 refinement 和独立保真认证仍未完成。

此前进展：[类型化字段访问与 Sigfox 两个开发解释分支](signature-pair-fields-and-sigfox-20260904-zh.md)。
Pair 字段构造／提取已贯通需求、动作与现有编译器；421 项测试和 5 个子测试通过。
两个 Sigfox 分支经固定模型主链真实分析：可执行性、保密性及密文来源通过，注入性均出现反例，未自动改协议。
新增 4 条有限子集字段恢复定理；保真审核、唯一长期密钥初始化约束、完整 Python／轨迹 refinement 仍未完成，认证阻断保留。

此前进展：[精确密钥身份与具体项／知识证明](signature-key-identity-and-ground-terms-20260904-zh.md)。
明确同一角色多次签名的密钥复用／分离；两个固定开发模型重新通过真实 Tamarin 的三项目标检查。
实验 Lean 子集已证明项编码及被接受推导程序的可靠性、普通签名不泄露秘密原子；尚未与完整 Python／Tamarin 轨迹建立 refinement，认证阻断保留。

此前进展：[固定协议入口、结果分类与复审证据保存](signature-frozen-model-workflow-20260904-zh.md)。
提供完整来源合同及冻结动作后，model_existing 可经同一主链分析，不调用生成器或自动修复；复审新增独立证据目录和完整结果恢复。
本批 332 项测试及 2 个子测试通过，两个开发模型经真实 Tamarin 得到保密性 proved/falsified；仍未完成自然语言自动建模与具体 Lean refinement。
Web 固定模式交互已检查，但后端不可达，因此未声称浏览器全链路通过。

上一阶段：[P2 类型化签名／加密贯通记录](signature-typed-encryption-p2-20260904-zh.md)。需求关系、类型化加解密及原有编译链已实验性贯通；
两个嵌套样例通过真实认证性质检查，保密性正反对照分别得到 proved/falsified。新构造的具体 refinement 未证，保持认证阻断。
[P1 合同层记录](signature-document-contract-p1-20260904-zh.md)及下文 P0 为历史记录；其计数与哈希保持原含义。
完整原文建模、独立审阅、Sigfox 分支、Lean 具体证明与受约束搜索尚未全部完成。

原始任务为用户附件 `64ea94c7-ec79-46db-8cc3-38f1812f86fa/goal-objective.md`，
技术依据为 [资料包](signature-sketch-optimization-20260904/README-zh.md)、
[路线](signature-sketch-optimization-20260904/TECHNICAL-ROADMAP-zh.md)及
[验收规格](signature-sketch-optimization-20260904/ACCEPTANCE-PLAN-zh.md)。
本记录不缩减这些文件的完整要求，也不将临时拒绝当作支持新协议的最终成果。

## P0 历史快照（以下计数及下一步是当时状态）

当前进展以页面顶部链接为准；下列旧阶段记录保留原证据含义，不作为当前完整支持范围。

### 本批实际修改

- `src/sylph_tr/benchmark/server.py`：首次动作验证、保真复审和 semantic-v3 适配统一调用既有 `resolve_tamarin_binary`，不再用非空默认命令覆盖环境配置；重试继承同一入口。
- 同文件：直接动作模式传递 `operator_composition=None`，不把 UI 的兼容性标记当成实际失败的算子组合。真正提交的无效算子组合仍由 pipeline 拒绝。
- `src/sylph_tr/generation/signature_source_admission.py`：新增保守原文预检，保留已识别的加密、保密、妥协、证书链信号及原文字符位置。只拦截旧签名 Goal 路线，不拥有保真签发权限。
- 同主入口新增并持久化 `task_mode`。目前 `model_existing` 因文档合同和保真 elaborator 尚未实现，明确拒绝进入旧设计搜索；不再将该字段忽略。
- 运行和保真复审重新检查原始输入，不信任结果中已有的 `passed` 字段；重试保留任务模式。
- 两个新测试文件：`tests/test_canonical_tamarin_resolution.py`、`tests/test_signature_source_admission.py`。

未指定 task_mode 的旧接口暂保持 synthesize_new 的兼容默认；这不是自动识别协议建模意图。
P1 仍需明确交互审阅、默认选择策略及 Web 展示，不能依靠关键词解决自然语言歧义。

## 先失败、后修复的证据

1. 路径回归首次出现 3 个预期失败、1 个显式路径正例通过；semantic-v3 单独复现环境解析失败。
2. 原文预检和任务模式的 21 个用例在实现前失败，分别暴露需求继续进入生成/验证、任务模式被忽略、恢复字段缺失。
3. 直接动作回归先出现 `operator.unsupported_composition`，再修复主入口的参数传递。

最后合并运行 109 项测试：109 passed，0 failed，0 errors，0 skipped。
其中新增 27 项；这些数量不是协议任务数量或 LLM 生成成功率。
测试中的 fake-tamarin 明确是进程和结果解析替身，不能充当真实密码学证明。

证据：[JUnit XML](../../artifacts/signature-document-refactor-20260904/p0-regression.xml)。

复现命令（项目根目录）：

```powershell
python -m pytest tests/test_canonical_tamarin_resolution.py tests/test_signature_source_admission.py tests/test_semantic_action_server_adapter.py tests/test_signature_goal_llm_adapter.py tests/test_semantic_v3_server_adapter.py tests/test_proof_summary_uniqueness.py tests/test_semantic_action_pipeline.py -q --tb=short --junitxml=artifacts/signature-document-refactor-20260904/p0-regression.xml
```

## 真实 Tamarin 正例回归

使用现有 `test_signature_goal_llm_adapter.model_fixture()` 的固定签名挑战候选，经真实 runtime 主入口执行；
仅替换 LLM 为固定开发夹具并禁止后台调度，未伪造编译或验证结果。不是新的 LLM 生成实验。
runtime.tamarin=None，仅用环境中的本地 WSL wrapper，验证此前失败的配置路径。

- workflow：`1fa556d653ee4bc0a9a38a03`。
- [实际结果](../../artifacts/signature-document-refactor-20260904/real-canonical-e_eoxdos/artifacts/semantic-action-workflows/1fa556d653ee4bc0a9a38a03-evaluation-001/result.json)。
- 4/4 Rule Seal 通过，4 个 cache_hit 均为 false；完整良构检查通过。
- `HostDerivedExecutability`：verified，退出码 0，输出未截断。
- `HostInjectiveAgreement`：verified，退出码 0，输出未截断。
- semantic_fidelity_passed=false；accepted=false；最终 awaiting_fidelity。
- 三类外层门限均为 180 秒；内部 derivation 门限为 120 秒。
- 模型 SHA256：`14ba2a4a269f6fbbf078938d250ba94b71d14531e66ed7819dc16cbde85946ef`。

没有给该夹具伪造自然语言保真签名；两条证明不等于整体协议任务成功。
这也没有验证 Sigfox 的加密结构或新组合的泛化能力。

在当前代码下重放同样的主链检查（每次创建新目录，不覆盖旧证据）：

```powershell
$env:PYTHONPATH = 'src;tests'
$env:TAMARIN_PROVER = (Resolve-Path 'tools/environment/tamarin-wsl.cmd').Path
python -c "import tempfile; from pathlib import Path; from test_canonical_tamarin_resolution import _runtime,_start,_execute; root=Path(tempfile.mkdtemp(prefix='real-canonical-',dir='artifacts/signature-document-refactor-20260904')).resolve(); runtime=_runtime(root); runtime.tamarin=None
try:
 job=_start(runtime); finished=_execute(runtime,job); print(root,job.workflow_id,finished.state); assert finished.state=='awaiting_fidelity'; assert finished.result['executability_proved'] is True; assert finished.result['security_goal_proved'] is True; assert finished.result['accepted'] is False
finally:
 runtime.close()"
```

## 原 Sigfox 原文回归

只读取历史 `REQUEST.json` 的原文，未改动原实验、未读取隐藏 oracle。
通过相同 runtime 入口运行新的原文准入回归，未调用 LLM 或 Tamarin。

- workflow：`a6dbba0fc71a435fb4702f72`。
- [回归记录](../../artifacts/signature-document-refactor-20260904/sigfox-source-ta2e9qvv/artifacts/generation-workflows/a6dbba0fc71a435fb4702f72/workflow.json)。
- 结果：rejected / `signature_source.unrepresented_requirement`。
- 保留 8 处加解密相关原文信号，模型调用 0 次。
- 按现有 API 规范去除首尾空白后的原文 SHA256：`13b754ac2ce7603d3818db07596df19245a6b6e528a824828da3471cb5dc19df`。

这是防止弱化的回归，不是 Sigfox 已能生成。pkA/A 两个解释分支、新鲜值生命周期和加密嵌套仍待 P1/P2 实现。

## 版本与工具链

- 基础 Git HEAD：`40542017b67da64916caa342f77213570c0f45e4`，工作区在本轮前已经有大量未提交修改。
- 没有 commit、reset、清理或搬走用户文件。Git 总差异不能全部归因于本批工作。
- 虚拟机：WSL Ubuntu-24.04。
- Tamarin 1.12.0，工具自报 Git `82780bbaf3328a45f624ddb41e51bf75425f851c`，带 uncommitted changes 标记；不能冒称原始发布二进制。
- Maude 3.2.1，Tamarin 自检支持。
- `/usr/local/bin/tamarin-prover` SHA256：`9d3fcbaa65aeea244cff5b8074338d129427161cc8b02e5aee72d30ee072acc9`。
- `/usr/local/bin/maude` SHA256：`9eded3b48756c9a38c130fdf9616d193a4e28e1f118e066f32908353adef7698`。
- server.py SHA256：`fc666bce398c0f41cd49223978978480ed5c80ed657837be72000d1aa1d99669`。
- signature_source_admission.py SHA256：`da09a1911c4cb1eed4895d3ec3d22f15d19b8b8082aebb745f3d3d99e8585a29`。

上述为本批结束时快照，后续代码变化需重新绑定。

## 全目标完成审计与下一步

### 2026-09-05 表层共享轨迹与类型化签名桥增量

Lean 导出主路径现已加入独立有限 `.spthy` 解析和全部规则投影交叉核对。只篡改 `codegen_units`
或只篡改最终模型文本都会失败关闭；两条签名消息路由均带最终 `Out`/`In` 的原始文本路径和字符跨度。
共享轨迹阶段产物 `artifacts/lean-bridge-rw7avf49/` 中
`candidate_raw_tamarin_surface_checked=true`、`candidate_surface_scope_checked=true`、
`candidate_surface_substitution_checked=true`、`candidate_surface_rule_execution_checked=true`、
`candidate_finite_adversary_checked=true`，45/45 结构负控和
Verified 来源删除负控均拒绝，认证锁仍为 false。解析后的有限变量来源审计也通过，并新增了双方同时
使用未绑定变量的负控。该门已在 Rule Seal/Tamarin 之前接入唯一 canonical workflow，且 Lean 路由目标
项改为直接读取解析后的原始 `.spthy` 参数，5 条实际规则的 Lean scope theorem 和 5 条负控均通过；
有限 substitution 又为 5 条实际规则生成 5 条 ground 实例化 theorem 和 5 条负控并全部通过／拒绝。
有限 fact-pool 层进一步逐条匹配真实 premise、更新 linear／persistent 池并原子加入 conclusion，5 条 theorem
与 5 条缺失 premise 负控全部通过／拒绝；随后 5 条规则已组成共享池的具体诚实轨迹，包含两次显式
Out→queue→In 和窄化签名 Eq，三项完整轨迹负控全部拒绝。

最新类型化桥产物 `artifacts/lean-bridge-5e_brofr/` 又把共享轨迹中的实际 transcript、signature、pk 和 key atom
显式投影到既有 `Target` 项，核对表层签名 guard 与 `verifyTarget`，并具体执行实际发送／验签块得到同一签名和
Verified 槽位。12/12 模块、11/11 正式测试组和正向 Witness 返回码为 0；新增映射篡改负控后，46/46 结构负控
全部拒绝。最终 23 个相关测试文件为 350 passed、0 failed（792.07 秒）；
第一次加入 substitution 后的广泛回归
为 347 passed、3 个外层 runner 超时，确认不是 Lean 失败后仅把测试等待门限从 60 秒提高到 120 秒，
生产 runner 的逐检查门限未改变。详细边界、哈希和该失败记录见
`docs/research/signature-tamarin-surface-crosscheck-20260905-zh.md`。

这仍是工程级双实现核对、有限 ground substitution、共享诚实轨迹和签名项／类型化块的有限终态对应，
不是 Python parser 到 Tamarin 官方 AST／统一／等式理论／内建事实／跨规则 MSR 轨迹的形式化 refinement，
也还不是逐操作的通用前向模拟；
本批模型调用和 Tamarin 调用均为 0。

| 原目标 | 当前证据 | 未完成义务 |
|---|---|---|
| 单一主链与失败关闭 | 修复路径、直接动作入口；109 项回归及真实正例 | 所有最终判定字段和 UI 仍需统一审计 |
| 区分已有协议建模与新设计 | 模式校验、持久化、恢复、拒绝未经合同的重新设计 | model_existing 真实编译、用户澄清、新变体权限、结果向量 |
| 完整文档合同 | 仅原文信号预检，不是完整合同 | 来源义务、歧义、assumption 审阅、冻结字段与 holes、独立审核及映射 checker |
| 类型化密码构造 | 签名、加解密、两种嵌套、pair 字段、精确密钥身份已贯通并有编译检查 | 全部 Python lowering 到 Tamarin 官方项语义的完整 refinement |
| 测试及具体形式化 | 实际 5 条规则的 scope/substitution/fact-pool/shared trace，以及表层签名 guard 到实际 typed sign/verify 块对应；350 项回归 | 逐操作模拟、攻击者知识、官方统一／等式理论／restriction／内建事实和完整 MSR refinement |
| 签名加密试点 | 两个 Sigfox 解释分支经真实 Tamarin；可执行性、保密性和来源通过，注入性出现攻击 | 原文歧义的独立审阅、完整 fidelity 认证和获准修复版本 |
| 组合搜索与反例 RAG | 本批未改变现有搜索或检索设计 | 显式 holes、修复权限、保守切片、局部补丁、lineage 隔离证据 |
| 文献与候选后端 | 四份必读资料已读取；复用当前 DSL | 随新语义核对文献前提；暂无迁移证据，不引入新后端 |
| 生成能力提升 | 尚未验证 | 独立、等预算、未见结构实验与真实调用成本 |
| 完整交付 | 本批变更、测试、真实证明记录、局限已记录 | 各后续阶段的实现、证明、攻击、可复现和完整验收报告 |

下一步是把当前共享 fact-pool 与 typed sign/verify 的终态对应扩展成逐操作关系，对 apply-rule、Out 入队、
In 交付、Verified 状态保存／恢复和事件观察分别证明关系保持，并接入持久攻击者知识。随后才处理官方 Tamarin
语义边界、独立 fidelity
审阅和受约束搜索／RAG；不能因为有限证明和回归通过而将完整目标标为完成。
未自动导入文献到 RAG，未启动付费实验，未提高冻结实验预算，未读取 blind-oracle.json。

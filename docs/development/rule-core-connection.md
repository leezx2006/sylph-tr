# 实际规则树到执行核心的局部连接：V9

`RuleCoreV9` 补充了 V8 规则语法树的独立动态解释，并连接实际 SignedChallenge 的四条规则与既有认证定理使用的 `probeV4Target`。新增保证是**完整规则事实解释和核心分量的对应**，不是官方 Tamarin 运行语义或完整协议 refinement。原认证、单射性、源运行对应和非空执行定理是重验成果。

## 新命题

`Eval` 是命名项的归纳动态求值关系。它读取当时的局部环境，处理公共原子、true、pk/sign/verify、二元组和右结合三元组，不调用 Python 或编译函数。`LetEval` 按声明次序计算局部定义；绑定仅更新消息变量名字，不把 fresh/public sort 混入同一槽。

`compileTerm_sound`、`compileBindings_sound` 和 `checked_let_term` 证明：对任意核心变量赋值 `ρ`，静态构造及局部展开的结果再经 `MessageTheoryV4.substitute ρ`，满足独立的动态求值关系。它们不是一条示范执行或摘要相等；`eval_deterministic` 同时保证固定环境中的解释唯一。

`compileImage_sound` 和 `checked_rule_meaning` 将结论扩展到全部前提、action facts、结论和所有 let 定义。事实保留完整参数次序、出现次数、签名元数、kind 和持久标记。`variables_separated` 保证检查过的规则局部名字/编号不发生合并或 sort 冲突；名字不是协议会话身份。

`project` 将事实分类到现有核心：Fr 对应 fresh binder，In/Out 对应网络项，普通事实进入线性或持久库，action 进入事件，Eq 保留事件并提供 guard。错误位置、持久网络事实、错误 fresh 来源和不合法 Eq 被拒绝。它只采用既有核心的 guard 解释，不因此证明官方 restriction 的解释。

`checked_core_components` 证明上述投影与实际核心的各分量在任意项变换下保持多重集对应。可取运行时替换或其后正规化作为变换。核心会规范排序事件批次；本命题保留批次内重数与参数，不声称原文事件列表次序等于核心列表，也没有新增完整运行模拟定理。

## 实际输入与身份

独立提出器 `rule_core_certificate.py` 读取 V8 的真实规则树、原有独立目标解析得到的事实/编号，以及现有目标核心；不导入生成器或 lowering。提出器预检查有序 let、每规则变量和完整事实，再生成 Lean 可执行检查式。每条规则要求三个闭合声明：`actualRuleCoreCheckN`、`actualRuleMeaningN`、`actualRuleComponentsN`。核心端直接引用 `mapRule decode probeV4Target[N]`，不重写另一个演示模型。

四条实际规则全部出现，覆盖重复密钥登记、并发/多会话使用的相同原模型。输入、消息、目标与 restriction 没有改变。现有实际认证和独立非空执行证明在同一实例中重新编译；它们没有从旧回执继承资格。

新开关 `--require-rule-core` 要求完整支持范围、全部必需声明和真实公理审计。只有重新构建候选及证明源、完成真实编译且检查身份未变化后，才报告 `decoded_rule_core_components_proved=true`。库存里的 `complete=true` 仍只是可提出证书，`proof_authority=none`。

V6 导出合同升到 1.5，复核报告升到 1.4，库存升到 1.5。旧 bundle 需重新导出；公开 API 保留原参数，新增要求默认关闭。支持范围外继续提供明确原因，不改变原生产准入规则。

## 范围及可信边界

实际实例支持注册私钥、公钥构造、静态公开原子、消息与 fresh 变量、签名/验签和配对。动态 `$name`、别名与基础变量重名、重复别名、前向/循环局部定义和命名规范化后无法逐项对应的规则不在本轮实例范围内；不删除这些行为或默认为成功。一般 `LetEval` 可描述顺序覆盖，但提出器选择的原始协议子集更窄，不能称为完整官方 let 语义。

仍受信：UTF-8/JSON 解析、完整需求解释、实际文本选片、全理论与公式清点、名字/原子/签名/规则编号的提取及字面量生成、Python 与 Lean 运行环境、依赖身份和工具封装。Lean 证明了给定解码树和显式映射的解释，不证明这些映射的原始文本提取正确。

仍未证明：整个官方语法解析、官方 let 和 sort 规则的充分对应、官方等式商和攻击者、官方执行覆盖及公式满足关系。对核心分量使用排列，并不自行关闭运行、时间或公式转移义务。`actual_surface_decode_sound` 与其余官方语义 blocker 均保持打开。

`accepted=false`、`raw_json_correctness_proved=false`、`official_tamarin_refinement_proved=false` 和空的 `discharged_blockers` 保留。公开输入仍为未确认草案；没有新增自然语言保真资格。`typed_signature_key_identity.concrete_refinement_unproved` 不变。

## 验证

新增 `tests/unit/test_rule_core_certificate.py` 登记 Core；既有 API 回归增加重算摘要后伪造 `rule_core` 的拒绝。正式入口为 Core/API/Search 以及 `tools/reproducibility/reproduce.py formal`。`RefinementV6Audit.lean` 审计通用定理与最小正负例。

实际命令、开发失败、最终日志、候选和源码身份在 `artifacts/rule-core-connection-20261028-232703/`。统计只取本轮实际日志。没有执行真实 Tamarin、模型或服务器任务，没有前端变更。

下一步最小命题：证明完整文本的跨度/声明/公式到这些规则树的连接，并证明此处局部解释与固定官方语义的关系；其后才可把既有核心运行与认证结论提升到实际官方目标。

后续 V10 工作见[完整目标文本与执行连接](full-surface-semantics.md)：新增受限完整理论
证书和投影核心运行对应。本页 V9 的历史范围不变；官方语义连接继续开放。

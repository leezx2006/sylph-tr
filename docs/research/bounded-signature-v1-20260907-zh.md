# 受限签名协议完整转译：第一阶段

## 本轮定位

目标从“通用自然语言协议转译”收敛为：对经过审核的结构化需求及动作计划，在明确子语言内保留消息、状态、事件和性质，复用现有 canonical 编译及验证链。当前只是这一目标的第一阶段，不是整个子语言的编译正确性定理，也不是自然语言解释正确性的证明。

入口使用 RequirementEnvironment 中的 `translation_profile`，不是第二套 workflow。普通编译、直接 projection、elaboration、LLM 动作 schema 与局部修复 schema 都遵守该范围。profile 保留在规范化需求中，进入 requirement/typed-IR 身份哈希；删除它会改变候选与合同身份。旧路径不删除，也不自动获得 profile 标记。

## signed-authentication-v1 规范边界

| 项目 | 支持 | 明确不支持 |
|---|---|---|
| 角色/身份 | 两个固定角色；角色到不同 public Agent 值的显式绑定 | 动态身份、群组、第三方角色 |
| 密码原语 | 一个 owner 下的一对普通签名/验签密钥 | MAC、DH、加密、revealing-signing、证书链验证 |
| 密钥信任 | initial 或 registered；可指定配对和初始化策略 | network 来源公钥、妥协、Reveal、前向安全 |
| 消息 | 显式 sender/receiver/fields；每条声明均恰有一次源 send/receive | 未建模消息、导出本地 Verified 能力 |
| 状态 | 非初始、owner-only 的线性会话状态；每个声明均恰有一次源 create/consume | persistent、跨角色状态访问、存储 Verified |
| 数据 | 身份、nonce/challenge、session/request/payload、transcript、签名及本地验签结果 | 不在范围的类型即使未使用也拒绝 |
| transcript | 至少两个字段，按现有右结合二元 pairing 编码；可嵌套绑定身份/上下文 | 单字段 transcript、显式 Pair 解构算子 |
| 性质 | 恰一个二元 noninjective agreement；Running/Commit 使用相同有序字段 | injective、多事件认证、secrecy、key consistency、空目标集 |

这里的“恰一次”是动作计划中的静态操作覆盖，不是把 Tamarin 的会话数限制为一次。Tamarin 是否能够证明无限会话下的性质仍由实际模型和证明结果决定，不能由 profile 推出。

密钥初始化语义沿用输入与现有编译器：未指定时仍是既有 repeatable 模型，不暗中改为唯一长期密钥；本轮样例显式使用 `at_most_once`、`paired_with` 和签名 `key_ref`。其现有 experimental/refinement blockers 保留，不因 profile 放行而消失。

结构化威胁固定为 active network 与 uncompromised signing keys。若旧 provenance 仍含自由文本威胁声明，本 profile 拒绝入场，须人工审核为结构化合同；不得只删除原文、篡改任务或改掉失败性质以入场。原始自然语言的保真仍是审核义务。

## 证明目标与安全边界

完整编译保留三个机器目标：

1. `HostDerivedExecutability`：完整声明执行路径；
2. 用户固定的 noninjective agreement；
3. `ProfileTriggerReachable_<goal>`：使用实际 Commit 参数的独立可达性见证。

第三项防止仅依赖某条正常路径而忽略安全前提可达性；它不是一般的无空洞性定理，也不证明全部分支或自然语言需求覆盖。

profile 检查结果仅是 `admitted_not_certified`。最终仍调用相同 Rule Seal、完整良构检查、持久证明队列和严格验收。没有受信合同/保真审核或者仍有 refinement blocker 时不得严格成功；timeout、unknown、tool_error、缺失结果均不算证明成功。

## 本轮实际修改

- 新增 `generation/bounded_signature.py`：闭合范围、身份声明、消息/状态覆盖、局部能力边界。
- `semantic_action_plan.py`：规范化需求保留 profile；在 elaborator 入口执行检查；生成/修复 schema 只暴露支持的操作；附加实际认证触发见证。
- `protocol_dsl.py`：完整 canonical marker 见证仍为必需；附加 focused exists-trace 可以引用真实事件，而不是被迫仅引用 marker。
- `authentication_evidence.py`：主 RequirementEnvironment 中拒绝没有相应语义映射的 fixed-agent evidence；变量形式保留。独立 DSL/Property AST 的字面角色语义不改。
- `semantic_action_pipeline.py`：保存 profile 范围信息，不创建新的成功判定。

认证 identity 修复是保守拒绝，不是已实现固定角色到任意身份的通用转译；新的 profile 第一阶段本来就不支持 authentication_evidence 类型。

独立复核还发现 `Verified` 可被包装进 Transcript。现已在 transcript 构造入口和声明的 transcript relation 成分处拒绝它，LLM 的 transcript 字段选项也不再提供此类引用；这阻断了继续嵌套、签名、导出和存储该局部能力的路径。允许的 `bind_identity` / `bind_context` 仍须满足原来的输入类型检查。

## 验证与下一步

红绿测试及真实验证保存在 `artifacts/bounded-signature-v1-20260907/`，真实结果以该目录报告为准。样例位于 `examples/bounded-signature-v1/`，全部是开发者编写，不是 LLM 输出，不计作 LLM 成功率。

最终结果：相关回归 310 项、3 个子测试通过。`final-normal` 与 `final-unbound-challenge` 都通过 4/4 Rule Seal、完整良构以及两个执行/触发见证；正常模型认证 verified，未绑定 challenge 模型认证 falsified。两例共 6 次新目标证明，无缓存复用、旧输出重解析或目标超时；前后源码/工具链/输入哈希一致。二者均未严格接受，保真审核和编译 refinement 义务仍未完成。首次因 runner 源码漂移而拒绝的记录保留，详见验证目录 README。

本轮没有训练、付费模型调用、扩库、旧实验重跑、Git 提交或日常服务重启；不能说前端进程已经加载这些改动。自然语言入口与冻结合同冲突、完整 LLM 盲测、Python 到官方 Tamarin refinement 仍是后续工作。

后续验收顺序：先使这一受限入口在受信任务路径中闭合，再为身份/字段/事件/公式建立实际输出的独立核验，最后推进整个受限编译器的一般正确性证明。不得把本轮有限样例通过替代该定理。

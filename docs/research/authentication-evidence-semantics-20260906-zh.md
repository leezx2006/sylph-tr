# 多事件认证证据 v1：实现前语义约定

旧 noninjective_agreement/injective_agreement 保持二元语义，其他事件数量拒绝。新类型 authentication_evidence 不从旧事件数组自动迁移。

新类型包含 evidence：schema_version=sylph-tr.authentication-evidence/1.0，mode=noninjective，trigger，bindings，alternatives。事件由唯一 id、action、arguments 构成。参数只支持 typed variable（kind/name/type）与固定 agent（kind/role）；复合项应先由实际模型声明的事件字段承载，不在性质中自行求值。

bindings.shared 必须精确列出 trigger 的消息变量；bindings.correlation 是其非空子集，每个 witness 必须直接携带这些变量，拒绝关联字段不一致的证据拼接。该相关字段是否真正标识会话仍依赖受信需求与审核，不由字段名字保证；若错误地选择跨会话复用的业务值，单靠本校验器不能保证会话隔离。v1 暂不支持没有关联字段的公共辅助证据。

每个 alternative 包含唯一 id、非空 witnesses、locals、constraints、order。locals 精确列出本分支 witness 引入的存在变量，不能遮蔽 shared。constraints 使用已绑定的同类型变量/agent 做 = 或 !=。order 显式引用本分支事件或 trigger 的 id，支持 <、=、!=；无隐式数组顺序。不相容的时间等式、不等式及严格顺序环拒绝。空分支、游离变量、重复 ID、未知字段/版本拒绝。上限为 8 个分支、每分支 8 个 witness、32 个约束/顺序项。

语义：对每个 trigger 的实际发生，存在至少一个分支，使该分支的所有 witness、参数绑定、比较和时间约束成立。外层全称量化 trigger 消息变量和时间；各分支独立存在量化局部消息变量和 witness 时间。分支 OR，分支内 AND。所有生成名称通过统一的新鲜名称分配器构造。

相同时间表示同一 trace step，并不自动证明同一条语义规则；不同时间表示不同 trace step。Tamarin 事件观察不能区分同一步两个完全相同的事实副本；不声称可按数组 ID 区分这些副本。需要这种实例身份时，必须来自真实事件字段。本轮不增加运行 ID、观测标记或协议消息。

新类型 v1 仅支持 compromise_exceptions=[]（在 evidence 中显式声明）；非空妥协政策、任意多事件注入性明确拒绝。原二元认证的受支持妥协例外与唯一性条件不改变。原注入条件是既有匹配键上的 Commit 唯一性，不升级为一般事件组的全局单射匹配，也不删除该条件以提高通过率。

独立 Property AST、DSL、Requirement Environment 使用同一 evidence 表示和编译核心；冻结文档保留完整 evidence、派生事件元数据和 Formula AST。主机入库时重新校验并重编译对照，不能仅相信自报公式。模型/性质改变使现有证明身份变化；历史记录不改写。

本约定是有界逻辑片段的规范，不是完整 Python→Tamarin refinement 证明。Tamarin 正反例和有限 trace 对照用于验证，不等价于一般编译正确性定理。

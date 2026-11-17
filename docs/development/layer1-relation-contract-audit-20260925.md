# 第一层关系端点合同核对与保守实现

本记录用于 F18 后续实现，不能当成语义验证。扫描当前测试夹具的 `proposal.json`、`draft.json` 和冻结首次输出时，`before` 出现 message→local_check 及 operation→operation；`depends_on` 出现 local_check→local_check、role→key、data→data、state→data、operation→operation；`verifies` 出现 role→data。夹具没有为 `same_as` 和 `conflicts_with` 提供足够端点样例。

因此不能凭 `depends_on` 的名字将其收窄成“事实→事实”，那会拒绝现有 role→key 和 data→data 历史记录。安全的当前合同应明确分层：`before` 只在事实之间建立顺序并检查环；`verifies` 保留现有弱端点约束，具体验证对象仍需来源审核；`depends_on` 和 `same_as` 仅要求端点存在、保留来源并标为待解释，不用于推导密钥持有或身份同一；`conflicts_with` 表示候选自行声明冲突，不能自行充当原文矛盾证明。

当前检查器采用 `sylph-tr.layer1-relations/1.0`，版本号写入一致性报告的 `relation_contract_version`。五种关系都要求两端引用已声明的对象或事实；缺失引用诊断定位到 `/relations/{index}/from_id` 或 `/relations/{index}/to_id`。`before` 限定事实→事实，并仅对事实建立顺序与环检查；`verifies` 保留角色／事实主体和数据、消息、密钥／事实对象的弱类型合同。`depends_on`、`same_as`、`conflicts_with` 允许现有对象与事实的混合端点，不从关系名称推断更窄类型。

`depends_on` 与 `same_as` 返回定位到关系本身的 `relation.requires_review`，并不证明持有、同一性或可执行依赖。`conflicts_with` 作为候选主动声明的冲突继续阻止结构通过，但诊断明确指出它不等于原文矛盾已获证实。没有来源证据或形式语义前，不对这些关系施加更强推断规则。`tests/unit/test_layer1_relation_contract.py` 覆盖五类关系的缺失端点、旧式混合端点、冲突归属及未知关系种类；更强的来源语义仍待独立审核。

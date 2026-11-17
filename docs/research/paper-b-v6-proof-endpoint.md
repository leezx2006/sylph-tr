# 论文 B V6：双证明评价端点

## 结论

V6 不再把“模型良构”或 `bounded_strict_completion` 作为论文的主成功指标。
主端点固定为：

```text
primary_endpoint_passed
  = executability_proved AND security_goal_proved
```

其中任何必需证明的 `falsified`、`timeout`、`tool_error`、`unknown`、跳过或
缺失都按失败计，并保留在实验分母中。旧的结构指标只用于解释失败发生在哪一层。

## 端到端链路

```text
冻结任务事件接口
  -> 后端参数语义表
  -> 后端 PropertyAST（含 SHA-256）
  -> 保留命名空间 SylphTRB_ 的 Tamarin lemmas
  -> 每条 lemma 独立运行真实 Tamarin
  -> verified / falsified / timeout / tool_error / unknown
  -> proof verdict + attack evidence
  -> executability_proved && security_goal_proved
```

模型只生成协议规则，不能生成、覆盖或弱化评价 lemma。候选若包含
`SylphTRB_` 命名空间会被拒绝。

## 冻结性质

- `SylphTRB_Executable`：存在一条轨迹覆盖任务声明的全部必需事件，且共享事件
  参数使用冻结的会话语义。
- `SylphTRB_Authentication`：每个 `Commit(actor, session)` 都对应一个严格更早的
  `Running(peer, session)`；这是非注入式会话对应关系。
- `SylphTRB_Secrecy`：`Secret(session)` 之后攻击者不能知道该值；若任务声明
  `Reveal/1`，显式 compromise 作为例外。
- `SylphTRB_ForwardSecrecy`：只有发生在 `Secret` 之前的 `Reveal/1` 才能构成例外；
  事后 compromise 不豁免泄露。

## 真实 Tamarin 校准

| 样本 | Executability | Security | 主端点 |
|---|---|---|---|
| 旧 V5 结构成功候选 | falsified (1 step) | authentication falsified (2 steps) | false |
| 有序认证正例 | verified (4 steps) | authentication verified (3 steps) | true |
| 不泄露保密正例 | verified (3 steps) | secrecy/FS verified (2/2 steps) | true |
| `Out(secret)` 泄露反例 | verified (3 steps) | secrecy/FS falsified (3/3 steps) | false |

这验证了端点能区分“不可执行”“可执行但不安全”和“可执行且安全”，而不只是
检查 Tamarin 文件能否解析。

## 科研边界

当前性质是从冻结的事件接口推导的事件级性质，不是完整自然语言语义 oracle。
尤其 `Commit/2` 与 `Running/2` 只能表达共享 session 的对应关系，不能表达完整的
peer/data agreement；`Reveal/1` 也不能把 compromise 精确绑定到某一 session。
因此 V6 可以支持严格的机器检查结论，但论文必须把 claim 限定为“冻结事件接口下的
executability 与安全性质”，不能声称已证明自然语言协议的全部预期语义。

## 实验版本

- 全量 720-cell manifest：`full-experiment-v6-security-proof.json`
- 5-task、30-cell 小验证集：`small-validation-v6-security-proof.json`
- V6 因端点和 provider 替换晚于 V4 预注册冻结，统计推断标记为 exploratory。

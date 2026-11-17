# Tamarin-in-the-loop

规范生成工作流固定执行真实、失败关闭的 Tamarin 候选选择与修复循环。
客户端不能选择另一套推理模式，也不能提交 RuleAST、PropertyAST 或 `.spthy`
来绕过 Typed DSL 编译链。

## 执行语义

1. 模型只生成 ProtocolIntent 与 Typed Protocol DSL。
2. 后端执行 schema、知识流、状态生命周期与安全目标硬约束。
3. 后端确定性编译 TamarinPlan、RuleAST、PropertyAST 和 `.spthy`。
4. 只有静态门通过的候选才能进入真实 Tamarin。
5. 失败被归一化为有限错误类型，并驱动结构化 Typed DSL patch。
6. 目标 lemma 初筛后必须执行完整回归；超时、未知和缺证据都不算成功。
7. 最终 `accepted` 还必须通过义务闭包、工件哈希绑定和 Paper A（如输入
   携带独立语义合约）重算。

## 规范 API

```json
POST /api/generation-workflows
{
  "natural_language": "Alice sends a fresh nonce to Bob.",
  "security_goals": ["An honest execution exists."],
  "max_rounds": 3,
  "timeout_seconds": 120,
  "model_call_budget": 12,
  "tamarin_call_budget": 12
}
```

终态应联合检查 `accepted`、`tamarin_verification`、`proof_state`、
`search_dag`、`verification_cache`、`attempt.certification`、
`artifact_hashes` 和 `terminal_reason`。模型文本、RAG 命中和搜索分数都不是
证明证据。

`POST /api/generation-workflows` 是唯一生产生成入口；接口合约由
`GET /api/generation-contract` 返回。

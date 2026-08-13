# Tamarin-in-the-loop

`reasoning_mode=vost_cot` 的同步 DeepSeek 入口现在执行真实的、失败关闭的
Tamarin 候选选择与修复循环，而不是只通过静态规则给候选打分。

## 执行语义

每一轮依次执行：

1. 生成 1–4 个 RuleAST + PropertyAST 候选；
2. 运行 Protocol IR、TamarinPlan 和 typed AST 静态硬校验；
3. 仅对静态门通过的候选运行真实 Tamarin；
4. 按静态结果、Tamarin 返回码、已验证 lemma 数和失败数进行机器排序；
5. 如果没有候选闭合，将失败阶段、lemma、状态、步数和诊断转换为结构化反馈；
6. 在剩余预算内生成 schema 2.0 typed AST 补丁并重新运行完整检查；
7. 只有静态门和 Tamarin 都通过才返回结果，否则接口失败关闭。

PropertyAST 一旦生成即冻结。修复轮只能使用 `replace_rule` 修改已有计划规则，
不能修改、插入或弱化 lemma、restriction，也不能插入额外规则。这防止模型通过
修改安全性质来获得表面上的 `verified`。

## 同步 API

```json
POST /api/generation-requests/{request_id}/deepseek-run
{
  "reasoning_mode": "vost_cot",
  "candidate_count": 3,
  "repair_rounds": 1,
  "verification_timeout_seconds": 60,
  "timeout_seconds": 120,
  "max_tokens": 12000
}
```

参数范围：

- `candidate_count`: 1–4，默认 3；
- `repair_rounds`: 0–3，默认 1；
- `verification_timeout_seconds`: 10–180，默认 `min(timeout_seconds, 60)`。

成功响应中的关键证据：

- `tamarin_verification.return_code == 0`；
- `tamarin_feedback` 为空；
- `proof_state.phase == "closed"`；
- `verification_rounds[*].candidates[*].tamarin_return_code`；
- `generation_pipeline.mode == "vost_cot_tamarin_in_loop"`；
- `generation_pipeline.tamarin_in_loop.verifier_calls`。

`verification_rounds` 保存每轮的候选哈希、静态结果、Tamarin 返回码、反馈代码和
机器分数，但不把模型的自由文本推理当作证明证据。

## 与异步工作流的关系

`POST /api/generation-workflows` 仍适合需要义务闭包证书、持久化 AND-OR DAG、
目标 lemma 初筛和完整回归的长任务。同步 `deepseek-run + vost_cot` 适合一次请求
内获得已通过真实 Tamarin 的候选。二者共用同一 Tamarin 执行器、候选评分和成功
证书缓存策略。


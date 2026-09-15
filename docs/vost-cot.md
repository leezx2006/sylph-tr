# VOST V2–V4：验证器引导的义务搜索

主生成工作流默认使用 `reasoning_mode=vost_cot`。VOST 不保存自由文本思维链；它只保存可审计的协议 IR、证明状态、结构化补丁、检索证据和 Tamarin 结果。

## 当前实现

### V2：持久化 AND-OR DAG

- AND 节点表示必须同时关闭的证明状态，节点包含源码哈希、Protocol IR 哈希、阶段、开放义务、逐 stage/lemma/闭包义务状态和机器评分。
- OR 边表示候选修复，包含目标义务、补丁签名、补丁族和验证结果。
- 状态键为 `(protocol_ir_sha256, source_sha256, sorted(open_obligations))`；相同状态自动合并，避免重复搜索。
- DAG 持久化在 `artifacts/vost/vost_search.sqlite3`，服务重启后仍可审计。
- 验证缓存以 `(source_sha256, verifier_key)` 为键。当前只复用成功证书；失败和超时会重新运行，避免把资源波动误当成稳定结论。
- 修复轮先只证明当前开放的目标 lemma；目标检查通过后才运行全部 lemma 回归。目标检查失败时跳过昂贵的全量回归。

响应中的关键字段：

- `proof_state.obligation_status`：逐义务状态；
- `search_dag.nodes` / `search_dag.edges`：持久化 AND-OR 图；
- `search_dag.transposition_merges`：状态合并次数；
- `verification_cache.hits` / `misses`：当前工作流缓存统计；
- `search_frontier`：仍可回溯的候选分支。

### V3：typed AST 修复

初始轮仍允许生成完整理论；进入修复轮后，后端只接受 `schema_version=2.0` 的 AST 补丁。模型不能在 `changes[].content` 中提交源码。

```json
{
  "typed_patch": {
    "schema_version": "2.0",
    "target_obligation": "O_live_theta",
    "base_source_sha256": "父源码 SHA-256",
    "changes": [
      {
        "operation": "replace_lemma",
        "target_name": "executable",
        "unit_ast": {
          "kind": "lemma",
          "name": "executable",
          "trace_quantifier": "exists-trace",
          "formula": {
            "kind": "quantifier",
            "quantifier": "exists",
            "variables": [
              {"name": "n", "sort": "message"},
              {"name": "i", "sort": "time"}
            ],
            "body": {
              "kind": "action",
              "fact": {"name": "Sent", "arguments": ["n"]},
              "timepoint": "#i"
            }
          }
        }
      }
    ],
    "expected_effects": ["恢复可执行 witness"]
  }
}
```

后端负责验证标识符、fact 结构、量词、逻辑运算和时间点，然后确定性渲染 Tamarin。支持 `rule`、`lemma`、`source_lemma` 和 `restriction` 的插入/替换；每条边最多四个局部修改。1.0 文本补丁仅作为底层兼容接口保留，VOST 修复提示和后端路径强制使用 2.0。

### V4：失败—修复轨迹库

每次真实修复都会记录：

```text
父证明状态 + failure codes + typed AST patch
→ 子证明状态 + 逐义务变化 + 回归数 + Tamarin 结果
```

轨迹分为：

- `improved`：关闭了新义务且没有回归；
- `no_progress`：没有关闭新义务；
- `regressed`：破坏了此前已关闭的义务。

下一轮 `_workflow_retriever` 会根据当前 obligation 和 failure code 检索这些轨迹，并把结果作为 `context_type=repair_trajectory` 的独立通道注入生成上下文。正向轨迹优先；失败和回归轨迹明确标为反例，不能当作正确模板复制。

## 执行顺序

1. 验证 RequirementAnalysis、Protocol IR 和 TamarinPlan。
2. 根据当前 proof state 检索属性模板、可信模型、代码片段和修复轨迹。
3. 首轮生成最多三个独立完整模型；修复轮生成三种不同 AST 策略：最小诊断修复、检索类比修复、结构替代。
4. 运行静态硬门；不通过者不消耗 Tamarin。
5. 对幸存者调用真实 verifier：修复轮执行“目标 lemma → 全量回归”，并提取逐 stage 和逐 lemma 状态。
6. 写入 DAG、验证缓存和轨迹库，按机器评分选择分支并保留 frontier。
7. 审计完整 `C_sys` 义务闭包；只有可信证据全部关闭时才返回 `accepted=true`。

## API

```json
POST /api/generation-workflows
{
  "natural_language": "...",
  "threat_model": "Dolev-Yao",
  "security_goals": ["..."],
  "reasoning_mode": "vost_cot",
  "max_rounds": 3,
  "timeout_seconds": 180
}
```

HTTP `202` 只表示任务已受理。应轮询到终态，并同时检查 `accepted`、`verification`、`proof_state`、`search_dag`、`attempt.certification` 和 `terminal_reason`。

## 验证边界

- 静态门通过不等于 Tamarin 证明通过。
- AST 合法不等于协议语义正确；Protocol IR 和闭包审计仍是语义锚点。
- 轨迹检索只决定候选优先级，不构成证明证据。
- `proof_state.phase=closed` 仍须结合最终 `accepted=true` 和闭包证书判断。
- 当前代码已证明链路连通和确定性行为，但准确率提升仍须通过真实 DeepSeek + 真实 Tamarin 的配对 benchmark 实验确认。

## 测试

```powershell
.\.venv-vector\Scripts\python.exe -m unittest discover -s tests -v
cd apps\benchmark-web
npm test
```

`tests/test_vost.py` 覆盖 AST 渲染、哈希绑定、DAG 状态合并、成功证书缓存和轨迹检索；`tests/test_obligation_workflow.py` 覆盖这些组件与 LangGraph、静态门、verifier 和闭包审计的端到端连接。

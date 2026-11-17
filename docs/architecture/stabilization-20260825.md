# Sylph-TR 稳定化收尾报告（2026-08-25）

## 结论

本轮已经把当前开发工作区收敛为一条可执行、可测试、可哈希验证的主链：

```text
外部需求与候选盲契约
        |
Paper B 统一 generation-workflow
        |
原生 .spthy + source-bound Tamarin evidence
        |
Paper A NativeFragment-v1 独立认证
        |
仅 PASS 可进入最终接受
```

旧的 generation-agent、generation-request、并行 VOST 私有入口、adapter/training
运行路径不再属于正式在线接口。研究 mutation 和兼容实现保留在显式 research/legacy
边界内，不具有生产接受权限。

本状态是一个通过回归且哈希闭合的**开发快照**，不是干净 Git 提交，也不是已经完成的
ICSE 确认性主实验。

## 本轮修复

1. 将 API、测试和实验脚本统一到 `/api/generation-workflows`，删除对旧
   generation-agent/generation-request 接口和 `reasoning_mode` 的测试依赖。
2. 将 VOST 测试改为验证唯一的有界候选搜索策略，不再调用已删除的私有并行实现。
3. 修复 `tools/generation/evaluate_current_small.py` 在保存原始工作流时引用不存在
   `generated` 变量的问题；当前保存键为 `workflow`。
4. 从测试分组清单移除已经删除的旧 RAG ablation 测试，使所有现存
   `tests/test_*.py` 恰好归属一个测试组。
5. 重建运行时 release manifest，移除已删除模块、纳入新 workflow contract，并回放
   全部文件哈希和运行时闭包。

## 当前验证证据

| 边界 | 结果 | 说明 |
|---|---:|---|
| 测试分组完整性 | PASS | 每个现存 Python 测试模块恰好分配一次 |
| Core | 287/287 PASS | 含 Paper A、NativeFragment、factorial、边界与工作流投影 |
| API | 65/65 PASS | 含旧路由 404、候选盲隔离、Paper A fail-closed 接入 |
| Search | 118/118 PASS | 有界搜索、修复模板、冻结性质和实验 runner |
| Vector/RAG | 48/48 PASS | 使用显式固定模型缓存 `knowledge_base/vector_store/model_cache` |
| 真实 Tamarin bridge | 1/1 PASS | 本地 VM 中真实 prover transcript 进入 Paper A gate |
| Web console | build PASS；4/4 PASS | 生产构建及真实渲染/API 合约测试 |
| Web lint | PASS | ESLint 无错误 |
| Lean 4 | PASS | `lake build` 完成 18 jobs；audit 文件含 88 项公理依赖检查 |
| Python 静态装载 | PASS | `compileall` 无错误 |
| 补丁格式 | PASS | `git diff --check` 无错误 |

上述 Python 分层回归共 518 项；另有 1 项真实 Tamarin bridge 测试。Lean 输出中出现的
`propext`、`Quot.sound` 和 `Classical.choice` 是被逐项公开的 Lean 基础依赖，不能描述为
“全部定理无公理”。

## 发布身份

```text
build_id:               sylph-caf1cb2b26e54744
git_commit:             ee995ffc586b4285ce21f389110e5274317d7ff2
source_tree_sha256:     caf1cb2b26e547444259078d3e64bcc18ff7e372e57282d9c4df0eadb13fd8e3
release_manifest_sha256:736ac47bac10cf36da1f29da4dcd5a07e5d30a316da74c94d1158c4fa241b51a
runtime_file_count:     146
manifest_verified:      true
dirty_source:           true
```

`manifest_verified=true` 表示清单与当前 146 个运行时文件闭合；`dirty_source=true` 表示
这些改动尚未形成干净、可引用的 Git 提交。二者不能混为一谈。

## 明确保留的限制

1. 标准 `real-tamarin` 测试组首次运行时有 2 项因环境未配置而跳过；随后显式启用本地
   VM 后，真实 Tamarin-to-firewall bridge 1 项通过。直接本机
   `TAMARIN_PROVER` 集成仍未执行，不能计为通过。
2. NativeFragment-v1 只对声明支持的 Tamarin 片段给出契约相对的有界认证；任意
   自定义等式、完整 `.spthy` 语义和自然语言需求完备性仍在可信边界之外。
3. 当前工作区包含大量相关但尚未提交的重构和研究 artifact。本轮没有删除、重置或
   覆盖用户已有改动。
4. 160 需求、四模型、双人候选盲标注的确认性实验尚未执行。当前结果支持工程机制和
   development evidence，不支持自然漂移 prevalence 或跨模型主效应结论。

## 可重复命令

```powershell
python tools/testing/run_test_group.py check
python tools/testing/run_test_group.py core
python tools/testing/run_test_group.py api
python tools/testing/run_test_group.py search

$env:SYLPH_TR_VECTOR_MODEL_CACHE='D:\sylph-tr\knowledge_base\vector_store\model_cache'
python tools/testing/run_test_group.py vector

$env:RUN_REAL_TAMARIN_BRIDGE='1'
python -m unittest -v tests.test_real_verified_tamarin_bridge

Set-Location D:\sylph-tr\formal\semantic_adequacy
& 'D:\Lean4\lean\bin\lake.exe' build

Set-Location D:\sylph-tr\apps\benchmark-web
pnpm test
pnpm lint
```

## 下一发布门槛

稳定化之后的正确顺序是：先形成干净的审阅提交并重新生成 release manifest；再运行
直接本机/固定 VM 的完整真实 Tamarin 集成；最后才冻结 development 数据并开启双人
标注和确认性主实验。不得把本报告中的回归数量当作论文主实验样本量。

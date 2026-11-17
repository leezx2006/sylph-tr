# 固定协议建模入口与复审证据保存

日期：2026-09-04。阶段状态：实验性实现和开发回归，完整目标未完成。

后续审计警示：本页 fm2 开发模型及复审副本的 Eq 解密校验缺少 Equality restriction。
固定输入、复审留痕等入口测试仍保留其原含义；但这些旧模型不能作为解密校验已生效的证据。
参见[修复后的真实对照](signature-crypto-compilation-check-20260904-zh.md)与[历史文件审计](signature-mac-comparison-check-20260904-zh.md)。

## 1. 本阶段实际能力

已有协议现在可以提交原文、来源合同、完整 Requirement Environment 和固定 Semantic Action Plan，
通过原有 canonical elaborator → DSL/IR → Rule Seal → Tamarin 管线分析。
该入口不调用 LLM、RAG 或自动修复器，不为了证明成功改写原协议。

这是“验证一个明确提供的协议解释”的入口，不是已经完成自然语言到模型的自动保真翻译。
全根义务锁定环境和动作输入，但不能自动证明它们忠实覆盖原文；独立审阅仍必需。
结构覆盖不等于自然语言 refinement，文件哈希也不是专家认证。

固定模式准入要求：

- task_mode=model_existing；来源原文摘要及引用片段匹配。
- 合同包含 requirement_environment 和 semantic_action_plan 的整根义务，实际内容逐一一致。
- holes、歧义和未支持需求为空；不能同时启用生成、算子搜索或 RAG。
- 输入深拷贝，持久化、恢复和重试均保留固定模式。
- 进一步的 DSL/IR 义务仍由同一合同 checker 验证。

## 2. 结果含义

| 字段 | 本阶段含义 | 不代表什么 |
|---|---|---|
| analysis_complete | 非空声明目标均得到唯一、匹配类型/量词且退出码为 0 的 verified/falsified 结果，Seal 和完整静态检查通过 | 不代表安全，也不代表原文保真 |
| attack_found | 已解析的 all-traces 目标被 falsified | exists-trace 不成立不自动算攻击；不是“根因证明” |
| semantic_fidelity_passed | 独立可信评估者提供候选绑定签名，并通过既有校验 | 模型自报覆盖率无此权限 |
| security_goal_proved | 全部要求的安全目标证明通过 | 攻击、timeout、unknown、tool_error 均不能替代 |
| accepted | 三项端点满足且认证阻断条件清除 | 实验性加密构造不会因为测试通过就获认证 |

允许评估者审阅已经发现攻击的固定模型；即使确认保真，security_goal_proved 仍为 false，accepted 仍为 false。
有效评估者签名的正反流程仅以测试密钥进行单元回归，本阶段未声称完成任何独立专家审阅。
新加密类型仍带有 typed_asymmetric_encryption.concrete_refinement_unproved 阻断项。

## 3. 复审与恢复的两项修复

复审以前固定使用 workflow_id 作为评估目录，第二次复审会重用上一轮的模型和日志路径。
测试先复现两个模式都出现重复 run_id，再改为每次分配新的评估 ID，并排他创建目录。

每次复审保存：

- parent-workflow-result.json：复审前完整结果。
- submitted-evidence.json：此次实际提交的审核证据。
- review-lineage.json：工作流、父运行、本次运行及父结果/提交证据摘要。
- 同一 canonical pipeline 输出的模型、规则检查、证明输出和 result.json。

返回结果和公开 API 提供 evaluation_run_id 与 fidelity_review_lineage。
父结果摘要针对保存的完整父对象计算，不冒充上一次 pipeline 文件的摘要。
重复复审只更新工作流“当前结果”指针，旧评估目录保持不变。

重启以前从 public_dict 的展示摘要拼回结果，会遗漏原始 run_id、schema 和部分证据字段。
现在工作流文件另存带摘要的完整结果，恢复时检查摘要并原样恢复；坏快照被拒绝并记录诊断。
旧版只有展示摘要的快照仍能读取，但缺失的运行身份不编造补齐。
这是意外损坏检测与可追溯存储，不是针对可同时重写内容及摘要的磁盘攻击者的认证存储。
并发复审的完整调度/取消语义、历史证据的外部防篡改存储仍需后续审计。

## 4. 真实 Tamarin 回归

本轮新输出根目录：[fm2-vdsd50zz](../../artifacts/fm2-vdsd50zz/)。
使用受控开发夹具，不调用模型；只替换后台调度与能力就绪检查，实际编译、规则检查和 Tamarin 进程未替换。
这不验证生产 HTTP 服务就绪，也不是新协议生成实验。

| 固定模型 | 工作流 | Seal | 可执行性 | 保密性 | 保真 / accepted |
|---|---|---:|---|---|---|
| 只输出密文 | 869be27a7af045c68556ade4 | 3/3 | verified，6 steps | verified，4 steps | false / false |
| 额外输出明文秘密 | 789055dd1fd041e6bd1fd5ae | 3/3 | verified，7 steps | falsified，4 steps | false / false |

两个模型均完整静态检查通过，所有目标结果退出码 0、输出未截断。
规则 Seal 外层 60 秒，静态检查 60 秒，单引理 180 秒；未更改冻结盲测预算。
正确例只证明本夹具保密性，不代表所有签名/加密组合安全。

- [正确模型结果](../../artifacts/fm2-vdsd50zz/artifacts/semantic-action-workflows/869be27a7af045c68556ade4-frozen-model/result.json)
- [泄漏模型结果](../../artifacts/fm2-vdsd50zz/artifacts/semantic-action-workflows/789055dd1fd041e6bd1fd5ae-frozen-model/result.json)
- [第一次复审](../../artifacts/fm2-vdsd50zz/artifacts/semantic-action-workflows/789055dd1fd041e6bd1fd5ae-fr-7973b8ee9c44/review-lineage.json)
- [第二次复审](../../artifacts/fm2-vdsd50zz/artifacts/semantic-action-workflows/789055dd1fd041e6bd1fd5ae-fr-b96af0939eb2/review-lineage.json)

漏洞模型连续两次复审均重新得到 1 verified + 1 falsified；审核输入故意无效，因此没有保真签发。
执行器逐文件比较复审前后字节，确认所有旧评估文件保持不变；关闭并重新建立 runtime 后，最后完整结果逐字段相等。
本轮四次评估共 8 个引理结果：5 verified、3 falsified；它们仍只有两个开发模型，不能算八个独立样本。
模型调用数与模型 token 数均为 0。

模型 SHA256：

- 只输出密文：bf37dff40366363a4ccfcf8f80184116e8ef543ba1ce3d48fd9812b01b8831b9。
- 额外明文泄漏：e2038fca4804757fcd2a22c3a78fe5e2bca1db2aec58554160b7ee8fc6fad24d。

## 5. 测试及 Web 边界

本轮完整选择集：332 passed，2 subtests passed；JUnit 记为 334 个 testcase，0 failure/error/skipped。
[JUnit 原件](../../artifacts/signature-document-refactor-20260904/frozen-model-lineage-regression.xml)。
新增固定模型测试 13 项；本次继续增加 5 项复审/恢复回归。
完整恢复测试先失败，修复后通过；哈希检查另做删除检查分支的 mutation 回归，确实捕获坏快照被当作成功恢复的问题。
测试中的 fake-tamarin 只用于软件行为，不计入上述真实证明结果。

Web：3 项请求准备测试、4 项既有渲染/代理检查通过；pnpm build 与 TypeScript 检查通过。
其中一项既有检查是源码约定检查，不冒充端到端 UI 测试。
vinext 仍报告静态路由分类 Unknown 提示，构建退出码为 0。

真实浏览器操作核实：选择“已有协议：验证固定模型，不自动改写”后，原文只读、生成提供方禁用、无文件不能提交。
模式切换曾将受控文本 input 复用为 file input，浏览器回归捕获 React 警告；给不同分支独立 key 后，同一回归不再产生该警告。
开发服务器热更新后另记录 multiple renderers/context provider 警告，尚未单独归因；不能声称整个开发控制台无警告。
本轮临时前端的健康请求为 502，页面显示后端不可达：因此未验证文件上传→HTTP 作业→证明结果的完整 UI 闭环。
没有修改代理凭据、关闭认证或用假后端冒充生产就绪；临时页面和临时前端服务测试后关闭。

## 6. 实际文件与文献依据

- src/sylph_tr/generation/protocol_document_contract.py：全根固定模型准入，复用来源合同检查。
- src/sylph_tr/benchmark/server.py：固定模型分支、复审资格、独立评估目录、父链证据、完整快照与恢复。
- src/sylph_tr/benchmark/semantic_action_pipeline.py：声明目标清单、完成/攻击/未决结果分类；原认证阻断保持。
- apps/benchmark-web/app/BenchmarkConsole.tsx、app/types.ts：固定模型导入、模式恢复、结果显示与模式切换控件。
- apps/benchmark-web/app/lib/frozenDocumentModel.ts：严格导入形状和禁用搜索的请求准备。
- apps/benchmark-web/package.json、tests/frozen-document-model.test.mjs：前端测试入口及请求边界回归。
- tests/test_frozen_document_model_workflow.py、tests/test_document_contract_runtime.py：模型不被重设计、异常分类、来源绑定和复审保存。

依据 [技术路线](signature-sketch-optimization-20260904/TECHNICAL-ROADMAP-zh.md) 的模型/设计分离与证据持久化，
及 [验收计划](signature-sketch-optimization-20260904/ACCEPTANCE-PLAN-zh.md) 的两种评价端点。
AnBx/CSF 2009 用于区分结构约束与生成实现的方法启发；Davis 用于保留密码层次、不能自动套修复的警示。
本阶段没有将这些文献的安全定理转移到本项目，也没有引入 SAPIC+/Tamgram 第二后端。

## 7. 复现

项目根目录，使用现有 Python 环境：

```powershell
python -m pytest tests/test_frozen_document_model_workflow.py tests/test_document_contract_runtime.py tests/test_protocol_document_contract.py tests/test_canonical_tamarin_resolution.py tests/test_signature_source_admission.py tests/test_semantic_action_server_adapter.py tests/test_signature_goal_llm_adapter.py tests/test_semantic_v3_server_adapter.py tests/test_proof_summary_uniqueness.py tests/test_semantic_action_pipeline.py tests/test_semantic_asymmetric_encryption.py tests/test_requirement_semantic_plan.py tests/test_semantic_action_plan.py tests/test_benchmark_server.py -q --tb=short
```

前端目录 apps/benchmark-web：pnpm test；pnpm exec tsc --noEmit。

真实模型回归，每次创建新目录，不覆盖本轮产物：

```powershell
$env:PYTHONPATH='src;tests'
$env:PYTHONIOENCODING='utf-8'
@'
from pathlib import Path
from tempfile import mkdtemp
from test_semantic_action_server_adapter import _runtime
from test_frozen_document_model_workflow import frozen_payload, start, execute
root = Path.cwd()
out = Path(mkdtemp(prefix='fm2-', dir=root/'artifacts'))
runtime = _runtime(out)
runtime.tamarin = str(root/'tools/environment/tamarin-wsl.cmd')
try:
 for leak in (False, True):
  payload = frozen_payload(leak)
  payload.update(rule_seal_timeout_seconds=60, static_timeout_seconds=60, proof_timeout_seconds=180)
  done = execute(runtime, start(runtime, payload))
  print(out, done.workflow_id, done.state, done.result['proof_outcome_counts'])
  assert done.result['analysis_complete'] is True
  assert done.result['attack_found'] is leak
  assert done.result['security_goal_proved'] is (not leak)
  assert done.result['accepted'] is False
  assert done.result['model_usage_summary']['call_count'] == 0
finally:
 runtime.close()
'@ | python -
```

## 8. 版本与证据边界

Git HEAD：40542017b67da64916caa342f77213570c0f45e4；工作区原已包含大量未提交内容，本轮未提交、清理或覆盖无关工作。
git diff --check 通过。Python 3.12.3；Tamarin 1.12.0 / Maude 3.2.1 再次现场核对。
Tamarin 自报 Git 82780bbaf3328a45f624ddb41e51bf75425f851c，带 uncommitted changes，不能称为原始官方二进制。

| 文件 | SHA256 |
|---|---|
| /usr/local/bin/tamarin-prover | 9d3fcbaa65aeea244cff5b8074338d129427161cc8b02e5aee72d30ee072acc9 |
| /usr/local/bin/maude | 9eded3b48756c9a38c130fdf9616d193a4e28e1f118e066f32908353adef7698 |
| src/sylph_tr/benchmark/server.py | 50ff387ce57750cd09a6f40a0b08afed12783a91c49a0d45e34771e93bb1743b |
| src/sylph_tr/benchmark/semantic_action_pipeline.py | bb10b237028f97a3bf43d78a4f79093f023d78278ebfb5e1117851bd4485aa39 |
| src/sylph_tr/generation/protocol_document_contract.py | eb9179974e37092c993a5aad5a29c99457ac7239ff181dfaf8fd82317d193139 |
| src/sylph_tr/generation/semantic_action_plan.py | 1c87784cffe7f9e81b1be9c6c4fd49ef6918a88cd785f864e7fa4505b0ed0ed2 |
| src/sylph_tr/generation/requirement_semantic_plan.py | e6b7e8d65ac574c501c3dadf5bb62750b0b1762151b57d33a3f6c01b32f56037 |
| apps/benchmark-web/app/BenchmarkConsole.tsx | e5e341416a1ae9e9b0004a5f0713d59e0d20e697f8362d7eee5a8f8906219743 |

## 9. 未完成项和下一步

1. 原文完整合同提取、逐义务独立审阅及规则映射仍未完成；本入口依赖显式提供的解释。
2. 完整 Sigfox 的歧义分支、密钥别名、内部字段访问、fresh/state 忠实编译仍需开发回归；未把小夹具称为 Sigfox。
3. 本轮没有新增 Lean 证明，也没有运行 Lean。有限加密语言的具体类型/知识可靠性、项事件对应、轨迹模拟与 Python 实现关系仍待证明，认证阻断不解除。
4. 显式 holes 的组合搜索、反例局部修复与 lineage 隔离检索尚未按完整合同贯通；固定模式禁止它们只是任务边界，不是最终设计功能的替代品。
5. 前端与实际后端的完整可操作闭环仍待验证；此次构建、表单检查和 runtime 真证明不能合并冒称浏览器端到端通过。
6. 对陌生协议的生成成功率提升：尚未验证。没有新的付费 LLM 实验，未读取 blind-oracle.json，未改动冻结实验或自动发布到 catalog。

下一阶段继续补全原文协议试点和有限语义证明，而不是把固定模型上传视为完成整个自主生成目标。

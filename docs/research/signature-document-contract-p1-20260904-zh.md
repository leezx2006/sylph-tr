# P1：来源绑定的需求合同检查接入记录

日期：2026-09-04。状态：P1 部分实现，完整重构目标尚未完成。

本阶段延续 [完整实施记录](signature-document-refactor-status-20260904-zh.md)；
不是将最终目标缩减为 JSON 字段匹配，也不宣布加密协议生成已完成。

## 已实现

1. `generation/protocol_document_contract.py` 提供闭合的来源合同校验和独立产物比较。
   合同绑定精确原文摘要、来源 ID/版本、逐条原文字符范围和引用文字；不静默删除未知字段。
2. 合同分开保存固定义务、有限可选位置、歧义、未支持要求和来源/建模假设。
   义务按角色身份、密钥信任、消息流、密码结构、签名覆盖、transcript、新鲜性、状态、安全目标、妥协条件分类。
3. 每条固定义务指向 Requirement Environment、Semantic Action Plan、Protocol DSL 或 Typed IR 的明确位置，比较实际结构。
   相同标签、声明 passed=true、字段顺序变化或布尔值 true 与整数 1 不能替代结构匹配。
4. 未找到目标、结构不符、未解决歧义和未支持要求均不通过。hole 不能覆盖固定位置；model_existing 不接受设计 hole。
5. 现有 `run_semantic_action_pipeline` 在 Tamarin 之前增加合同检查，输出逐条检查记录。
6. 现有 runtime 接收并深拷贝 `document_contract`，验证任务模式和协议 ID，保存、恢复和重试时保留合同。
   首次验证、每个经共同 evaluate 入口的候选、保真复审均传递原合同与原文。
   同时修正普通动作任务重试丢失 executable_operator_mode/text_rag_enabled/synthesis_constraints 的问题。
7. 保真签名额外绑定 document_contract_sha256 和 source_sha256；旧签名不含这些绑定时不能授权新合同。
   给定合同的候选签名辅助函数也会重新检查合同与候选一致。

这些检查**不自动建立原文覆盖完整性**。source span 只证明引用了该段文字，不证明理解正确。
类别也只是审阅组织方式，不是一个已证明的密码语义解释器。
未被义务覆盖的位置明确标为 unreviewed_not_authorized_for_modification，不能当作任意修复许可。

## 验证

先写失败测试，再实现：新模块与 pipeline 参数缺失产生 26 项失败；runtime 忽略合同、丢失绑定等产生另 5 项失败。
实现后新增 31 项通过。与上阶段 109 项合并，本轮新运行：140 passed，0 failed、0 errors、0 skipped。

- [JUnit 结果](../../artifacts/signature-document-refactor-20260904/p1-regression.xml)。
- `tests/test_protocol_document_contract.py`：26 项。
- `tests/test_document_contract_runtime.py`：5 项。
- 其余回归覆盖旧签名入口、运行/复审/重试、semantic-v3 适配、证据签名和证明结果解析。
- py_compile 和本批修改文件的 git diff --check 通过。

项目根目录复现：

```powershell
python -m pytest tests/test_document_contract_runtime.py tests/test_protocol_document_contract.py tests/test_canonical_tamarin_resolution.py tests/test_signature_source_admission.py tests/test_semantic_action_server_adapter.py tests/test_signature_goal_llm_adapter.py tests/test_semantic_v3_server_adapter.py tests/test_proof_summary_uniqueness.py tests/test_semantic_action_pipeline.py -q --tb=short --junitxml=artifacts/signature-document-refactor-20260904/p1-regression.xml
```

### 真实虚拟机检查

使用旧 `model_fixture()` 固定签名候选，附带一条演示性的角色义务，从 runtime 主链运行。
来源为 `Badge signs a challenge. Reader verifies the signature before accepting.`。
这条合同仅用于测试集成，不覆盖原文全部内容，未被独立专家认证。LLM 使用固定测试夹具，没有真实模型调用。

成功运行 workflow：`cd81adc3c27f4c41b18c8113`。
[实际结果](../../artifacts/p1-db7l1q1h/artifacts/semantic-action-workflows/cd81adc3c27f4c41b18c8113-evaluation-001/result.json)。

- 合同角色约束匹配；source_coverage=requires_independent_review。
- 4 条规则 Seal；完整良构检查通过。
- HostDerivedExecutability 与 HostInjectiveAgreement 均 verified，退出码 0。
- semantic_fidelity_passed=false，accepted=false，状态 awaiting_fidelity。
- 使用本地 Tamarin 1.12.0 / Maude 3.2.1；外层门限 180 秒，内部 derivation 门限 120 秒。

此前一次尝试 workflow `06fe754488194f548328180a` 因 Windows 261 字符规则文件路径写入失败而终止：
[失败记录](../../artifacts/signature-document-refactor-20260904/p1-real-document-64wcc11i/artifacts/generation-workflows/06fe754488194f548328180a/workflow.json)。
新尝试只缩短输出根目录，没有改变模型、合同、预算或验证器；两次记录均保留。
长路径处理尚未修复，不能把成功的新尝试归属于失败运行。

真实运行可在项目根目录用以下代码重放，每次自动创建独立目录：

```powershell
$env:PYTHONPATH = 'src;tests'
$env:TAMARIN_PROVER = (Resolve-Path 'tools/environment/tamarin-wsl.cmd').Path
python -c "import tempfile; from pathlib import Path; from unittest.mock import patch; from sylph_tr.hashing import text_sha256; from test_canonical_tamarin_resolution import _runtime,_execute; from test_signature_goal_llm_adapter import model_fixture; from test_protocol_document_contract import document_contract; root=Path(tempfile.mkdtemp(prefix='p1-',dir='artifacts')).resolve(); runtime=_runtime(root); runtime.tamarin=None; goal,_,_=model_fixture(); source='Badge signs a challenge. Reader verifies the signature before accepting.'; doc=document_contract(); doc['protocol_id']=goal['protocol_id']; doc['source']['sha256']=text_sha256(source); doc['obligations'][0]['source_spans'][0]['quote']='Badge'; doc['obligations'][0]['expected']='Badge'
try:
 with patch.object(runtime,'_codex_app_readiness',return_value={'ready':True}),patch.object(runtime._task_executor,'submit'):
  job=runtime.start_semantic_action_workflow({'natural_language':source,'signature_goal':goal,'document_contract':doc,'task_mode':'synthesize_new','executable_operator_mode':False,'text_rag_enabled':False})
 finished=_execute(runtime,job); r=finished.result; print(root,job.workflow_id,finished.state); assert finished.state=='awaiting_fidelity'; assert r['document_contract_check']['constraints_satisfied'] is True; assert r['executability_proved'] is True and r['security_goal_proved'] is True; assert r['accepted'] is False
finally:
 runtime.close()"
```

## 文献影响与边界

- AnBx / 多方会话综合：借鉴来源结构、生成产物与独立检查相分离，不直接继承论文安全定理。
- Davis：嵌套的签名/加密结构必须保留；本轮用结构负例区分两种顺序，没有据此声称具体组合安全。
- SAPIC+ / Tamgram / DY*：本批不迁移后端，也不将其编译结论作为本项目证明。

没有本轮 Lean 新定理，也没有 Python→Lean refinement 完成证据。

## 仍需实现，不能隐去

1. P1 自然语言抽取的完整结构合同、独立审阅界面、歧义分支以及人工审批工作流；当前只建立了可携带和检查义务的合同层。
2. 完整骨架冻结和未声明位置的实际编辑限制。有限 allowed_values 不是最终组合搜索实现。
3. model_existing 尚未开放旧设计搜索，仍由 P0 拒绝；不能因为能检查合同就允许自动重新设计已有协议。
4. P2 的加解密密钥、Ciphertext、项 DAG、操作、类型/知识检查及 lowering 仍未实现。
5. Sigfox 完整语义分支的生成、真实攻击与安全目标证明仍未完成。
6. 统一更完整的状态向量、Web 展示、检索 lineage 隔离、修复权限和语义保持回归仍需推进。
7. Windows 长路径问题需安全的短文件名/工作目录策略和回归；本轮只诊断并用独立短目录完成验证。
8. 生成能力提升尚未验证；140 个测试是软件回归，不是 140 个生成任务。

## 代码快照

沿用脏工作区，HEAD 为 `40542017b67da64916caa342f77213570c0f45e4`，没有提交或清理无关修改。
本阶段末 SHA256：

- protocol_document_contract.py：`bc8ab38bd70b90964d9a34be658d03f976e54ba9f025435ea7824d5cf3bbdaa0`
- semantic_action_pipeline.py：`42fdc9ee499013a5387bde513a3ac632dc3fb675ff189dfc3d9d0ae63af51f36`
- server.py：`e6a39a4d3533e33112fd69999881a4aefe542b7a35f86dbd6ff7689b51badc08`

完整目标保持进行中。下一批继续 P1 审阅与完整结构接口，并贯通 P2 密码项；不能只累积合同文档而停止实现。

# 精确签名密钥身份与具体项／知识证明

日期：2026-09-04。完整目标仍在进行；这是 P2/P3 的阶段证据，不是最终验收。
承接[固定模型工作流](signature-frozen-model-workflow-20260904-zh.md)。
本记录同时补齐上一阶段未落盘的密钥修复报告，并记录本轮新增知识证明及重新运行的验证。

## 1. 实际修复与边界

之前的签名类型只绑定 signer，lowering 又按 owner 查找私钥。
一个角色拥有多把签名私钥时，映射可能落到最后插入的密钥，而非需求指定的那一把。
上层还把同一角色多次签名整体拒绝，无法表达明确的复用或独立密钥要求。

- `generation/semantic_action_plan.py`：Signature / VerificationKey 可绑定精确私钥声明 ID；
  verification_public 的 paired_with 必须指向同 owner 的 signing_private。
  省略配对只兼容唯一候选；多候选不根据插入顺序猜测。
  签名、验签、公钥派生和 advertised public key 检查相同密钥身份。
- `generation/requirement_semantic_plan.py`：authentication 的显式 key_pair_id 决定复用还是分离。
  相同 ID 复用；不同 ID 分离；冲突 owner/trust_source 拒绝。
  同角色多次签名未全部明确配对时仍报歧义，不能悄悄增加或合并密钥。
- `benchmark/semantic_action_pipeline.py`：增加 typed_signature_key_identity 实验标记，
  所有 certification_blockers 非空时拒绝认证。签名保真测试替身和目标证明都通过，也不能绕过未证 refinement。
- `tests/test_semantic_signature_key_identity.py`：17 项针对密钥、歧义、复用、类型和认证门槛的测试。
- `formal/experimental/`：新构造的具体项与知识规格、证明和检查例；没有改动已发布旧 formal manifest。

这些路径均位于现有 Sylph-TR 主链。没有新建生成后端、自动选择自然语言中的密钥含义，
也没有宣称跨用途复用（同一密钥同时用于签名和解密）已完整实现。

## 2. 测试证据

密钥修复采用先失败后修复：字段／配对检查先失败；认证门槛测试曾复现 accepted=true，随后修正最终判定。
上一阶段回归：360 passed、2 subtests passed；JUnit 共 362 项，0 failures/errors/skips。
[原始 JUnit](../../artifacts/signature-document-refactor-20260904/signature-key-identity-regression.xml)不覆盖写。

本轮重新运行同一 16 文件回归，结果见
[本轮 JUnit](../../artifacts/signature-document-refactor-20260904/knowledge-proof-stage-regression.xml)。
本轮结果：360 passed、2 subtests passed，196.68 秒；JUnit 共 362 项，0 failures/errors/skips。
测试数量不是协议数量或 LLM 成功率。

命令（项目根目录，Python 3.12.3）：

```powershell
python -m pytest tests/test_semantic_signature_key_identity.py tests/test_frozen_document_model_workflow.py tests/test_document_contract_runtime.py tests/test_protocol_document_contract.py tests/test_canonical_tamarin_resolution.py tests/test_signature_source_admission.py tests/test_semantic_action_server_adapter.py tests/test_signature_goal_llm_adapter.py tests/test_semantic_v3_server_adapter.py tests/test_proof_summary_uniqueness.py tests/test_semantic_action_pipeline.py tests/test_semantic_asymmetric_encryption.py tests/test_requirement_semantic_plan.py tests/test_semantic_action_plan.py tests/test_benchmark_server.py tests/test_signature_public_key.py -q --tb=short
```

Lean 知识测试先因缺少 checker／soundness 定理失败，再实现；非恢复定理的通用接口也先因定理缺失失败。
最终两个模块均从源文件编译，两个测试文件均退出 0。没有以测试输出代替证明。

## 3. 真实 Tamarin 重跑

两例为固定开发夹具，经过现有 run_semantic_action_pipeline，不是 LLM 生成实验、不是盲测，模型调用 0。
原证据在 artifacts/ski-k6r4g6pg；本轮新证据在 artifacts/ski-proof-npctd87u，未覆盖原记录。

| 开发模型 | Rule Seal | 完整良构 | 可执行性 | 第一／第二认证 | 严格接受 |
|---|---:|---|---|---|---|
| 两把不同签名密钥 | 5/5 | passed | verified | verified / verified | false |
| 两次签名显式复用同一密钥 | 4/4 | passed | verified | verified / verified | false |

结果：[distinct_pairs](../../artifacts/ski-proof-npctd87u/distinct_pairs/result.json)、
[shared_pair](../../artifacts/ski-proof-npctd87u/shared_pair/result.json)。
每例均为 HostDerivedExecutability、InjectiveAgreement、SecondAgreement 三个目标，分别运行；
退出码均 0，目标最终 verified，输出未截断。Seal cache_hit 全 false；timeout/unknown/tool_error 均 0。
单目标调用输出中其他未选引理的 incomplete 不是那些引理的最终结果；其独立调用结果保存在同一模型哈希下。

预算：Seal 60 秒、完整良构 60 秒、单引理 180 秒；有效 derivation 门限 59 秒。
这是本地开发验证，不改变冻结实验预算。状态仍 semantic_fidelity_required：未提供独立保真审核。
另有 typed_signature_key_identity.concrete_refinement_unproved 阻断，不能签发库证书。

模型 SHA256：

- distinct_pairs：bc2997cacf7cc1696d8aa67f666581ed21b27a885753a3e283f877186dd3ef91
- shared_pair：5c0f20113d7e2868bcc0b439d83c8cca4dc3f9c76eed10cc31e81f14ffe35dde

本轮 result_sha256 字段（采用 pipeline 自身的规范化结果哈希定义，不是文件字节哈希）：

- distinct_pairs：89e2305a16684e028730b07efd0194fb0bd2983ee41cccbaaeee19c6f50fa624
- shared_pair：13a2da08e084f944947df9681cd5c1a4b0a06faec123ac359cb17a0e519e243e

重跑可用已保存的 input.json，在新目录下调用同一生产 pipeline；不必再次生成输入：

```powershell
$env:PYTHONPATH = 'src'
python -c "import json,tempfile; from pathlib import Path; from sylph_tr.benchmark.semantic_action_pipeline import run_semantic_action_pipeline,SemanticActionPipelineConfig; root=Path.cwd(); out=Path(tempfile.mkdtemp(prefix='ski-replay-',dir=root/'artifacts')); config=SemanticActionPipelineConfig(tamarin=str(root/'tools/environment/tamarin-wsl.cmd'),artifact_dir=out,rule_seal_timeout_seconds=60,static_timeout_seconds=60,proof_timeout_seconds=180)
for name in ('distinct_pairs','shared_pair'):
 payload=json.loads((root/'artifacts/ski-proof-npctd87u'/name/'input.json').read_text(encoding='utf-8')); r=run_semantic_action_pipeline(run_id=name,requirement_environment=payload['requirement_environment'],semantic_action_plan=payload['semantic_action_plan'],config=config); print(name,r['proof_outcome_counts'],r['accepted']); assert r['executability_proved'] and r['security_goal_proved'] and not r['accepted']
print(out)"
```

## 4. Lean 已证内容与严格范围

SignatureCryptoTerms 有 8 条项级定理：编码可解码、编码单射；匹配签名验证成功、错误密钥／错误消息拒绝；
匹配解密恢复、错误密钥不恢复；sign-then-encrypt 与 encrypt-then-sign 编码不同。
Key 同时包含 owner 和 id；不同 key id 不能因 owner 相同被合并。
decode 只是元层语法解码器，不是攻击者的消息恢复或解密操作。

本轮 SignatureKnowledge 新增可执行的有限步骤知识 checker，以及独立定义的目标推导闭包。
支持：公开可用私钥对应公钥、二元组构造／投影、签名、非对称加解密。
每步检查实际已知项或显式私钥可用性，再把输出加入已知项。

主要结论：

1. accepted_program_sound：任意有限程序通过检查，则其所有输出编码在目标闭包中可推导。
   证明逐步构造目标推导，不把 compilerSimulation 或期望的模拟关系作为外部前提。
2. ordinary_signature_does_not_reveal_atom：只有一个普通签名作为初始知识，闭包不能推出其秘密原子。
   由 derivation_preserves_hidden_atom 的闭包不变量证明，而不只是搜索不到攻击。

辅助公开定理 enabled_step_sound 保证单步对应；另有私有程序归纳引理。
6 个可执行正负例覆盖收到密文不等于知道明文、同 owner 错误密钥、合法解密后组合、
没有签名私钥不能签名、先派生公钥再加密签名等；另有两项通用定理接口检查。
原 8 项定理接口也重新检查，共两个测试文件。

依赖审计：accepted_program_sound 使用 propext、Quot.sound；单步与普通签名非恢复使用 propext；
闭包隐藏原子不变量不依赖公理。其余项级定理使用 propext，部分另使用 Quot.sound。
没有用户新增公理、sorry、admit，或把目标结论改成假设。
已从源码新编译到 artifacts/knowledge-final-112c7aa8；复现命令见
[experimental README](../../formal/experimental/README.md)。

不可扩大解释：

- 有限的是构造子种类与每次程序长度，不是只枚举若干常量；定理对任意相应 ground 项／有限程序成立。
- 初始知识和私钥列表是明确给定快照；不证明收包可信、role 权限、key-use policy、会话变量或 fresh 来源。
- 源消息不含私钥载荷，目标闭包不含随意生成秘密原子的规则；非恢复结论不适用于本来公开的常量。
- 隐藏原子不变量对加密刻意透明，仅服务签名非恢复，不是保密性通用判定器。
- 此 checker 是形式规格，尚未与 Python 的实际知识算法建立完整对应。
- 没有事件、线性状态、完整等式理论及 Tamarin 轨迹模拟；更没有自然语言、计算安全或实现安全结论。
- 原已发布 formal 包未重新签发，不能把这些实验定理混入原认证计数；认证阻断仍保留。

## 5. 文献对应

依据本地[文献映射](signature-sketch-optimization-20260904/LITERATURE-MAP-zh.md)：
L1/L6 借鉴知识与类型契约分离，L3 要求保留签名／加密嵌套与身份绑定，L7 核对普通 signing 无消息恢复语义。
具体 Tamarin 运行打印的 signing 等式为 verify(sign(m,k),m,pk(k))=true。
本轮没有引入 revealing-signing，也未把论文的定理转移到本项目；L4/L5 的完整过程模拟仍是后续工作。
文献只是方法依据，不是自然语言保真证书。

## 6. 代码与工具链绑定

Git HEAD：40542017b67da64916caa342f77213570c0f45e4，工作区原已脏；没有提交、清理或覆盖无关修改。
以下是当前源码快照，不宣称整个工作区为可发布冻结版本：

| 文件 | SHA256 |
|---|---|
| semantic_action_plan.py | c469e2814e25c48cd794b45fe75fa7498b8bf204817bf553b3c69d1c8ed32610 |
| requirement_semantic_plan.py | f4d011ea4444d3d03399123146463db685d43f3c7fc2bc51e170753efaadf30a |
| semantic_action_pipeline.py | 8f6132eec5f479d470fe735575465e4004710d1fcd26928f24bfe878ace6d05d |
| test_semantic_signature_key_identity.py | c37d63f4ba1c244d3b69a90ffa9280e62745965a1ab055aca4836faabff407ac |
| SignatureCryptoTerms.lean | 2c12c332c23bffa88d5ab98aed7936c8bca6e9dc3d63d3692b0bfe51ce963b3c |
| SignatureCryptoTermsTests.lean | 8b499877f393401a7005d0346fa454f7fd16534fffe051091b10bd8356da7b7b |
| SignatureKnowledge.lean | cf9205c7f2d4f38b8fbe9be9d35e2d0808371fd6bb7564ce618b516696babc0f |
| SignatureKnowledgeTests.lean | b3b68804d2ae15c9d3b44e5562f62de934e9cb62a219922ce6444f1a1c71da9f |

- Lean 4.33.0，d8b18978322de05a8f3dba51ef03cf5461676c17，Windows 本地已有安装。
  lean.exe SHA256：dd86e9b24990b1da425ea4af910f016e4db8f9a25c9ddad27bc6bee3690e677f。
- WSL Ubuntu-24.04，Tamarin 1.12.0，Maude 3.2.1。
  Tamarin 自报 82780bbaf3328a45f624ddb41e51bf75425f851c、带 uncommitted changes，不能冒称原始发布构建。
- Tamarin 二进制 SHA256：9d3fcbaa65aeea244cff5b8074338d129427161cc8b02e5aee72d30ee072acc9。
- Maude 二进制 SHA256：9eded3b48756c9a38c130fdf9616d193a4e28e1f118e066f32908353adef7698。

没有重新安装软件。WSL 仍打印 localhost 代理警告；真实 prover 各目标退出码为 0，警告没有被作为证明。

## 7. 未完成项与下一步

当前真实跑通的是明确配对的开发签名模型；不是完整 Sigfox，也不是任意签名协议生成器。
Sigfox 原文的 `<pkA,na>` 与 `<A,na>` 解释分支仍须分别保留并建模；不能只拿一个加密正例替代原任务。
上层还缺带结构类型的明文字段访问；底层 projection 目前只接受显式二元 tuple，不能把不透明变量当作已解构元组。
下一步要贯通二元结构、解密后字段知识与来源义务，再完成原描述两个分支的固定模型分析。

完整目标仍包括：类型／作用域、fresh 与状态、事件及具体轨迹模拟、Python 对应、
完整来源合同的独立审阅、显式 holes 搜索、反例局部修复与族／来源谱系隔离。
不能因为 ground 项与知识规格已证就跳过这些义务或开放新构造认证。

生成成功率是否提高：**尚未验证**。没有新公平泛化实验，没有付费模型调用；
未读取 blind-oracle.json、未改变冻结实验、未把资料导入 RAG 或发布新 catalog 证书。
本轮未修改前端，也未声称 Web 端到端上传验证已通过。

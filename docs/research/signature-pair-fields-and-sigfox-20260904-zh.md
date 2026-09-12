# 类型化字段访问与 Sigfox 两种原文解释的开发验证

日期：2026-09-04。完整目标仍未完成。本轮是实际功能贯通与模型开发回归，不是新盲测。
承接[精确密钥身份与知识证明](signature-key-identity-and-ground-terms-20260904-zh.md)。

## 1. 实现了什么

现有 Transcript 是不带字段类型的原子标签，旧 projection 只能处理显式二元 tuple。
之前无法安全地从不透明的解密结果取出身份／nonce；本轮没有放宽旧 projection 的语义。

- Requirement Semantic Plan 新增可选 pairs、pair_projections，分别声明有序字段与固定提取位置。
  依赖解析支持结构嵌套及解密后投影，保留重复字段，不进行去重或自动改序。
- SemanticType 新增递归 Pair(items=[左类型,右类型])；消息／签名／密文可携带这个结构。
  Pair 内不允许嵌入可伪造的本地 Verified 能力；嵌套的密钥类型仍接受精确身份检查。
- build_pair 检查两个输入均已在当前作用域中，并检查字段顺序和完整类型。
- project_pair 只接收当前已知的 Pair，index 必须是整数 0/1，输出类型必须是对应字段类型。
  新输出是本地观察，不自动等同于发送者的同类型字段，也不自动产生认证能力。
- 需求关系检查固定源引用、字段位置以及必需操作覆盖；不能通过交换两个同类型字段逃过检查。
- 旧 DSL 新增受控 checked_pair_projection，仅允许直接 let binding。
  确定性后端使用真实 fst/snd，并自动产生 Eq(p, <fst(p), snd(p)>) 与 Equality restriction。
  因而类型注解本身不会把非二元组变成已经成功解构的数据。
- 未完成新构造 refinement，typed_pair_fields 明确阻断认证。
  旧 Direct DSL 路线默认拒绝这个实验析构操作；只有主机显式启用的类型化动作路线可以运行实验检查。
  主机开关不是模型 JSON 字段，也不是授权证书。

实际修改：

- src/sylph_tr/generation/requirement_semantic_plan.py
- src/sylph_tr/generation/semantic_action_plan.py
- src/sylph_tr/generation/protocol_dsl.py
- src/sylph_tr/benchmark/semantic_action_pipeline.py
- tests/test_semantic_pair_fields.py
- tests/test_sigfox_document_branches.py
- formal/experimental/SignaturePairFields.lean 与 SignaturePairFieldsTests.lean

继续复用原 Property AST、局部检查、规则 Seal 和 canonical workflow，没有引入第二套生成后端。
本轮未改 Web UI 或 LLM 权重，也没有证明新的 LLM 泛化能力。

## 2. 先失败再修复的检查

最初 11 个字段测试因 Pair 不支持失败；上层贯通后，真实 DSL 编译暴露未知析构操作。
随后补齐下层结构守卫、需求接口与配对关系；重复字段测试又暴露了错误的唯一引用约束，已限定修复。
另有测试复现旧 Direct DSL 可直接采用实验操作，之后新增默认拒绝及显式主机接入门槛。
没有将缺少的 jsonschema 依赖伪装成跳过：改为检查真实输出接口与项目自身验证器，未安装额外依赖。

最终运行 19 个相关测试文件：**421 passed、5 subtests passed，198.61 秒**。
[最终 JUnit](../../artifacts/signature-document-refactor-20260904/pair-sigfox-final-regression.xml)共 426 项，0 failures/errors/skips。
早期 pair-fields-regression.xml 是中间检查，不作为最终源码版本的验收替代。

```powershell
python -m pytest tests/test_sigfox_document_branches.py tests/test_semantic_pair_fields.py tests/test_protocol_dsl.py tests/test_semantic_signature_key_identity.py tests/test_frozen_document_model_workflow.py tests/test_document_contract_runtime.py tests/test_protocol_document_contract.py tests/test_canonical_tamarin_resolution.py tests/test_signature_source_admission.py tests/test_semantic_action_server_adapter.py tests/test_signature_goal_llm_adapter.py tests/test_semantic_v3_server_adapter.py tests/test_proof_summary_uniqueness.py tests/test_semantic_action_pipeline.py tests/test_semantic_asymmetric_encryption.py tests/test_requirement_semantic_plan.py tests/test_semantic_action_plan.py tests/test_benchmark_server.py tests/test_signature_public_key.py -q --tb=short
```

## 3. 真实 Tamarin 结果

所有行都是开发者固定输入，模型调用 0。使用现有 WSL 工具，Seal/完整良构分别 60 秒，单引理 180 秒；
有效 derivation 门限 59 秒。没有修改任何冻结实验预算。

| 开发模型 | Seal | 完整良构 | 目标结果 | 严格接受 |
|---|---:|---|---|---|
| 加密二元组并提取字段 | 3/3 | passed | 可执行性、发送者秘密的保密性 verified | false |
| 签名加密二元组 | 5/5 | passed | 可执行性、原挑战应答注入认证 verified | false |
| Sigfox 内层 pkA 分支 | 4/4 | passed | 可执行性／保密性／密文来源 verified；注入性 falsified | false |
| Sigfox 内层 A 分支 | 4/4 | passed | 可执行性／保密性／密文来源 verified；注入性 falsified | false |

前两例经实际 semantic-action pipeline；后两例经 runtime.start_semantic_action_workflow 的固定模型入口。
本地测试驱动器只绕过 HTTP 权限层和后台调度，并明确禁止生成/RAG 调用；没有替换编译器、Seal 或 prover。
这不是浏览器上传、认证代理或 HTTP 全链路测试。

每条目标均有独立真实进程结果，退出码 0，输出未截断；所有 Seal cache_hit=false。
本表 12 个单引理结果中 10 verified、2 falsified，无 timeout/unknown/tool_error。
此计数不是 12 个独立协议，也不是生成成功率。

证据：

- [加密字段模型结果](../../artifacts/pair-final-iwv2alp3/encrypted_pair/result.json)
- [签名加密字段模型结果](../../artifacts/pair-final-iwv2alp3/signed_encrypted_pair/result.json)
- [pkA 分支完整证明结果](../../artifacts/sigfox-doc-l7vu6o60/public_key/artifacts/semantic-action-workflows/7e7875218f264485a9caa382-frozen-model/result.json)
- [A 分支完整证明结果](../../artifacts/sigfox-doc-l7vu6o60/identity/artifacts/semantic-action-workflows/7783a2b4a1c54bd9992506ba-frozen-model/result.json)

Sigfox 两例均 analysis_complete=true、attack_found=true、executability_proved=true、security_goal_proved=false。
semantic_fidelity_passed=false、accepted=false；外层作业状态仍 rejected / proof_rejected，不能误解为解析失败。
精确合同保存原输入，allowed_to_search=false，model_call_records 与两类 repair 列表均为空。
这轮没有把攻击模型自动修改为另一种安全协议。

## 4. 原文保留与不能声称的事情

来源是已有 artifacts/autosm-sigfox-signature-test-20260904/REQUEST.json 中的 natural_language，
仅按现有 API 约定去除首尾空白；SHA256 为 13b754ac2ce7603d3818db07596df19245a6b6e528a824828da3471cb5dc19df。
原文同时出现 aenc(<pkA,na>,pkB) 与 aenc(<A,na>,pkB)，分别构造独立分支，而不是挑有利解释。
每个分支的建模假设均写入 document_contract，保留同一原文。

两分支都保留：每次通知 fresh na；加密二元组；签名覆盖密文；发送 <ciphertext,signature>；
先验签再以 B 私钥解密；解密后提取两个字段。没有加入原文没有的确认轮次、接收方 nonce、身份比较或防重放缓存。
Running/Commit/Secret 是分析注解，不是额外网络消息。

本轮三个安全探针是分析者明确选择的性质，不冒称原文章节已经声称或证明它们：

- NotificationSecrecy：发送方生成的 na 不被攻击者获知。
- NotificationOrigin：B 接受的密文在此前有对应 A 的发送准备事件；不等于完整应用认证。
- NotificationReplayResistance：同一密文不能产生两个不同时间的接收提交；当前模型被 falsified。

反例证据包含同一签名／密文、两个不同提交时点的求解路径与 SOLVED // trace found。
其中 A 分支为 10 个证明搜索步骤。当前 attack_trace 只是 Tamarin 文本的结构化提取，
不是完整重建的带时间戳攻击执行图；rule_case_sequence 不应当作线性执行序列或“根因”。

必须保留的证据缺口：

1. 合同目前是开发者冻结的整体环境／动作映射，原文独立专家逐项审阅未完成，不能宣称完整 NL refinement。
2. 身份固定为 A/B，但后端 SetupLtk 规则目前可以重复触发。
   “一个身份只有一对固定长期密钥”的初始化基数约束尚未明确表达；不能把它含糊写成唯一密钥模型。
3. 两个长期密钥用途分离，未实现任意跨用途 alias。pkA 的值由 A 的实际私钥派生，不是一个同名字符串常量。
4. 接收端认证探针绑定密文，尚未建立完整应用交付事件、解密字段与自然语言身份声明的 refinement。
5. 某些算子位于同一 Tamarin 规则；尚无逐动作事件轨迹模拟证明，不能把规则内列表顺序当独立可观察时序。
6. 本模型不是完整 Sigfox 标准、实现或计算安全认证；两个分支不是两个新协议族。

## 5. 新增 Lean 证明

SignaturePairFields 在现有 ground 构造子语义上组合 checked decryption 和二元组匹配。
四条定理分别证明：

- 匹配密钥加密的二元组能恢复其两个编码字段。
- 解密得到普通签名时，不能将其当作二元组恢复字段。
- 成功解密的原密文确实具有对应私钥公钥配对的加密构造形状。
- 成功字段恢复的原密文确实加密了该二元组，并使用精确匹配的公钥。

这是具体函数及构造子的证明，没有传入期望的 compilerSimulation。
四条依赖审计仅 propext，无用户新增公理、sorry 或 admit。
三个实验模块从源码编译，三个测试文件均退出 0；新编译目录 artifacts/pair-lean-110caa01。
复现见 [实验形式化说明](../../formal/experimental/README.md)。

尚未证明：该部分函数与 Python 输出的 Eq/fst/snd 规则在完整 Tamarin 等式和替换下等价；
完整作用域／知识算法的 Python 对应、状态与新鲜性、事件及双向轨迹模拟。
因此这些定理没有解除 typed_pair_fields 或其他实验能力的认证阻断，也未合入旧发布证书的定理计数。

## 6. 复现固定 Sigfox 运行

下面读取已冻结输入，在新目录经相同 runtime 入口分析，不生成新候选、不覆盖旧证据：

```powershell
$env:PYTHONPATH = 'src;tests'
python -c "import json,tempfile; from pathlib import Path; from test_frozen_document_model_workflow import start,execute; from test_semantic_action_server_adapter import _runtime; root=Path.cwd(); out=Path(tempfile.mkdtemp(prefix='sigfox-replay-',dir=root/'artifacts'))
for branch in ('public_key','identity'):
 payload=json.loads((root/'artifacts/sigfox-doc-l7vu6o60'/branch/'input.json').read_text(encoding='utf-8')); runtime=_runtime(out/branch); runtime.tamarin=str(root/'tools/environment/tamarin-wsl.cmd')
 try:
  job=start(runtime,payload); done=execute(runtime,job); print(branch,job.workflow_id,done.result['proof_outcome_counts']); assert done.result['executability_proved'] and done.result['attack_found'] and not done.result['accepted']
 finally: runtime.close()
print(out)"
```

这依赖项目测试驱动器，是可复现的本地集成检查，不宣称生产服务无需认证。

## 7. 哈希与工具链

HEAD：40542017b67da64916caa342f77213570c0f45e4；工作区在本轮前已脏，无 commit/reset/无关清理。
Python 3.12.3；Tamarin 1.12.0、Maude 3.2.1；Lean 4.33.0。
Tamarin 自报 82780bbaf3328a45f624ddb41e51bf75425f851c with uncommitted changes，不冒称原始发布构建。

| 当前源码 | SHA256 |
|---|---|
| semantic_action_plan.py | 543ef719fd2dce66975735de1a36b183d3ed27ea4d5718e7f664a4a895dd9978 |
| requirement_semantic_plan.py | 973f10e162f0e8b4145d9a0b060a363bc00467465083c1609e6c8696194bb7e7 |
| protocol_dsl.py | 3d3c27ec55f0a9efc60d088160f21c4cfeac30618056db75ce0a0932e20722ab |
| semantic_action_pipeline.py | 53a09e70248024ecb7476f316dc6a13880e1f83460dfd2c0df3cda31486f63cd |
| test_semantic_pair_fields.py | 8a01bbbc165e45959f8079ff4b5bc734067d0eb9426b792d635ed5ae669c4750 |
| test_sigfox_document_branches.py | 22c39557e8f30984cc3bae4984d22b3ab9624c1a3df88eaefd6a534d261211ee |
| SignaturePairFields.lean | 37d62606b1a8daddf18ccaa8d797aa665005471a17f6d50284946887ad1155e8 |
| SignaturePairFieldsTests.lean | f10f113cc69e8ca94b60fb57098229e9e86bfb67f0b06e85df619ae9bdc61c03 |

模型 SHA256：

- 加密字段：4cd217d94ffb0c0d66439d55f2be41d6377e0a0ecd376b8534e36b81b9101c08
- 签名加密字段：330e59dfe9cc25c2d623fb45b4a3056ac81a1b12b87c93a04b3e55f0cf86c863
- Sigfox pkA：c608d56eac37ef373866e83ec0bcaabd2e741ec4e0cc8f6c2d5990a87c5eb368
- Sigfox A：4ae667ffa00ede6613a85d8e2cba0b1c9b88d50c0472842731773c68fe74b73a

二进制 SHA256：

- Tamarin：9d3fcbaa65aeea244cff5b8074338d129427161cc8b02e5aee72d30ee072acc9
- Maude：9eded3b48756c9a38c130fdf9616d193a4e28e1f118e066f32908353adef7698
- Lean：dd86e9b24990b1da425ea4af910f016e4db8f9a25c9ddad27bc6bee3690e677f

## 8. 全目标仍需推进的部分

下一步先明确已有协议的密钥初始化基数／生命周期与字段交付事件，并细化来源义务审阅。
随后继续具体类型／作用域和轨迹模拟、Python 对应，才逐项解除实验能力阻断。
显式 holes 的组合搜索、反例局部修复、RAG 的来源谱系隔离仍是原目标的一部分，没有因本轮正例而被删去。

方法依据延续[本地文献映射](signature-sketch-optimization-20260904/LITERATURE-MAP-zh.md)的 L1/L6 知识与类型契约、
L3 嵌套／身份绑定、L4 的有条件析构；没有继承它们的定理，也没有迁移主后端。
生成成功率是否提高：**尚未验证**。未调用付费模型、读取 blind-oracle.json、改动冻结实验或发布新认证目录。

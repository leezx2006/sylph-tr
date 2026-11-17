# P2：类型化签名／加密贯通记录（实验性）

日期：2026-09-04。完整目标继续进行中；这不是最终验收报告。

后续审计警示：本页历史纯加密模型的 Eq 解密校验缺少 Equality restriction。
原日志和计数保留其历史含义，但不能证明该校验生效。参见[缺陷修复](signature-crypto-compilation-check-20260904-zh.md)
及[受影响文件审计](signature-mac-comparison-check-20260904-zh.md)；不要将新模型证明归到旧哈希。

## 本轮实际变化

延续已有 Requirement Semantic Plan → Requirement Environment → Semantic Action Plan → Protocol DSL → Tamarin 链，没有新增平行后端。

- `src/sylph_tr/generation/requirement_semantic_plan.py`：增加可选 `encryptions` 关系，声明发送者、解密者、密钥对身份、信任来源、明文、密文和解密结果引用。主机派生密钥及类型；通过原有依赖解析支持签名包含密文、密文包含签名。旧输入不必增加该字段。
- `src/sylph_tr/generation/semantic_action_plan.py`：新增绑定具体公钥引用与 owner 的 `Ciphertext` 类型、用途分离的 `encryption_public` / `decryption_private` 密钥，以及 `encrypt_registered` / `decrypt_owned` 动作。公钥必须显式配对，不能只凭 owner 推断解密密钥。
- 同一组件检查输入作用域、输出类型、密钥用途／owner／配对及注册信任。接收密文不授予内部值；解密不能作为普通签名的消息恢复操作。密文不得直接或嵌套装载 `Verified` 本地检查凭证。
- 声明的加密关系约束实际参与者、输入引用及输出引用，必须出现加密和解密动作。使用另一个同类型 transcript 或删除声明动作会失败。它只检查这些明确声明的关系，不证明自然语言需求已被完整提取。
- 原有局部依赖修复与跨步骤状态预检认识这两个新动作；解密不把密文来源错误地写回原项的构造依赖。
- lowering 复用 `asymmetric_encrypt` / `asymmetric_decrypt`，不引入私有等式。解密除生成 `adec` 项外，还生成重加密等式检查，限制继续执行必须满足 `c = aenc(adec(c,sk),pk(sk))`。该检查不是认证证据。
- `src/sylph_tr/benchmark/semantic_action_pipeline.py`：主机依据实际动作设置 `experimental_features` 和 `certification_blockers`。具体 refinement 未证时，新增扩展不能达到 `accepted=true`；即使测试用可信签名审核与所有证明都通过，仍返回 `experimental_refinement_required`。旧功能的接受条件保持兼容。
- 新增 `tests/test_semantic_asymmetric_encryption.py`：手写正反测试与开发回归 fixture，不通过调用模型生成预期答案。

三端点结果独立保留。保真审核通过不等于编译器 refinement 已证；不能只取三个布尔值、忽略新增的认证阻断项去签发库证书。Web 对实验性原因的专门展示仍待接入。

## 测试证据

按测试驱动方式推进：最初 16 项在缺少 Ciphertext 类型处失败；加入需求入口的 4 项在闭合 schema 处失败；认证阻断测试复现旧汇总返回 accepted=true；最后两项复现密文可携带 Verified 类型。均保留为回归。

最终专项组合：142 passed，0 failed；证据 `artifacts/signature-document-refactor-20260904/p2-final-focused.xml`。

全组合最终结果：246 passed，0 failed，耗时 109.85 秒；证据 `artifacts/signature-document-refactor-20260904/p2-final-regression.xml`。这是最新代码上的独立重跑；不把此前 244 项中间结果重复计数。

项目根目录执行：

```powershell
python -m pytest tests/test_semantic_asymmetric_encryption.py tests/test_document_contract_runtime.py tests/test_protocol_document_contract.py tests/test_canonical_tamarin_resolution.py tests/test_signature_source_admission.py tests/test_semantic_action_server_adapter.py tests/test_signature_goal_llm_adapter.py tests/test_semantic_v3_server_adapter.py tests/test_proof_summary_uniqueness.py tests/test_semantic_action_pipeline.py tests/test_requirement_semantic_plan.py tests/test_semantic_action_plan.py -q --tb=short
git diff --check
```

这些是软件回归测试，不是相同数量的独立协议任务。pipeline 单元测试中使用假的 Tamarin 进程和测试审核密钥；其结果不得冒充下面的真实证明。

## 最终代码上的真实 Tamarin 回归

最终独立输出目录：[p2-final-_vhdndks](../../artifacts/p2-final-_vhdndks)。重新启动真实验证，不复用早前 p2-v9w24ijr、p2-req-il2a517z 或 p2-sec-pwirfwa6 的证明缓存。

| 手写开发样例 | Rule Seal | 完整良构 | 可执行性 | 安全目标 | accepted |
|---|---:|---|---|---|---|
| sign_then_encrypt | 5/5 | passed | verified | InjectiveAgreement verified | false |
| encrypt_then_sign | 5/5 | passed | verified | InjectiveAgreement verified | false |
| encrypted_only | 3/3 | passed | verified | Secrecy verified | false |
| plaintext_leak | 3/3 | passed | verified | Secrecy falsified | false |

各目标进程退出码均为 0。前两项从新 Requirement Semantic Plan 经主机派生环境，再使用固定动作计划进入 canonical verifier；后两项从研究者编写的环境进入同一 verifier。没有调用 LLM、没有付费调用、没有使用隐藏参考模型或 blind-oracle。

前三项缺少独立候选保真审核，状态为 semantic_fidelity_required；第四项为 proof_rejected。四项都带实验性 refinement 阻断，均未认证。

明文泄漏样例的 `result.json` 保存 Secrecy falsified、counterexample 类型的攻击证据和原始 stdout/stderr。该样例与加密正例相差一个明文发送字段，是开发对照，不是独立未知协议，也不是完成因果修复实验。

模型 SHA256：

- sign_then_encrypt：`1a1f1edb725f7a6669c4202abb683fb6518e9debe29ff03093f39963c402b940`
- encrypt_then_sign：`cf7c0797e2cc0abe66f9ec229a9bc49e25e2774548abbe1c09f81f1cb5b5aeec`
- encrypted_only：`bf37dff40366363a4ccfcf8f80184116e8ef543ba1ce3d48fd9812b01b8831b9`
- plaintext_leak：`e2038fca4804757fcd2a22c3a78fe5e2bca1db2aec58554160b7ee8fc6fad24d`

复现方法（每次创建新目录，不覆盖历史结果）：

```powershell
$env:PYTHONPATH = 'src;tests'
$env:PYTHONIOENCODING = 'utf-8'
@'
from pathlib import Path
from tempfile import mkdtemp
from test_semantic_asymmetric_encryption import requirement_encryption_fixture, encrypted_secret_fixture
from sylph_tr.generation.requirement_semantic_plan import elaborate_requirement_semantic_plan
from sylph_tr.benchmark.semantic_action_pipeline import SemanticActionPipelineConfig, run_semantic_action_pipeline
root = Path.cwd()
out = Path(mkdtemp(prefix='p2-replay-', dir=root/'artifacts'))
print(out, flush=True)
for name in ('sign_then_encrypt', 'encrypt_then_sign', 'encrypted_only', 'plaintext_leak'):
    if name in ('sign_then_encrypt', 'encrypt_then_sign'):
        requirement, plan = requirement_encryption_fixture(name)
        env = elaborate_requirement_semantic_plan(requirement, source_text='Development regression for explicit signature/encryption composition; researcher-authored, not a blind task.')['requirement_environment']
    else:
        env, plan = encrypted_secret_fixture(name == 'plaintext_leak')
    result = run_semantic_action_pipeline(
        run_id=name, requirement_environment=env, semantic_action_plan=plan,
        config=SemanticActionPipelineConfig(
            tamarin=str(root/'tools/environment/tamarin-wsl.cmd'), artifact_dir=out,
            rule_seal_timeout_seconds=60, static_timeout_seconds=60,
            proof_timeout_seconds=180))
    print(name, result['status'], result['accepted'],
          [(p['lemma'], p['status'], p['return_code']) for p in result.get('proofs', [])], flush=True)
'@ | python -
```

## 工具链与代码身份

Python 3.12.3；本机已有 Ubuntu-24.04 WSL bridge；Tamarin 1.12.0、Maude 3.2.1，本轮重新查询。没有重新部署。

Tamarin 报告 revision `82780bbaf3328a45f624ddb41e51bf75425f851c`，带 uncommitted changes，不能称为无修改官方发行二进制。

- Tamarin 二进制：`9d3fcbaa65aeea244cff5b8074338d129427161cc8b02e5aee72d30ee072acc9`
- Maude 二进制：`9eded3b48756c9a38c130fdf9616d193a4e28e1f118e066f32908353adef7698`
- semantic_action_plan.py：`1c87784cffe7f9e81b1be9c6c4fd49ef6918a88cd785f864e7fa4505b0ed0ed2`
- requirement_semantic_plan.py：`e6b7e8d65ac574c501c3dadf5bb62750b0b1762151b57d33a3f6c01b32f56037`
- semantic_action_pipeline.py：`5c7ff45fc216b1cf2d95ddd53b8b59ab881ecb543841a76bf009bce83ce1da0f`
- 新测试及 fixture：`e4510ac67a3dea82a686498d3fc2a3eb77146927fcf761915b4bcd5db929cb39`

HEAD `40542017b67da64916caa342f77213570c0f45e4`，工作区原本已有大量用户修改，本轮没有清理或提交。上述哈希只绑定列出的文件，不等于完整可发布 artifact 清单。

## 文献、形式化边界及未完成项

- AnBx 与会话综合：借鉴类型／知识来源、关系声明和确定性派生，不继承其完整编译定理。
- Davis：两种嵌套结构分别保持并测试；不据此声称任何先签后加密或先加密后签名普遍安全。
- Tamarin：使用锁定实际工具对 aenc/adec、sign/verify 构造检查和证明，没有引入自定义不明等式。
- SAPIC+、Tamgram、DY*：本轮不迁移后端、不宣称其结果覆盖本项目。

本轮没有新增或运行 Lean 证明。重新检查 `formal/SylphTRFormal/Compilation.lean`，它的双模拟和端到端安全结论仍以对应模拟、覆盖和性质反射为前提。新功能的具体类型／作用域保持、知识可靠性、项／事件对应及轨迹模拟均尚未交付；Python→Lean 与完整 Tamarin 语义的连接继续单列，不能由这四个样例替代。

仍需推进完整原始目标：

1. 原文合同的独立审阅与冻结、完整来源义务和歧义分支。新 encryptions 关系不是自然语言 refinement。
2. `model_existing` 仍被旧 Goal 准入保护阻止；还没有完整的原文建模交互链。不能靠关闭保护冒充端到端完成。
3. 更一般的项 DAG、解密后结构化字段访问、签名／加密密钥显式复用与别名、多签名密钥身份，以及完整妥协／时序语义。当前 signing 配对旧接口仍不能一般地覆盖同 owner 多签名密钥。
4. 有限子集具体 Lean 证明与实现连接，然后才能解除新构造的认证阻断。需继续审计知识前沿等上游自动搜索器对新操作的理解，不能假定它们因 action checker 支持就已适配。
5. Sigfox 原文两种解释、完整语义和独立审核尚未实现。本轮不是 Sigfox 通过。
6. 显式 holes 的编辑权限、谱系隔离检索、Tamarin 反例局部修复、诚实业务行为和冻结性质回归。
7. Web 的新类型、实验性状态和审核交互；旧展示字符串不能替代 canonical accepted 和 certification_blockers。
8. 模型接口的真实小样本生成及公平新实验。生成成功率提升：**尚未验证**。

不把这批固定开发样例算成新协议族或陌生协议泛化成功，不改冻结盲测预算及结果。

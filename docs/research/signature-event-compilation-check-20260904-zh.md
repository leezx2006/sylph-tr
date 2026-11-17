# 编译产物的独立事件/性质核对

日期：2026-09-04。完整改造目标仍进行中。本轮是候选级 translation validation 的一部分，不是完整 Python→Tamarin refinement 证明。

## 改动与依据

上阶段证明了字段对应的重要性，但仍由编译器自行生成事件、变量绑定和公式，缺少另一个检查器核对实际产物。
本轮新增 `src/sylph_tr/verification/event_compilation.py`，接入原 canonical semantic-action pipeline，位置在 Tamarin 路径解析与调用之前。
只对声明 argument_correspondence 的目标启用，不新建主链，不改变协议、原安全目标或证明预算。

检查器不调用原编译器、不调用其 Property AST 公式构造函数，也不读取它们声称的 passed/refinement 标志。
它重新核对：

- 冻结源目标与产物的性质类型、量词类型和唯一引理；
- Running/Commit 对应的源动作、实际生成规则和实际事件参数，包括 fresh 标记与公有常量；
- 每个字段的独立逻辑变量和逐对共享绑定，拒绝将两个不同字段折叠成同一个触发变量；
- 完整规范公式中的字段对应、顺序与注入性，不能变成两个独立存在变量；
- 已检查 codegen units 与实际传给验证器的完整模型文本逐字节一致；
- 输入需求、动作计划、完整编译证据、模型与检查报告的哈希。

报告固定标记 `refinement_proved=false`。不通过时结果为 `compilation_evidence_rejected`，不调用 Tamarin；通过时仍保留原有全部认证阻断。
检查发生在原有需求与动作计划语义验证之后；本检查器不取代输入校验。
主链同时保存 `event-compilation-input.json`，包含规范化需求、完整动作计划和完整编译产物；
拒绝的候选也保存同一证据包，结果字段 `event_compilation_evidence_path` 指向它。哈希不是原始证据的替代品。
模型文本的一致性检查复用现有 renderer，**不是独立的 Tamarin 全语法解析证明**。

方法对应资料包技术路线 §5 的“独立 checker 核对实际映射”，借鉴 L2 的不完全信任编译器方法与 L6 的事件契约边界。
没有把这些论文或先前 Lean 条件定理直接归属于 Python 实现。按测试先行实现：首批 9 个新增测试先确认失败，再实现核对逻辑；
随后又以失败测试补上“编译器声称的模型哈希必须与实际字节一致”的检查，共 10 个定向测试。

## 故障注入验证

`tests/test_event_compilation_check.py` 覆盖普通与注入认证的正常编译，及以下七种故障：

| 故障 | 实际拒绝原因 |
|---|---|
| 两个不同字段使用同一触发变量 | event_compilation.binding |
| 发送参数改为独立存在变量 | event_compilation.formula |
| 实际交付事件换用另一个本地参数 | event_compilation.emission |
| 重复同名目标引理 | event_compilation.unit_multiplicity |
| 只修改最终模型文本 | event_compilation.model_render |
| 编译后把目标改成 weak_agreement | event_compilation.goal_kind |
| 编译器声明过期或伪造的模型哈希 | event_compilation.model_hash |

测试会把被改动的 units 重新渲染为真实文本，并先验证该渲染辅助步骤对未改模型能通过检查；
负例要求对应的语义错误码，不用“任意格式错误”冒充捕获了语义故障。
另有主链负例：篡改实际编译结果的字段绑定后，配置一个不可用的 Tamarin 路径，仍先得到 compilation_evidence_rejected 而不是 tool_unavailable。
这验证了核对顺序和实际生产入口；不是只测试 mock 返回的布尔值。
该主链测试还检查被拒绝产物的保存内容及其哈希；新增此断言时先得到缺少证据文件的失败，再补齐持久化。

## 真实主链重跑

最终新目录：[event-binding-6d4ha3lz](../../artifacts/event-binding-6d4ha3lz/summary.json)。
复用上一阶段开发脚本重新运行真实 Tamarin，不覆盖旧实验。四个模型的独立核对均通过，均有新的 event_compilation_check 报告。
每个模型 4/4 Rule Seal 通过、完整静态检查 passed；规则/静态预算 60 秒，单引理 180 秒，内部 derivation 59 秒。

结果保持不变：正常解密交付的字段认证 verified；两个故意交付无关 nonce 的负例字段认证 falsified，但弱存在性探针仍 verified。
四个模型均可执行，原保密性与密文来源性质均 verified，原重放防护全部 falsified。
20 个原引理加 2 个独立弱探针共 16 verified、6 falsified；不能把它们当成 22 个协议样本。

错误协议本身仍可通过“编译对应检查”，然后由安全性质报告攻击：**源协议有漏洞不等于编译器改变了协议**。
本轮没有自动修复、弱化目标、给参考模型签证、LLM 调用或付费调用，没有读取 blind-oracle 或修改冻结实验。
全局 accepted、semantic_fidelity_passed 仍全部 false。

四个新报告均核验了 report_sha256，且其中 model_sha256 与实际文件及主链 result.model_sha256 一致。
随后直接读取四份保存的证据包重放 checker，完整报告逐项相等；重放时将编译器入口替换成一旦调用就抛错的哨兵，未触发。
还重新从原始 stdout/stderr、退出码和唯一目标引理分类了全部 22 项结果：16 verified、6 falsified；均未截断，退出码均为 0。
逐项检查了 16 个规则 Seal 均 accepted、非缓存命中、退出码为 0；四份完整静态检查均 passed。
完整需求合同、建模假设、父输入、所有输出都保留在对应运行目录；不把开发 Sigfox 当盲测。
中间运行 event-binding-clb7h7y1、event-binding-iv_kqzen 及其回归记录原样保留，不作为最终持久化代码下的新运行冒充使用。

## 形式化边界

本轮没有新增 Lean 定理。重新编译并运行了 SignatureCryptoTerms、EventArgumentCorrespondence 及其事件测试：退出码 0，
三个事件定理依赖仍只有 propext / Quot.sound。它们仍然证明有限观察轨迹编码的对应，而非这个新 Python checker 的可靠性。

新检查器未证明的内容包括：完整密码 let-binding/等式理论保持、状态多重集模拟、命名映射的 Python 实现正确性、
所有程序事件的时间分组、renderer 语义、Tamarin 内部轨迹语义，以及自然语言/应用事件保真。
因此不能用本轮 checker 通过清除任何 concrete_refinement_unproved 标记。没有修改正式 Lean 证书清单。

## 测试、版本与复现

最终组件回归：459 passed、5 subtests passed，191.54 秒；JUnit 记录 464 个 testcase，0 failures、0 errors、0 skipped。
证据：[event-compilation-persisted-regression-20260904.xml](../../artifacts/event-compilation-persisted-regression-20260904.xml)。
新增定向测试 10 passed。完整回归覆盖同一批 22 个组件测试文件；没有宣称整个仓库所有测试均已执行。

```powershell
python -m pytest tests/test_event_compilation_check.py -q --tb=short
$env:PYTHONPATH='src;tests'
$env:PYTHONIOENCODING='utf-8'
python tools/evaluation/run_event_correspondence_development.py
```

完整组件命令为上阶段报告的命令前加入 `tests/test_event_compilation_check.py`，JUnit 改为
`artifacts/event-compilation-persisted-regression-20260904.xml`。其余 21 个测试文件保持一致。

保存产物的独立重放（不重新编译、不调用模型或 Tamarin）：

```python
import json
from pathlib import Path
from unittest.mock import patch
from sylph_tr.generation.semantic_action_plan import validate_requirement_environment
from sylph_tr.verification.event_compilation import check_event_compilation

root = Path("artifacts/event-binding-6d4ha3lz")
for path in sorted(root.glob("*/event-compilation-input.json")):
    evidence = json.loads(path.read_text(encoding="utf-8"))
    result = json.loads(path.with_name("result.json").read_text(encoding="utf-8"))
    with patch("sylph_tr.generation.semantic_action_plan.compile_semantic_action_plan",
               side_effect=AssertionError("replay must not compile")):
        replay = check_event_compilation(
            validate_requirement_environment(evidence["requirement_environment"]),
            evidence["semantic_action_plan"], evidence["compiled_protocol"])
    assert replay == result["event_compilation_check"] and replay["passed"]
    assert not replay["refinement_proved"]
```

重放相等只证明当前检查器能复查保存的产物，不是证据包来源的独立签名认证，也不证明检查器本身可靠性。
项目 Python 3.12.3；现有 Tamarin 1.12.0 / Maude 3.2.1 / Lean 4.33.0，没有重新部署。
Git HEAD 40542017b67da64916caa342f77213570c0f45e4，工作区已有大量修改且未提交，本轮保留无关文件。

| 本轮修改 | SHA256 |
|---|---|
| src/sylph_tr/verification/event_compilation.py | 1d9ffcf9bc7e205e8333b24739484432db3cf2153b11385753e964baae804e4e |
| src/sylph_tr/benchmark/semantic_action_pipeline.py | 8bcb245f953d6448091fbe78e9da7cfee5cd892bbc1a87f0a64faef0c2aa328a |
| tests/test_event_compilation_check.py | c1367b0be44e0dd33c52b15bb3afc203a8316a4b5d5478e1e028e7ac615b6c8e |

模型字节与[上阶段](signature-event-correspondence-20260904-zh.md)相同，证明结果来自本轮新运行，而不是复用旧日志。
下一步仍是把实际编译检查连接到具体源/目标状态与 Lean 证明；受约束搜索、RAG 修复、独立保真和公平生成实验也仍在完整目标中。
**生成成功率或陌生协议泛化提升尚未验证。**

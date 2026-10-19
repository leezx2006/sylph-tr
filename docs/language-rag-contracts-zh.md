# 语言解译与 RAG 的运行合同

本文说明当前代码的输入、诊断、可执行威胁范围和检索行为。单元测试、假提供器和离线检索回归不代表真实模型的理解准确率或 Tamarin 的协议证明结果。独立保真审核、来源绑定和严格验收继续决定候选是否可以接受。

当前需求计划和源合同均为 `3.0`，诊断政策为 `11.0`。v3 增加显式原子组及初始值提供合同，旧 v2 背景与新版本资格不能混用；具体字段、入口和公开示例以[当前入口与合同](architecture/current-contracts-zh.md)为准。

## 需求检查与证据

结构化需求草案可以保留 null、待澄清问题及部分关系。主机独立检查已有信息中的类型、引用、重复声明、已知依赖环、网络消息和本地验证证据等约束；未知字段只推迟依赖它的检查。完整的需求仍须通过原有展开器，部分检查不会签发可执行环境。

schema 拒绝的草案也保留所有原始错误，并按宿主字段白名单提取只读诊断事实。例如不支持的网络类型和 fresh payload 同时存在时，两项均应报告。缺失、非法类型或非法枚举不获得替代语义；坏数组条目保留未知位置，声明集合不完整时不能断言依赖引用不存在。事实集合不包含可执行协议身份，也绝不传入完整展开器；原始输入不会经由过滤字段后被签发为有效需求。

每个关系的 provenance 带有 `evidence_review`：保存引用位置、必要概念、命中和缺失概念、词法覆盖状态及人工复核状态。把全部关系都引用到单词 `Bob` 不能表示签名、消息流、状态及目标有了依据，会产生需要补充证据的阻断诊断。

词法覆盖只负责提示明显不足，不证明原文蕴含该关系。`source_entailment_proved` 保持 false。用户补充和显式修改有独立来源；原文与补充证据保留，确认记录不能替代最终独立保真审核。审核有错误、未知或尚未解决的冲突时不能进入生成。

字段级补充只能覆盖它定义的概念，例如 `source` 的补充可以说明值的来源，不能同时替签名种类或消息方向作证。确认后仍保留原文、补充位置与内容哈希。诊断策略现为 `sylph-tr.review-diagnostics/9.0`，旧策略草案须在当前主机重新检查后确认。消息发生、接收模式、接受条件、密钥实例与初始化策略的当前有限契约见 [来源行为和实例语义 v2](development/source-semantics-v2.md)。

主机确认不支持的语义时，草案立即显示 `unsupported_semantics`，`ready_to_resolve=false`；仍可查看原提案、独立诊断并进行绑定的局部修订，不能直接整份确认后进入生成。模型自报“不支持”仍是待人工处理的问题，不因此升级成主机裁决。

### 延续至 v3 的密钥身份和有限行为约束

完整 v2 需求必须明确提供 `threat_model`，缺失时需要澄清；旧文本桥不会替新需求选择网络或密钥泄露条件。

当前提取 schema 为 `sylph-tr.requirement-semantic-plan/3.0`。`shared_keys` 显式声明共享密钥身份与两名持有方；MAC 关系分别声明 `shared_key_id` 和 `verification_key_id`，Mac 类型携带生成密钥的 `key_ref`。相同持有者不表示同一密钥，不同认证关系也不自动分配不同密钥。复用、分离及显式的生成／验证密钥不一致均保留。后者会产生实际使用不同密钥的模型，不能称作可执行或安全；本地类型检查不会擅自把它修正成同一把密钥。未声明的替换会被拒绝。共享密钥泄露可直接用 `key_id` 指向实际声明，也可经已声明的认证关系解析；同一把密钥只能有一份泄露策略。

每个 agreement 目标必须独立声明 `claimant_role`、`verifier_role`、`session_ref` 和 `acceptance_id`，缺失字段保留未知。选择 `verified_ref` 必须符合这些主体、会话和接受条件，不能由验证对象反推目标主体。会话子集当前使用显式 SessionId／Nonce／Challenge 和验证方明确声明的状态使用方式，不将角色数量当作会话或实例数量。

`behavior_constraints` 是带逐项来源的有限声明集合：

- `accept` 绑定目标、执行方、会话状态的 `state_access` 和 `all_verified` 条件。`consume_state` 与 `read_persistent_state` 必须符合源状态的线性／持久属性，不能为了防重放而改变原协议。接受前须按该方式使用状态，可直接完成，也可通过实际携带源状态字段的线性 continuation 链连接到接受转移。仅有步骤顺序不够；所列验证当前须在接受转移内执行，同一原子规则里的额外成功验证也会加强条件，必须明确声明。
- `compare` 明确声明执行方和两个比较值。确认的 `model_existing` 输入会绑定任务模式，不能增加未声明的字段相等检查；已经声明的错误比较或错误密钥会按原行为编译。
- `local_order` 要求两个明确操作在同一转移内按源操作顺序出现。它不是不同 Tamarin 时间戳的先后证明。
- `state_order` 要求两个操作所在的不同转移由指定的实际线性状态创建／消费连接；仅有候选步骤列表顺序不够。
- `reject_on_failure` 与派生 MAC 密钥会保留输入及来源并报告 unsupported；当前没有将失败分支降低到成功型验证规则的能力。接受先于其必要验证同样阻断，不能添加检查后冒充原有行为。

环境中的 `source_semantics` 保存独立目标上下文和行为约束，导入、动作展开、冻结、恢复和严格入口都重新检查。它进入需求身份；公开动作规划视图用公共接受事件替换证明目标名，并明确标记不可作为可执行环境导入。删除安全目标的检索诊断视图会显式排除它，仅作建议，不能获得生成准入权威。用户确认的验证关联还绑定传递依赖摘要，密钥、会话或接受条件变化后须重新确认。

已有协议的 canonical 导入与恢复必须有显式匹配的 `source_semantics.task_mode=model_existing`。缺少该绑定不能通过省略字段关闭保留缺陷的检查；模式不符或旧记录缺少绑定时，须重新审核，不能沿用旧确认和旧证明。

旧 v1 结构编译接口保留，缺少 `source_semantics`、MAC 身份或独立目标的历史输入不能自动升级为当前确认或复用原有证明。旧草案与原始快照保持可读，需要明确补充并重新审核。上述检查只验证声明之间及动作实现的一致性，不证明自然语言蕴含、一般轨迹对应或真实模型解译准确率。

### 原始环境与历史记录

原始 `requirement-environment/1.0` 保留历史结构编译接口。其 `semantic_contract` 属性明确显示 `legacy_structural_only` 及缺失的显式字段；结构上可解析不等于当前流程可接纳，也不证明用户确认或自然语言保真。

当前 canonical 外部环境准入使用 `validate_canonical_requirement_environment`：必须显式提供可执行 `threat_model`、签名/解密私钥的 `initialization` 和完整来源 `provenance`，并核对当前输入来源。不得把旧文本桥接后的缺省攻击者或注册策略提升成用户声明。来源 v1 的 `natural_language_sha256` 使用 `canonical_sha256(source.strip())`，即去除首尾空白后的 JSON 字符串哈希；review/document 合同的原文 UTF-8 `text_sha256` 是另一种口径，两者不能混用。

Signature Goal 内生环境由已校验的结构化 Goal 和明确的 `key_initialization` 降低产生，来源先绑定 Goal；它不经过“外部手写环境”的原文哈希入口。该区别不授予最终证明或独立保真权威。需求检查点仍须核对源文本及计划哈希，再由当前完整展开器重新生成环境。

恢复不足以满足当前显式语义合同的历史记录时，保留旧输入和原始裁决证据，运行时投影显示 `blocked` / `needs_clarification`，三个证明端点及 accepted 均为 false。原始快照字节不改写，旧证明不能重用，也不能直接重试来自动补语义；用户明确修订并确认后建立新流程。完整的当前确认记录仍可恢复和显式重试。

上述合同还在独立的 host registry 解析、冻结、继承、执行回执及严格裁决入口重新校验。持有已认证历史合同、匹配模型哈希、allowlist 审核者的真实签名和队列记录，仍不能把缺少威胁、初始化或来源绑定的旧环境升级成当前严格证据。历史合同的 `load` 保持只读；独立 `run_semantic_action_pipeline` 的结果只提供分析诊断，缺少受信 `HostAcceptanceContext` 时不能自行签发严格成功。客户端填写 `source_kind=trusted_import` 只是来源声明，既不是宿主认证，也不是用户确认或独立保真审核。

已确认的当前结构化需求可以绑定受信宿主登记的新任务：原文、需求环境、任务模式及文档合同必须逐项完全一致。该路径保留 `clarification_id` 和宿主冻结合同；不能用确认记录改写既有任务、绑定另一解释，或改变 benchmark 合同。执行、恢复和重试继续对照已冻结的合同，即使可变 registry 后来变化也不能改变原任务。此桥接不授予独立保真权威，严格验收仍另需完整审核及证明证据。

完整离线 HTTP 链使用公开固定提案、真实编译和有界假证明器验证提取、人工确认、原子检索入模、冻结任务、证明回执及签名独立审核。样例显式声明签名密钥对，故保留 `typed_signature_key_identity.concrete_refinement_unproved`，即使符号证明与审核端点均通过，最终 `accepted=false`、`modeling_status=unsupported`。该测试的通过表示接口与阻断行为正确，不代表已完成真实模型实验、真实协议证明或该新语义的具体 refinement。

同一转移中，网络输入与状态事实若复用同一个非 public 动态引用，不能隐式认定两份证据对应；没有受支持的对应表达时，编译、Lean 开发导出和 canonical 分析均以 `capability.ambiguous_state_evidence_binding` 阻断。当前开发测试另用明确的新计划验证可表达的正向：状态存储 `Pair(secret, public_tag)`，接收网络值后投影出独立引用，再执行 `compare_bound_field`，实际目标必须包含该投影和相等守卫。它保留等值成功、不等值失败的可选 Lean 小实验，不能升级成完整协议或 MSR refinement，`full_refinement_proved` 和 `certification_unlocked` 仍为 false。

### 本地 schema 与状态调度审核

本地 JSON Schema 校验器显式支持本仓库发布的对象、数组、分支、本地引用、字符串和数值约束，包括 `maximum`、`maxLength` 及边界。`$ref`、`oneOf`、`anyOf` 的同级约束均执行；布尔值不等于数值 0/1，非有限数值、循环或非 JSON 对象会阻断。未支持的断言关键字（包括 `format`）返回 `schema.unsupported_keyword`，畸形 schema 返回 `schema.invalid_schema`，不能把未执行的约束视为通过。该校验器不是完整的 draft-2020-12 实现。

规则状态调度的 `plan_sha256` 只覆盖声明的语义字段，资源 `budget_report` 和搜索计数是独立审计元数据；外层 `composition_sha256` 仍绑定完整工件。独立审核验证元数据结构、字段白名单、语义哈希、实际状态重放及 IR 对应，不调用规划器来生成自己的预期答案。元数据变化不应改变协议状态身份，语义篡改即使重新计算哈希也必须被独立重放拒绝。资源报告本身既不是宿主签名回执，也不是硬内存限制证明。

## 可执行威胁模型

新的 RequirementSemanticPlan 可以提供 `threat_model`。例如：

```json
{
  "network": "active_dolev_yao",
  "compromises": [
    {
      "authentication_id": "AliceAuthentication",
      "timing": "after_commit",
      "goal_id": "InjectiveAgreement"
    }
  ]
}
```

`authentication_id` 必须引用已经声明的签名或 MAC 关系。主机解析实际私钥或共享密钥，不允许模型自行声明密钥能力。支持的条件如下：

| 输入 | 执行语义 |
| --- | --- |
| active_dolev_yao，compromises 为 [] | 明确使用主动符号网络攻击者，未声明密钥泄露能力 |
| any_time，goal_id 为 null | 增加相应长期私钥或共享密钥的 Reveal/Out 规则 |
| after_commit，goal_id 为明确的 agreement 目标 | 增加泄露规则，并生成要求指定 Commit 事件先发生的 Tamarin restriction |

`after_commit` 的精确含义是：指定公共目标的某次 Commit 发生后，允许泄露该长期密钥。它不是“所有会话都已完成”，也不自动给出每个会话或每个密钥实例的完成保证。原文没有明确对应的完成条件时，应继续澄清。

攻击者模型不自动修改安全目标或增加 compromise exception。加入泄露能力可能找到攻击，不能为了证明成功而省略规则或放宽目标。声明了不泄露同时又声明 Reveal 会产生冲突。未知时机、未声明的密钥/完成目标、被动网络、临时/会话密钥泄露以及超出该有限符号模型的条件会明确阻断。

新泄露能力及其时间 restriction 会记录为实验扩展，并生成 `concrete_refinement_unproved` 严格认证阻断项。它们可以用于执行模型分析，不能自动继承旧语义片段的 refinement 资格；即使工具与人工审核通过，当前仍须完成对应 refinement 才能严格接受。

旧文本的兼容桥采用有限的无条件保护语法，例如 `Private keys are never compromised.`、`The signing key cannot be compromised.`、`The private key is never revealed to the adversary.`、“私钥永不泄露”“私钥不会被泄露”。它在原始分句上检查否定、条件、角色/密钥范围及未消费的外层谓词；看到保护短语不能抹掉其后的限制或额外攻击能力。跨句、跨条目的“之后它们公开”、外层否定和省略条件也须澄清。未解析的主语/声明回指和能力谓词的代词宾语不能自动绑定；普通状态、消息或 transcript 操作中的对象所有格不因此成为威胁条件。未知表达会保守阻断，这不是通用自然语言蕴含判定。

保护范围必须覆盖实际生成的私钥/共享密钥：单数签名密钥描述不能保护两把签名密钥，签名私钥的保护也不覆盖 MAC 共享密钥。命名角色、部分密钥、会话前后或无法绑定的范围须明确澄清，不能自动推广到整个模型。伪造签名或无需私钥生成有效签名等未支持能力返回 unsupported；不会悄悄按普通完美签名理论继续验证。只有“攻击者控制网络”仍不能确定密钥是否泄露。含泄露描述但没有结构化条件的旧输入需要重新澄清。

原始文本与补充记录保留。结构化合同不会自动覆盖与原文冲突或无法解释的条件；用户需明确补充解释并重新审核。`modeling_abstractions` 中的文字也不能凭描述增加新的密码学语义，最终仍须独立保真审核及对应编译资格。

导入的 Requirement Environment 也校验 `threat_model`、实际密钥、事件和绑定的审计说明。旧手写环境不等同于已完成自然语言解译；严格任务仍需要相应的来源合同及审核。

Signature Goal 的签名密钥注册方式也必须明确：`key_initialization` 为 `repeatable` 或 `at_most_once`；缺失或 null 会阻断降低为需求环境，不能沿用宿主默认值。历史 Goal 数据保留原始内容，重新执行前应由任务来源明确补充该条件。固定模板基线还会先通过实际编译检查；模板无法建立动态状态与网络证据对应时，明确返回 unsupported，不再把无法编译的计划标为支持。

## 需求提取的运行资源

需求提取使用现有有界任务执行器和模型调用账本，与生成任务共享容量。Web 使用异步任务查询与取消入口；保留同步 HTTP 调用方式用于兼容。取消须传到实际提供器执行边界，任务结束后才归还槽位。调用失败、取消和超时仍记录已消耗的调用，不会成为成功需求。

向 `POST /api/requirement-clarifications` 发送提取请求时，`Prefer: respond-async` 返回任务回执；`GET /api/requirement-clarifications/{id}` 查询进度，`POST /api/requirement-clarifications/{id}/cancel` 取消。服务重启后，未完成回执显示 interrupted，不自动重试模型。Windows 的调用进程与后代由同一 Job Object 管理，输入管道阻塞或父进程提前退出也不能无限占用执行槽。

## 生成流程的知识范围

`retrieval_scope` 与 `executable_operator_mode` 分别控制知识辅助范围和算子搜索，二者独立：

| 范围 | 行为 |
| --- | --- |
| public_and_atomic | 原子算子，以及经过来源、用途、兼容性和任务排除策略过滤的公开知识 |
| atomic_only | 原子算子消融，不加载公开协议参考片段或复合算子 |
| text_rag_enabled=false | 关闭文本检索，保留关闭证据，不能伪造命中 |

受信公开目录通过宿主的 `SYLPH_TR_PUBLIC_RAG_CATALOG` 和 `SYLPH_TR_PUBLIC_RAG_MANIFEST` 配置；评测模式使用冻结的 benchmark policy。缺少目录或策略时返回明确 availability/blocker，展示实际仅有的原子辅助，不会加载旧库后再擦除隐藏字段。历史记录缺少新范围字段时保留原子模式含义。

需求、动作、重试和修复使用任务绑定的同一范围。运行记录包含请求/实际范围、可用性、通道候选与命中、检索包及实际入模投影。公开知识仅提供建议；用户确认的需求、固定合同和证明判定不由检索覆盖。

`retrieval_delivery.prepared_prompt_context` 仅表示已准备的内容。`model_calls` 的 actual context、调用 ID、包/候选身份及内容摘要来自提供器实际 wire request；`not_sent` 表示没有关联调用，`request_attempted` 表示已经尝试但未确认传输完成，`sent_to_provider` 表示该请求的传输已完成。这些状态不证明模型实际关注或利用了某条知识，也不授予任何证明权威。供应商请求正文的工件不包含 HTTP 鉴权头。

阶段、候选、检索包、宿主准备摘要与实际内容摘要必须同时匹配。异常调用保留在 `unbound_model_calls`，显示 `binding_mismatch`；不能通过自报新的摘要把额外建议绑定成已准备的内容。

当前 canonical 检索在受信公开子集上执行受控词法分析和 BM25/RRF，支持中英文密码学术语对齐及经过白名单投影的 `knowledge` 嵌套语义。密钥类型、操作方向和普通/可恢复签名理论保持独立。未知元数据、来源哈希和私有字段不作为相关度信号。

独立的 `/api/rag/retrieve` 全库 Hybrid 检索包含模型、模板、语义/神经向量、结构块和义务通道。不能把这个工具的全库能力或历史成绩直接归为 canonical 流程的当前实际命中。

## 全库 Hybrid 的通道与成本

通道选择在调用之前生效，查询扩展也服从通道配置。BM25-only 不初始化或调用向量模型，可以在向量依赖缺失时运行已配置的稀疏通道。

RRF 对同一通道的同一候选只计一次贡献；融合分数与展示的通道贡献一致。图扩展完成后统一检查命中数、同模型块数、来源多样性、重复内容和上下文预算，成本基于最终返回的内容重新计算。

`estimated_context_tokens` 是检索分词器对正文的估计，用于同一策略内的预算检查，并非某个模型供应商的精确 tokenizer 数量。canonical 的入模字符预算和全库 Hybrid 的 token 估计是不同边界，证据分别记录实际投影和估算口径。

### 本机重建的向量库

不同 CPU 和 ONNX 执行布局可能产生不同的 FAISS 字节。若需要保留仓库中冻结的向量清单，将重建结果写到独立本地目录，再显式配置加载位置：

```powershell
.\.venv-vector\Scripts\python.exe tools/rag/build_full_vector_store.py --output-dir .local/vector-deployment/neural-store --model-cache knowledge_base/vector_store/model_cache --threads 4
$env:SYLPH_TR_VECTOR_STORE_ROOT = (Resolve-Path .local/vector-deployment/neural-store).Path
$env:SYLPH_TR_VECTOR_MODEL_CACHE = (Resolve-Path knowledge_base/vector_store/model_cache).Path
```

`SYLPH_TR_VECTOR_STORE_ROOT` 未配置时保持原路径和原清单校验。配置本地库后，首次加载神经通道前会比较冻结清单中的来源、文档数量/类型、访问分层和固定编码器契约，重新计算三份来源文件以及本机 FAISS/SQLite 两个产物的 SHA-256，再执行原有模型与向量校验。BM25-only 不加载这套资源。不得通过改写冻结清单中的产物哈希掩盖差异；本机清单只描述本次实际构建，不作为历史实验复现成功或 canonical 公开知识信任的证据。

## 干净检出的构建与验证

活动 JSONL/SQLite 快照由 Git LFS 分发，其哈希由 `knowledge_base/distribution-manifest.json` 绑定。下列文件是排除版本控制的派生产物：

- security_property_templates/property_templates.sqlite3
- hybrid_retrieval/semantic_vectors.sqlite3
- vector_store/vectors.faiss 与 metadata.sqlite3

完整向量构建另需固定的嵌入模型缓存。按工程基线建立独立 vector 环境后，在仓库根目录执行：

```powershell
python tools/reproducibility/verify_distribution.py
python tools/rag/build_property_template_index.py
python tools/rag/build_hybrid_semantic_index.py
python tools/rag/prepare_embedding_model.py --cache <固定模型缓存目录>
python tools/rag/build_full_vector_store.py --model-cache <固定模型缓存目录>
python tools/reproducibility/verify_distribution.py --require-model --model-cache <固定模型缓存目录>
```

模型准备和 FAISS/ONNX 依赖安装属于额外资源准备。没有这些资源时，应运行离线提供器和检索边界回归，不能把桩测试称为真实全库或真实模型端到端验证。

### 修复验收时的部署快照（2026-10-16，环境安装前）

后续本机配置已在 D 盘建立 core/vector 虚拟环境，完成模板、语义及 34,093 条神经向量的派生构建；本机向量库通过上文的显式路径加载，历史清单保留。模型、来源哈希、逻辑元数据、实际默认 Hybrid HTTP 检索均已验证。最新运行与 WSL 工具链限制见 `tools/environment/README.local-console.md`：当前 WSL1 的硬内存限制未生效，受限证明必须阻断，不能因 CLI 版本或小证明成功就称严格环境全部就绪。下列缺失资源描述保留的是安装前检查结果。

检查对象是本轮执行进程、项目 `.env` / `.env.local` 和已指定的外部环境文件；这不是其他已启动服务私有环境的实时快照。两个公开知识配置项 `SYLPH_TR_PUBLIC_RAG_CATALOG`、`SYLPH_TR_PUBLIC_RAG_MANIFEST` 均未配置。因此默认请求公开知识时会返回 unavailable，实际只有原子辅助。不能从仓库中的历史目录自动推导信任，也不能用候选请求提供的清单替代宿主配置。

本工作副本尚缺 `property_templates.sqlite3`、`semantic_vectors.sqlite3`、`vectors.faiss`、向量 `metadata.sqlite3` 及模型缓存。它们属于派生或外部资源，Git/LFS 分发快照仍可独立通过哈希检查。本轮没有生成这些默认路径的产物；测试使用临时目录中的派生索引或明确的替身。

仅使用全库 BM25 时先运行上述 `build_property_template_index.py`，无需下载神经模型；其余分发的 SQLite、治理和图索引仍须存在。完整语义向量和神经检索分别按上述构建脚本准备。`build_hybrid_semantic_index.py` 及全向量构建会更新对应的派生清单，应复核输入/输出摘要，不能重签或覆盖历史实验结果。

相关离线回归由 `tools/testing/test-groups.json` 登记；完整命令见工程基线。专项检查可使用：

```powershell
python tools/testing/run_test_group.py check
python tools/maintenance/check_repository_layout.py -q tests/unit/test_review_independent_checks.py tests/unit/test_executable_threat_model.py tests/unit/test_runtime_rag_control.py tests/unit/test_rag_channel_budget_regressions.py tests/integration/test_executable_threat_pipeline.py tests/integration/test_canonical_server_boundary.py
python tools/maintenance/check_repository_layout.py -q tests/unit/test_threat_text_scope.py tests/unit/test_review_schema_independence.py tests/integration/test_rag_http_controls.py
```

历史 51 对实验的两组均收到默认 Hybrid 上下文，其中一组额外加入三个块。这是历史上下文增量实验，不是严格 closed-book/RAG 对照。十条性质模板路由开发集、三例 pilot 及历史生成结果都不代表当前未知协议上的总体准确率。原始实验数据和证书保留其原有身份，不随本次修复重新签发。

当前分发不含历史 `benchmarks/retrieval/graphrag-semantic-dev-v1.json`，因此依赖它的 `tests/regression/test_phase3_graphrag.py` 不能复现完整历史基准；不得补造查询数据替代冻结材料。专项回归实际读取分发的 SQLite 与图索引，但没有运行真实 LLM、Tamarin、Lean 或神经向量全库端到端验证。后续真实验证另需模型提供器配置、Tamarin/Lean 工具链与相应资源预算。

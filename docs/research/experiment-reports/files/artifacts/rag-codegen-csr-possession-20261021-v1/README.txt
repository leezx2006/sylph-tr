CDV validation + CSR possession private-v3 pilot：新增20条，累计6357条探索训练样本。

入口：dataset-20/train.jsonl只含本轮20条；全量在 artifacts/training-curated-merged-20261021-v17/train.jsonl。
原6337行及主JSONL字节前缀保留。CDV目前共40条，同一作者规格谱系，全部development/train；独立validation/test仍为空。

本轮推进的实际缺口：
上游CDV接收规则先后验证CAA、CSR和nonce签名。CSR公钥来自收到的CSR，不是CA预注册的身份键。
新SignatureCheck与Verified严格分离。check_signature_possession使用本原子步实际收到的公钥和签名，要求重构含同一公钥观察的CSR并实际比较，然后执行verify和Eq(true)。
它不能成为身份认证证据、DH实体认证、目标参数、初始输入、存储字段、网络字段或密钥派生材料。
所有接受仍须原有两份DNSSEC签名；原两项声明目标不变。没有增加CSR-key-to-owner的认证目标。
诚实发送者的密钥初始化沿用已有SetupLtk/Registered/Pk机制，但CA的CSR验证规则不读取Pk_CsrKey注册前提，不会额外钉住CSR键。普通Dolev-Yao构造允许自带公钥的攻击者证明，因此该布尔检查不排除攻击者自持键。

运行时合同：
仅新增20条需要 signature_possession_version=sylph-tr.signature-possession/1.0 和 possession_proofs。
frozen-v2共541文件，manifest SHA386b3c7d7f94f4da82573c49900aa404570008deadbf9d4cf29b20638b7c2277；相对已封存270c私有540父版本有9个差异文件。
runtime-binding.json保存父/子身份、逐文件before/after SHA；runtime-delta含实际载荷。restore_runtime.py已实际重建541文件逐字节相同。
旧540与公共c664不接受此新cap字段，old-contract-probe.json记录实际拒绝。未修改公共src，未宣称HTTP/完整需求解译审阅流已采用新cap。
77条历史代表实际重编字节相同；这不是全6337条或完整模块回归/形式资格转移。主集推理合同按原6337与新增20分别标明运行时。

真实检查：
20条schema、动态动作schema、类型/依赖/状态编译；20条独立解释源计划后对实际完整rule事实、局部term、全部2目标及4步完整存在轨迹公式比较通过。
20种源计划能力误用全部被拒绝；160个真实错误目标（删CSR检查/比较、冒用注册公钥、错签名、增加CSR注册限制、漏键、删目标等）全部被拒绝。
独立目标检查禁止5个编译/展开入口，未读取目标模板或编译器投影来计算预期值。
真实host RAG14正常/4受控冗余/2空，Qwen实际token最长13793。只移除完整参考，计划、目标及答案不截断。
成对有/无RAG评测入口已准备；40输入、2条真实编译器参考输出分别归因。未调用模型；可执行性保持unknown。
Canonical/Lean profile对此新增非空语义关系实际返回unsupported，不会虚报原生证明。原生Tamarin解析、良构、完整执行及逐属性安全均not_checked，严格合格0。

完整CDV仍有：DNSSEC层级/委托链、NSEC与CAA函数策略、动态域名/账户/CertIssueRequest授权、证书签发及全部上游目标。此批不能算完整CDV或500条正式族额度。

完整复现（新artifacts直属目录；保留仓库父数据、RAG、tokenizer和原540源）：
.venv\Scripts\python.exe -X utf8 artifacts\rag-codegen-csr-possession-20261021-v1\reproduce.py --output-root artifacts\csr-exact-rebuild
该过程重建私有源、源计划/标签、负例和真实检索/token，最后要求导出messages与本轮20条逐字节一致。

失败历史保留：frozen为首轮部分接线失败状态，未使用；有效源为frozen-v2。
preflight-v1是fixture共享列表造成重复字段，已修正输入构造；v2-v4是新增说明中的“local signature”等措辞被现有威胁词法检查识别为不明确范围。
仅将源说明改写为明确已支持句式，保留相同active_dolev_yao与compromises=[]以及全部信任/作用域边界；没有修改威胁检查器或降低攻击者。
有效20条为preflight-20-v1；早期失败不进入训练。safety-v1是首次18个源负例，最终safety-v2为20个源负例，均保留。
runtime-metadata-clarification.json保存全量v17运行时说明修正及旧元数据原像，训练行未变。
本轮没有真实模型训练、GPU调用、服务器探测或修改旧LoRA/loss文件。

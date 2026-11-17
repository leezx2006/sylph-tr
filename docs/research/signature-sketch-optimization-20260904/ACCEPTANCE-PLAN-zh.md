# 验收与实验计划（待实施，未运行）

## A. P0 必须先复现的失败

1. 环境变量正确且 runtime.tamarin 未显式设置：readiness、首次证明、重审、恢复都用同一个可执行路径。
2. 原文指定加密而旧 Signature Goal 无法表示：拒绝或进入澄清；不可直接成功生成明文替代方案。
3. 原文两个冲突项 `<pkA,na>` / `<A,na>`：保留歧义，不合并成已确认事实。
4. fresh_per_session 不能被 initial/persistent 值替代；同一初值可重用的模型应被义务 checker 抓出。
5. LLM 输出假 coverage、缺失 source span、伪造 verifier 字段：不获得审核权限。

关键词预检不是自然语言完整性证明。人工冻结义务是当前测试基准的一部分，需在报告中说明。

## B. P2 算子与编译负例

每项至少一个合法例和一个非法例：

- 用 pkB 加密，由 skB 解密；使用 skC 解密应拒绝或在模型中无法成功执行，不能凭名字接受。
- 对 ciphertext 的签名不可拿来证明 plaintext 的验签；不允许普通 signing 消息恢复。
- 收到密文不能直接把内部 na 放入角色明文知识；必须经过合法解密。
- 交换 sign/encrypt 顺序或增删密文字段，应触发 model_existing 的合同不匹配。
- 声称受保护字段却明文输出：结构检查提示并检验相应已冻结的 secrecy 目标；不能只看认证。
- 状态跨 owner/session 替换、重复消费、Commit 早于必要证据：online 拒绝。
- 同一次 Running 被多个 Commit 使用：noninjective 与 injective 必须区分。
- parser/fatal/良构警告、非零退出、目标结论重复、unknown、timeout、缺失证明：不得成功。

重用已有 tests/test_signature_*、test_semantic_action_plan.py、test_property_ast.py、
test_proof_summary_uniqueness.py 等；新增测试应落到对应组件，不仅用最终端到端布尔值覆盖全部层。

## C. 两类任务的评价不能混为一谈

### 忠实建模

主端点：冻结合同保真、非空可执行性、全部目标都有可信且与基准预期一致的结果。
正确建模一个有漏洞协议并给出真实攻击，可以算“建模/分析成功”，但不能标 security_goal_proved=true。
分别输出 modeling_success、secure_design_success 和 verdict_vector；不更改旧 strict_three_endpoint 含义。
新字段进入统一 workflow 输出，不能另建一个隐藏的宽松成功入口。

### 新协议设计

主端点仍为 semantic_fidelity_passed AND executability_proved AND security_goal_proved。
每项必须有适用的非空目标集合。合同、威胁模型和允许搜索的 holes 在运行前冻结。
没有完整 NL refinement 时，保真应标研究者结构审核，不标全自动数学认证。

## D. 首批功能检查范围

先重放旧签名正例作为兼容性测试，再针对 Sigfox 开展两个明确说明来源歧义的建模分支。
两分支是同一协议族的解释控制，不能宣称新增两个独立族。
已被开发者看过的 Sigfox 仅用于回归，不得冒充未见协议盲测。
X.509 的时间、证书路径或重放状态若还不支持，应成为明确拒绝样例，不能用理想信任标签认证完整标准。

首次泛化实验另选未参与实现的结构组合；测试参考模型对生成器不可见。
不预填预期成功率，不以本轮资料准备推断提升。

## E. 后续等预算实验

先确定目标是“输入保真提升”还是“设计搜索提升”，不要一次改变提示、后端、预算和协议集。
可用三组：冻结旧基线；加义务拒绝；加完整类型项与编译。先比较语义遗漏率，再看严格成功率。
之后才单独加入 RAG 和反例修复，确保各组模型、reasoning、每阶段门限及候选预算一致。

记录单位：任务、模型调用、候选、规则检查、单引理运行各自有独立 ID。
统计：义务遗漏/错误新增、首轮类型通过、Seal 失败、保真审核、每目标 verdict、
在线重试、反例修复、工具重放、token、等待/运行时间。
小样本只报告描述性结果；置信区间和显著性方法需按配对结构预先确定，不许把重复运行当独立协议。

## F. 发布与复现门槛

- 冻结代码、工作区差异、输入、源文献、原语版本、工具二进制与预算哈希。
- 保存真实 prompt/response、编译对应证据、stdout/stderr、攻击或证明结果。
- 只缓存符合键条件的证据；不得以旧日志冒充新证明。
- 局部 repair 不读取完整正确模型；不通过删除安全目标获得成功。
- 库证书只覆盖具体子集与威胁模型，不覆盖自然语言、计算安全、标准合规或生产实现。
- 任何新模型都须独立审核；不能复用旧候选的 Ed25519 证书。
- 文献 PDF 不自动加入 RAG；先审查许可证、内容角色及 benchmark lineage 隔离。

本文件是将来的验收规格，不是本轮已运行测试结果。

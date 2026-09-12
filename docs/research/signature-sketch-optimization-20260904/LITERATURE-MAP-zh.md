# 文献、语义边界与代码落点

以下“论文结果”是对原文的有限总结；“本项目建议”是工程推论。不是继承论文的定理或许可证。
页号统一为本包 PDF 的 1-based 文件页，含封面。书目采用作者及出版方记录；Tamgram 仅标注核对过的 arXiv v1。

## L1：AnBx，2016

[原文来源](https://sure.sunderland.ac.uk/id/eprint/6635/)；[本地原件](papers/anbx-2016.pdf)。
重点：§2 的类型、角色知识与信道；§3，尤其文件第 12-14 页 Theorems 1-3。

论文区分认证、保密及组合信道，并建立理想信道与密码实现之间的对应。反向攻击对应依赖良类型等条件。
本项目借鉴“保护目标和实际密码构造分别建模”，不把 authenticated 当 confidential，也不直接复制旧消息代数。
对照 requirement_semantic_plan.py 的关系声明与 semantic_action_plan.py 的类型/密钥域：应补足 Ciphertext、加解密密钥及保护关系。
不适用于自动证明自然语言保真；抽象信道也不能替代原文已经规定的加密嵌套。

## L2：多方会话的密码协议合成，CSF 2009

[原文来源](https://www.microsoft.com/en-us/research/wp-content/uploads/2017/01/cryptographic-protocol-synthesis-and-verification-for-multiparty-sessions-csf09.pdf)；[本地原件](papers/multiparty-synthesis-csf2009.pdf)。
重点：§2 高层会话、§4 安全保证、§5 密码实现、§6 证明；文件第 7 页包含 Theorem 1。

从预先描述的消息和数据访问结构生成密码协议，并以生成的注解和类型检查验证代码，不完全信任编译器。
本项目借鉴“完整结构约束 + 主机生成 + 逐候选检查”，对应 Goal 搜索和独立保真审核。
不能据此声称从几个安全标签就能发明任意协议，也不能把其 ML/F# 代码安全保证转移给 Python→Tamarin。

## L3：签名与加密的组合缺陷，USENIX ATC 2001

[原文来源](https://www.usenix.org/legacy/event/usenix01/full_papers/davis/davis_html/)；[本地原件](papers/davis-sign-encrypt-2001.pdf)。
PDF 旧字体正文不适合文本搜索，另存[出版方 HTML 全文](sources/davis-2001-full-text.html)。
重点：§1.1 转发、§1.2 加密后签名、§3.2 X.509、§5 修复。

论文展示朴素组合对身份归属、接收意图等可能提供不足保证；修复涉及不同密码层之间的绑定。
建议显式记录签名覆盖项、接收者/密钥绑定、操作顺序和验收谓词，并用适用的攻击变体验证。
这不是“先签后加密永远安全”的定理，也不能从这些历史攻击直接推出本项目的 Sigfox 已有同一种攻击。
新协议设计可检索修复；忠实建模不得擅自套用修复改变原协议。

## L4：SAPIC+，USENIX Security 2022

[原文来源](https://www.usenix.org/conference/usenixsecurity22/presentation/cheval)；[本地原件](papers/sapic-plus-security2022.pdf)。
重点：翻译、优化及安全结果；文件第 9 页的 Theorems 1-2，结合前面的语言与编码定义阅读。

SAPIC+ 提供面向多个验证器的翻译及可靠性结果。
例如 Theorem 1 限制析构操作出现在条件分支中的形式，Theorem 2 还对过程与公式施加条件；不能省略这些语言片段限制。
建议用于一个隔离的后端比较样机，核对密钥、状态、事件、限制和性质的实际支持范围。
论文的保证不覆盖我们的新草图前端；目前不替换主链、不引入第二套成功判定，不因为跨工具结果一致就宣称等价。

## L5：Tamgram，arXiv v1，2024

[原文来源](https://arxiv.org/abs/2408.13138v1)；[本地原件](papers/tamgram-2408.13138v1.pdf)。
重点：高层状态与过程语义、翻译策略、技术附录；文件第 27 页起核对 Soundness 附近的结果。

论文研究高层语言与 Tamarin 轨迹语义的可靠性及完备性。
文件第 27 页 Definitions 48-50 明确状态一致、帧一致及轨迹对应，随后 Theorem 51 给出 Soundness；适合对照如何具体定义模拟关系。
建议借鉴局部状态到多重集规则的模拟关系，辅助审计 owner/session 与每次 fresh 的语义。
不声称它证明我们的状态编译器；本包也未运行 Tamgram 或验证其源码版本与本地 1.12.0 的兼容性。

## L6：DY*，EuroS&P 2021

[原文来源](https://reprosec.org/bibliography/dystareurosp2021.html)；[本地原件](papers/dystar-eurosp2021.pdf)。
重点：框架与方法部分（文件第 4 页等），类型契约如何连接全局符号轨迹、状态和妥协语义。

其 F* 框架将依赖类型和全局轨迹结合，支持代码级符号分析及状态性协议。
本项目借鉴带角色、来源与轨迹前提的算子契约，优先用于有限语言的形式化，而不整体改用 F*。
不是计算安全、完整 RFC 实现安全或自然语言精确提取的自动保证。

## L7：Tamarin 官方密码消息语义

[在线文档](https://tamarin-prover.com/manual/master/book/004_cryptographic-messages.html)；[网页快照](sources/tamarin-cryptographic-messages.html)。
重点：Built-in message theories 下 asymmetric-encryption、signing、revealing-signing。

普通 signing 仅有验签等式，不能从签名单独恢复明文；revealing-signing 是另外的语义。
本包网页来自 master，不能冒充固定 1.12.0 的源码规格；实施时必须对锁定二进制及对应定义复核。
不要把不适配的旧论文签名抽象直接加进本地等式理论。

## 建议阅读顺序

第一轮 L1→L3：确定草图必须表达什么。第二轮 L2→L4：确定如何生成与检查。
第三轮 L5→L6：确定状态与轨迹证明义务。L7 随实现持续对照。
本次做了主题与关键章节核对，没有逐条重证六篇论文中的所有数学结果。

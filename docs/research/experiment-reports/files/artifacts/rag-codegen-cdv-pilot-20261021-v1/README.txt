CDV DNSSEC record-change validation boundary pilot：20 条探索微调样本。

输入仅两份v3计划与真实host RAG，输出完整Tamarin代码。当前累计入口为 artifacts/training-curated-merged-20261021-v16。
本叶 dataset-20/train.jsonl 仅含这20条。14正常RAG、4受控冗余、2空上下文；真实Qwen2.5-Coder-7B-Instruct tokenizer，最长13610 tokens。所有计划、目标及答案完整保留。

范围：固定公开域名/CA/账户参数，预先验证并固定zone key；Owner发布签名CAA HSV，CA生成nonce并存储请求，Owner签nonce，CA共同检查两份签名后接受。4步骤、2个声明目标。
CDV 来源 revision 9a847d3a38be64fb9794b318bcd14245ef11f9a9 的具体规则映射、许可证与SHA在dataset-20/source-reference.json；GPL上游原文版权保留在UPSTREAM_LICENSE.txt。目标是本地编写的有限练习，不复制上游证明结论。
20个显式命名设计分别改变完整字段绑定、状态生命周期、登记策略、提前筛查或接受后收据。它们同一来源谱系、全部development/train，不能视为20个独立协议。
DNSSEC路径、NSEC、账户/CSR授权、CSR未预信任公钥自证、证书签发及完整上游目标尚未映射。full-cdv-pending.json给出实际合同拒绝的CSR能力探针；不能把registered pin或issuer-attested信任偷换成该自证。

实际检查：
1. 公有冻结c664与private540各20条schema/类型/依赖/编译，目标字节相同，不需要新增合同字段或公共源码修改。
2. 独立源码解释器直接读源计划并比较实际完整rule事实、局部term、状态、全部引理公式、完整4步存在轨迹公式；20/20通过。
3. 禁止5个编译/展开入口后，20个正例通过；160个实际错误目标（删除联合guard、字段比较、替换签名/策略、改变状态生命周期、删除目标）全部拒绝。该实验不代表真实攻击搜索。
4. 每条真实host检索、原始响应、最终上下文与token边界均保存；查询不读取目标。与固定v15的6317条及本批作强代码/计划归一化去重，0冲突。
5. 原生Tamarin/Lean、完整可执行性及逐属性安全状态均not_checked；正式合格仍0。所有候选保留全部两项声明目标，没有通过删目标制造成功。

重建全部相同messages（固定v15去重父集，输出必须是新的artifacts直属目录）：
.venv\Scripts\python.exe -X utf8 artifacts\rag-codegen-cdv-pilot-20261021-v1\reproduce.py --output-root artifacts\cdv-exact-rebuild

历史失败记录：preflight-v1是威胁文本中“no key-compromise”被现有词法检查误识别的失败输入，改用已有明确支持的“Active Dolev-Yao network.”文本后保留同样active网络和compromises=[]；没有放宽检查器或攻击者。
independent-preflight.json是首次checker把登记限制误当成只能放在结尾的失败记录。修正为逐声明区段完整解析（覆盖交错restriction）后，independent-preflight-v2.json全20通过。未删除at_most_once登记限制。
全部旧失败、历史实验、旧模型与源码保留。probe_csr_gap只记录不支持能力，绝不进入训练集。

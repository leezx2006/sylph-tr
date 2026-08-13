# 高质量 Tamarin 数据源搜索与收录审计

审计日期：2026-08-10

## 筛选标准

仅在满足下列条件时进入活动库：

1. 文件包含可检索的 Tamarin `.spthy/.inc`；
2. 来源是官方仓库、论文工件、Zenodo 固定记录或有明确研究用途的工具仓库；
3. 许可证明确，或来源条款允许本地研究使用；
4. 能记录 DOI、版本、提交/归档校验值和本地路径；
5. 与现库相比有协议、属性、攻击/修复或证明策略上的增量价值；
6. 攻击、失败修复、falsified 和实验生成数据必须与默认生成隔离。

## 已收录

| 来源 | 许可证 | 去重后模型 | 分层 | 增量价值 |
|---|---:|---:|---|---|
| [Executable Taxonomy](https://doi.org/10.5281/zenodo.19352740) | CC BY 4.0 | 13 | T2 | 属性模式、signcryption 前后对照 |
| [SecureDrop models](https://doi.org/10.5281/zenodo.21848641) | MIT | 7 | T2 | 匿名举报、安全消息、agreement/secrecy |
| [Olvid Messenger](https://doi.org/10.5281/zenodo.21811565) | CC BY 4.0 | 2 | T4 | PCS/KCI/PFS 与明确攻击结果 |
| [iMessage PQ3](https://doi.org/10.5281/zenodo.15042937) | MIT | 6 | T2 | 后量子 ratchet 与 compromise 场景 |
| [AKMA+](https://doi.org/10.5281/zenodo.14649847) | CC BY 4.0 | 2 | T2 | 5G AKMA 鉴权和隐私 |
| [V2X self-revocation](https://doi.org/10.5281/zenodo.10210425) | CC BY 4.0 | 4 | T2 | 车联网凭据撤销 |
| [BPMN Trust No Pool](https://doi.org/10.5281/zenodo.20273972) | MIT | 15 | T2 | 组合式 profile/include 与多攻击者 |
| [OpenID4VCI holder binding](https://github.com/congenial-max/OpenID4VCI_v1-1_IAE_cross-session-holder-binding-confusion_FormalSecurityAnalysis) | MIT | 5 | T1/T2/T4 | 漏洞、失败修复、两个验证修复配对 |
| [TamRL](https://github.com/MatCos/TamRL) | GPL-3.0（eval） | 38 | T1/T2 | 论文案例及 original/S/C 启发式变体 |
| [Tamgram](https://github.com/tamgram/tamgram) | MIT | 153 | T3 | 生成式/转换式模型；实验性隔离 |

新候选共形成 251 个内部唯一模型，与旧库再次去重后净增 245 个。

## 搜索过但未进入活动库

| 候选 | 处理 | 原因 |
|---|---|---|
| `benjaminkiesl/tamarin_toy_protocol` | 拒绝 | 教学玩具且未确认许可证 |
| `gohvrd/tamarin_models` | 拒绝 | 单模型、未确认许可证、增量有限 |
| `NijeboerFrank/patat-proof` | 暂缓 | 有复现说明但未确认许可证 |
| `bunny401/SPDM_Tamarin-Prover` 及 fork | 拒绝 | 许可证不清，且 fork 重复 |
| MACsec、IKEv2、学生论文类 GitHub 仓库 | 暂缓 | 许可证或上游证明证据不完整 |
| `pure-uwb/pure-models` | 暂缓 | USENIX 工件质量高，但仓库未显示明确许可证 |
| `block/buzz` MultiTenantAuth | 暂缓 | 模型和 mutation 证据较强，但本轮未完成许可证固定 |
| Looping for Good cyclic artifact | 未收录 | 主要是 Tamarin fork/非标准 cyclic 扩展，与官方源码高度重叠 |
| 受限 Zenodo IoT/Zero-Trust 工件 | 拒绝 | 文件不可公开下载，无法审计或复现 |

“暂缓”来源不会进入索引；后续只有在许可证与固定版本均可验证时才会提升。

## 清洗与可重建性

所有活动来源均登记在 `source_registry.json`。下载归档已删除，但 DOI、URL、版本和 MD5/SHA-256 仍保留，可重新下载。在线索引只接收不超过 1 MiB 的结构化 Tamarin 文件；大证明输出先提取紧凑证据再删除，避免 RAG 被证明状态文本淹没。

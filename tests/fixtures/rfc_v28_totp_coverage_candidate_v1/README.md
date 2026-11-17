# RFC 6238 TOTP：来源覆盖的分析者修订 v28

本目录由 [重建脚本](../../../tools/evaluation/prepare_rfc_v28_totp_coverage_candidate.py) 从冻结的 [v27 候选](../rfc_v27_totp_delay_window_candidate_v1/README.md)生成。原始模型输出、v27 候选和旧审核记录均保留；本版不是一次新的模型提取，也不继承旧版审核结论。冻结选段哈希为 fe86330a1ae9eff387756321604baae9eb17a1a177dabf5cc8692dbfe2e4b26b。

| 新增结构 | 来源依据 | 保留的边界 |
| --- | --- | --- |
| 两条共享密钥事实的 uses 字段 | RFC 6238 §4.2 的 TOTP = HOTP(K, T) | 只说明 K 的用途；密钥拥有者、知晓者及 R2 的部署分支仍待核对。用途采用来源文字，当前检查器因此留下两项 key.use_requires_review，不能算自动审查通过。 |
| stmt_015 → 同一时间步 OTP 相同的功能事实 | RFC 6238 §5.2 | 不推出不同时间步的 OTP 必然不同，也不代替成功后的重复 OTP 拒绝检查。 |
| stmt_021 → 可接受传输延迟窗口策略的功能事实 | RFC 6238 §5.2 | 保留 SHOULD 的建议强度；没有补造具体窗口值，验证窗口操作的时间与策略输入仍标为 unsupported。 |

重建后的草稿哈希为 371b62195f7ebe66b224543781c3003ec9341f991cba3540ed16075b4f319b8b。机械检查结果为 consistent=true、status=needs_review；仍有 10 条未映射陈述、2 条未解决陈述、1 个未选择的 R2 备选逻辑组，以及密钥可用性、用途和关系审核缺口。consistent=true 只表示没有发现明确的结构矛盾。

report.json 明确记录 independent_semantic_review=false、correct_layer1_label_issued=false、task_sufficiency_approved=false、runtime_admission_granted=false，模型、第二层和证明器调用均为 0。v27 的 29 项分析者暂认可绑定旧交接哈希，不能直接迁入本版。下一步需以新哈希逐字段审核来源解释，再检查当前建模任务是否有足够输入；在此之前不得把本目录当作正确第一层样本、LoRA 正样本或正式 A/B/C 输入。

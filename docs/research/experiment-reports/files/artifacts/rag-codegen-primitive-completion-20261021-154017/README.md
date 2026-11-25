# 三个认证建模核心的扩容与复核

本目录是独立的数据工件工作区，公共 `src/tests/manifest` 由架构 chat 管理。所有构建均使用 `frozen/` 的已登记代码快照，没有调用生成模型或启动微调。

本轮产物是 **助手筛选的探索微调数据**。`formal/train.jsonl`、`formal/validation.jsonl` 和 `formal/test.jsonl` 保持为空；未执行 Tamarin 和逐项安全证明的样本不计入 24 族 × 500 的严格目标。`human_reviewed=false` 不变。

## 数据及来源范围

- `curated-primitive-1500/`：签名挑战、MAC 挑战和单消息认证各 500 条。247 条保留旧配对，1,253 条目标相对 v5 新增且通过当前归一化去重。全部通过当前 schema、类型及有限源/目标检查，有真实宿主 RAG、完整答案和实际 tokenizer 统计。
- `legacy-description-repairs/`：另行恢复两条旧单消息样本，只修正与 `at_most_once` 声明矛盾的说明。动作计划、威胁、目标和目标代码不变。这两条是恢复，不能计为新增目标；现有独立检查器对其签名注册策略仍报告 `unsupported`。
- `pilot-30/`：每族 10 条端到端开发样本。它们与大批次中同一计划的样本属于同一训练祖先，不另加计数。
- `recorded-lean-pilot30/`：30 次真实 Lean 检查，均通过并有原始 probe、stdout、stderr、执行收据和输入绑定。复用并绑定了隔离复制的模块缓存，没有声称重新编译全部模块。这些检查不证明完整 Tamarin 轨迹或协议安全。
- `actual-mutation-evidence-v2/`：3 个正控制、18 个真实源/目标故障均被拦下。目标故障从实际修改后的文本重新解析声明，未停留在陈旧生成器元数据比对。它们是有限表示/计划一致性反例，不是协议攻击证明。

这些样本是明确作者规格的认证建模核心及语义对照，不能宣称为 500 个独立协议或完整 ISO 标准实现。变化涉及字段绑定、实际验证对象、应用贡献、方向密钥、状态生命周期和明确的本地队列/发件箱行为；改名、格式、RAG 配置不计容量。

数据只含当前两份计划和 RAG，assistant 只含代码。原始来源、父样本、协议族、审核及工具状态位于审计文件。全部已查看的材料归开发/训练，validation/test 为空，不宣称独立泛化评测。

## RAG、长度和训练边界

查询只由两份计划构造，在生成本轮标签前保存。使用宿主真实检索、既有来源隔离和完整参考单元预算处理，保留原始候选轨迹。1,500 条批次的条件分布为 1,050 正常、300 受控冗余、150 受控空上下文。

tokenizer 为本地 Qwen2.5-Coder-7B-Instruct，revision `c03e6d358207e414f1eca0bb1891e29f1db0e242`。本批总上限 16,384、输出预留 4,096。只有完整参考单元可以被移除，计划、目标和答案不截断。`loss_boundaries.jsonl` 给出 assistant-only loss 边界。不同祖先批次的输出预留可能为 6,144，合并时重新统计并按两份源计划选择预算。

针对 4090 的既有 QLoRA 候选配置与限制见 `../rag-codegen-wpa2-20261021-140821/` 的说明。新增数据继续具有接近 16k 的长序列，显存是否足够尚未实测，不能据此承诺单卡配置可直接运行。本轮没有新训练或 GPU 实测。

## 重放入口

在 `D:\sylph-tr` 中使用 PowerShell。输出目录和复核报告必须用新名称，不能覆盖封存结果：

```powershell
& .\.venv\Scripts\python.exe -X utf8 artifacts/rag-codegen-primitive-completion-20261021-154017/build_primitive.py --output reproduction-1500 --per-family 500 --pool-limit 1800 --retain-legacy
& .\.venv\Scripts\python.exe -X utf8 artifacts/rag-codegen-primitive-completion-20261021-154017/verify_primitive.py --dataset curated-primitive-1500 --report primitive-replay-new.json
& .\.venv\Scripts\python.exe -X utf8 artifacts/rag-codegen-primitive-completion-20261021-154017/run_faults.py --output mutation-replay-new
& .\.venv\Scripts\python.exe -X utf8 artifacts/rag-codegen-primitive-completion-20261021-154017/verify_merged.py --dataset artifacts/training-curated-merged-20261021-v6
```

`build_legacy_repairs.py` 和 `record_lean.py` 是本轮实际执行入口；完整首次重建应在新的同层 artifacts 工作区复制作者脚本和 frozen 源码，保持已登记外部依赖，使用新产物/缓存目录。现有 probe 和日志可只读检查，不要覆盖重建。

`evaluation_entry.py prepare` 生成相同计划的有/无 RAG 配对提示；`evaluate` 只评估明确提供的输出，不调用模型。编译器参考与模型结果分别归因；不支持的完整计划一致性/可执行性保留 unknown。当前真实模型输出为零。

## 已知缺口与失败历史

第一轮 96 条检查有真实失败，修订作者脚本后第二轮 96 条全部编译成功，其中 82 条通过有限源/目标检查，14 条因范围不支持保留。第一次反例检查在元数据一致性入口拦下，第二次另行从实际文本构造检查输入；两次都保留。

大批次保留了 269 条历史待处理记录：207 条定时泄露策略、60 条签名注册策略不在当前独立 profile 内，2 条说明措辞触发文本检查。最后两条已在 `legacy-description-repairs/` 修复并恢复到探索集，仍不具备严格资格。历史失败文件不删除，当前未解决的候选为 267 条。

Tamarin 解析、良构、覆盖全部接受步骤的实际可执行性及每项安全结果没有在本批执行，全部如实标为 `not_checked`。来源到完整标准协议的对应与严格族准入也尚未完成，24 个登记族的正式资格缺口仍为每族 500 条。不能把公共工程回归或 30 条 Lean 检查推广成全数据的安全证明。

全局新版本采用指向不可变父批次的 case 路径，训练 messages 本身完整；迁移审计材料时需要一并保留父目录及其清单。全局实数、长度分布、族容量与最终验证结论以封存 `summary.json`、`family_capacity.json` 和本目录复核报告为准。

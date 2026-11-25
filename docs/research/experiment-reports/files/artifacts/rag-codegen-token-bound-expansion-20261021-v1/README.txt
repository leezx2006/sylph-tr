本轮优先交付数据文件。独立目录内不修改公共 src/、旧数据或已有 LoRA。

主要入口：
  build.py                 源规格 → schema/编译 → 独立完整代码检查 → 实际 RAG → 实际 tokenizer → messages
  dataset-500/train.jsonl   新增动态公钥绑定训练样本（以 summary.json 实际数量为准）
  receive_merge.py          独立重验新标签并合并旧训练集，发布 latest-exploratory-dataset.json
  evaluation_entry.py       同样模型/样本在有、无 RAG 下的成对评测入口；不调用模型

复现构建（在 D:\sylph-tr，输出目录必须为新目录）：
  .venv\Scripts\python.exe -X utf8 artifacts\rag-codegen-token-bound-expansion-20261021-v1\build.py --output dataset-rebuild --limit 500

数据来源和范围：
  先写入完整 v3 需求计划与动作计划，再生成候选代码；RFC9449 是公开规范参考，目标代码为项目自编写的有限建模练习。
  保留三个完整目标、主动 Dolev–Yao 攻击者及必要的签名/收到的公钥/签名中公钥哈希比较。变化来源是明确声明的签名字段绑定与状态生命周期。
  包含可能不安全但忠实于计划的协议；未执行实际攻击搜索，因此没有伪造安全或攻击结论。
  这是同一自编写来源谱系的语义变体，不能解释成 500 个独立协议，也不计 24 族正式资格。
  所有已检查变体只在 development/train，validation/test 为空。

合同：
  模型输入只含两份计划和 rag_context；审计、来源、标签路径和验证状态不进入模型输入。
  新样本使用已封存 private540 v3 扩展（signature_key_bindings / authenticated_key_binding）。
  运行时：artifacts/rag-codegen-token-binding-integration-20261021-v1/frozen-next
  源清单 SHA256：270c0b3f1b74d1a97bb1b403fee97ebbb03f092c0e4fa5c0c961706e9b0ed51d
  公共源码未集成此扩展；推理须使用此冻结运行时或后续正式接线。旧 4586 个目标已在该运行时实际重编、字节一致。
  分发/复验须保留本仓库中引用的父目录、源/目标案例、tokenizer、RAG snapshot 与私有运行时。train.jsonl 本身可以直接复制到训练端。

质量记录：
  每条执行 schema、类型/依赖编译、独立的全部 rule/local term/formula 对应检查、实际宿主 RAG、Qwen tokenizer。
  按规范化代码和计划去重；仅更换名字或 RAG 不增加样本数。去重记录在 deduplication.jsonl。
  正常/受控冗余/空 RAG 的比例为 70%/20%/10%；完整检索响应与最终上下文均保存。
  完整参考单元可被移除以满足长度；计划、目标与答案不截断。assistant-only 边界在 loss_boundaries.jsonl。
  原生 Tamarin 解析/良构、完整可执行性、安全性质及适用 Lean 证明仍未检查。严格合格数仍为 0，不影响用户授权的探索训练导出。
  pilot-30 为一次导出字段重复导致的失败试跑，未封存也不参与计数；pilot-30-v2 才是实际成功的端到端试跑。

后续评测：
  python evaluation_entry.py prepare --dataset <数据目录> --output <新的评测输入目录>
  python evaluation_entry.py evaluate --evaluation <评测输入目录> --predictions <实际生成JSONL> --output <新结果目录>
  predictions 的格式可参考 prepare 生成的 compiler_reference_predictions.jsonl；真实模型输出须将 candidate_origin 标为 model。
  编译器参考单独归因，不冒充真实模型指标。完整执行无原生工具证据时保持 unknown/not_checked。

4090 训练准备建议（未启动训练，也未实测显存）：
  Qwen2.5-Coder-7B-Instruct，NF4 4bit QLoRA，micro batch 1，gradient checkpointing，先 1 epoch 小样实测。
  按实际最长序列选择 16384 context；不能为了 4090 方便裁掉完整答案。是否能装入 24GB 显存须实测。
  损失只监督 assistant：使用相同 tokenizer/chat template，按 loss_boundaries.jsonl 的 assistant_start_token 屏蔽先前 token（label=-100）。
  本目录与全局数据均没有自动开始训练或购买资源。

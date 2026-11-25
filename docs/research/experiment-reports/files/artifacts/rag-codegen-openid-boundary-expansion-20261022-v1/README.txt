新增98条探索性代码生成训练样本；全局v35共9229条，OpenID范围受限开发样本372条。正式合格0，完整原协议配额新增0，独立validation/test仍0。
先登记38个明确建模问题，再形成22条presentation、38条issuance、38条encrypted-response的不同计划/代码；所有样本共用一个既有公开来源和一个作者开发祖先，不宣称98个独立协议。字段遗漏、注册策略、状态生命周期和后续证明/密钥比较都保留原计划，安全目标与泄露能力没有为求证明而删除。
98次实际schema/类型/动作编译、98次既有封闭整理论独立检查、98次真实宿主RAG、98次实际Qwen分词；额外1338份错误目标在5个生成器入口禁用时全部被拒绝。没有重新开发运行时。固定547私有运行时及所有依赖必须按builder-provenance和父工件追溯。
RAG为70正常、19受控冗余、9受控空；移除了652个完整参考单元，计划、安全目标和答案均未截断。最大输入12270、答案3352、总长15408。只监督assistant；loss_boundaries.jsonl保存边界。输入只有两份计划与RAG，来源、设计问题和检查信息单独保存。
新98条没有native Tamarin解析/良构、完整接受可执行性、逐安全目标结果或Lean证据；均在strict_pending_samples，不能当作正式验收通过。既有私有PUF组件证据也未混入此处训练数。所有近似/语义变体留在development_train。
当前完整文件：artifacts/training-curated-merged-20261022-v35/train.jsonl；增量：本目录dataset-v1/train.jsonl。构建build.py --output新目录；独立检查check.py --dataset新目录 --output新检查目录。旧9131行字节前缀保持，v2计划与代码归一化摘要对9229条均唯一。没有启动服务器、训练或模型推理。
4090可先试4bit QLoRA、microbatch1和梯度检查点；本批实际序列最长15408，训练上限需覆盖完整计划与答案。显存适配尚未实测，不能因8k配置方便而截断代码或计划。

# 仓库布局与模块职责

本页描述当前实现的模块职责，并保留末尾的历史迁移记录。当前入口、源合同与示例资格见[当前入口与合同](current-contracts-zh.md)；目录相近不表示具有相同执行或验收权限。

下图以当前仓库根目录为基准，与工作站盘符无关。当前构建与验证入口见根目录 `REPRODUCING.md`；下文保留的历史迁移说明不代表其他机器上存在对应资源。

```text
sylphtr/
├── apps/benchmark-web/          Web 与本地鉴权代理
├── src/sylph_tr/
│   ├── cli.py                  命令入口
│   ├── domain/                 共享语义、MSR 类型、schema 与依赖合同
│   ├── execution/              共用预算、取消和受控进程生命周期
│   ├── runtime/
│   │   ├── api/                HTTP、鉴权、请求与就绪检查
│   │   ├── workflow/           准入、编排、重试、检索与证明控制
│   │   │   └── stages/         需求、动作、验证、修复、收尾
│   │   ├── providers/          提供器、结构化输出与调用证据
│   │   └── storage/            任务类型、持久化与恢复
│   ├── requirements/           语义解译、澄清、需求环境与文档合同
│   ├── generation/
│   │   ├── planning/           动作计划、算子契约、上下文
│   │   ├── search/             知识搜索、候选搜索与资源预算
│   │   └── repair/             局部补丁、诊断、修复策略
│   ├── compiler/               类型、作用域、调度、IR、公式与代码生成
│   ├── rag/                    检索、隔离、治理；sketches/ 是库适配代码
│   ├── verification/           Tamarin、Rule Seal、证明队列与检查报告
│   ├── acceptance/             合同、保真、证据和严格验收
│   ├── obligations/            义务图、检查者授权、证据闭包与编排
│   ├── evaluation/             实验与评分，不再收容生产服务
│   ├── training/               数据烟雾测试、V7 工件校验与可选本地候选推理
│   ├── compat/                 旧模式实现；并不等于重新允许执行
│   └── benchmark/              旧导入名兼容壳
├── tests/{unit,integration,regression,fixtures}/
├── examples/                   开发样例
├── knowledge_base/             现有知识数据，保持证据绑定路径
├── benchmarks/                 默认案例及 RAG 隔离所需清单；不含全量冻结实验
├── formal/                     形式化定义与证明，保持原址
├── configs/ constraints/ deploy/
├── tools/                      命令脚本与维护工具
├── docs/{user,architecture,development,research}/
└── .local/                     本地迁移清单与新验证结果，不纳入 Git
```

## 两层模型接口没有被省略

自然语言 → LLM 语义解译 → 需求检查与澄清 → 公开 RAG 与 LLM 动作规划 → 确定性编译 → Tamarin 分析与修复 → 独立保真审核 → 严格验收。

模块目录是职责划分，不是完整的单向依赖证明。确定性动作编译现由 `compiler/semantic_action_compilation.py` 实现，动作计划 facade 保留同一函数的重导出。共享类型、schema 与预算已下沉，需求和编译层不再导入生成、运行时或评测层；验收不再反向导入运行时。静态边界及冷启动真实编译分别核验，详见[架构整改](architecture-remediation-20261018.md)。API 继续组装依赖并拥有锁、队列、信任资源和延迟创建的 LoRA worker；没有提高原共享任务池的并行度。

API 的 `BenchmarkService` 仍持有 `ObligationService`，并向相关任务入口提供 `ObligationGuidedLangGraph`。`obligations/` 因而不是已退役的空壳。它登记有权检查者的证据、校验工件绑定并计算图义务闭包；`acceptance/strict_verdict.py` 继续依据当前任务模式、真实工具证据、精化阻断和保真资格给出最终判定。义务图闭合、用户确认或签名有效均不能独自授予安全方案接受资格。

## 兼容与源码身份

旧导入文件仅将模块名指向新模块对象，保留类、异常、补丁注入点和单例身份；不是复制实现。新业务代码直接导入所属目录。`generation/` 顶层仍有少量旧 Direct/Online 与公共辅助模块，尚未统一迁移，不应误称它们已无用途。

`source_layout.py` 列出迁移映射；运行身份同时覆盖实际实现、兼容文件和包入口。新路径不继承旧版本的证明身份；本轮没有修改旧证书或冻结哈希。源码一致性检测与内容摘要不等于端到端密码学证明。

## 历史迁移及材料恢复记录

原仓库 `C:\Users\Leezx\Documents\ChatGPT\论文B\sylph-tr-paper-b` 保留完整历史。旧 `artifacts/`、`benchmark/`、`data/`、`paper/`、`references/`、研究报告、上游下载目录和带隐藏答案绑定的 v3 库没有复制。普通构建缓存、原 `.git` 与机器密钥也没有复制。

该段记录迁移时的材料范围，不能作为当前文件是否存在的判据。后续已按原哈希恢复部分公开参考、历史证据及 V7 发布工件；实际可复核材料以 [复现指南](../../REPRODUCING.md)、分发预检和对应材料清单为准。模型缓存存在不等于可选依赖和索引完整，历史库证据也不自动成为当前任务认证。

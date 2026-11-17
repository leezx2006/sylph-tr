# 仓库布局与模块职责

本轮按职责搬迁真实实现，不新增工作流、DSL、协议库或成功判定。旧入口保持兼容，协议规则、性质和预算不因整理而变化。

下图描述主程序的模块布局；当前主程序物理目录为 `D:\SylphTR-Project`。其他工作区、资料及本轮物理迁移状态见 [总工程整理记录](workspace-consolidation-20261002.md)。旧路径通过兼容入口保留。

```text
sylphtr/
├── apps/benchmark-web/          Web 与本地鉴权代理
├── src/sylph_tr/
│   ├── cli.py                  命令入口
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
│   ├── evaluation/             实验与评分，不再收容生产服务
│   ├── compat/                 旧模式实现；并不等于重新允许执行
│   └── benchmark/              旧导入名兼容壳
├── tests/{unit,integration,regression,fixtures}/
├── examples/                   开发样例
├── knowledge_base/             现有知识数据，保持证据绑定路径
├── benchmarks/                 现有评测任务，公开性由各清单决定
├── formal/                     形式化定义与证明，保持原址
├── configs/ constraints/ deploy/
├── tools/                      命令脚本与维护工具
├── docs/{user,architecture,development}/
├── research/                   研究材料导航，不搬动冻结证据
└── third_party/                上游依赖与许可证材料
```

## 两层模型接口没有被省略

自然语言 → LLM 语义解译 → 需求检查与澄清 → 公开 RAG 与 LLM 动作规划 → 确定性编译 → Tamarin 分析与修复 → 独立保真审核 → 严格验收。

模块目录是职责划分，不是完整的单向依赖证明。当前动作计划仍兼任部分编译入口，部分接口仍经历史公共导出聚合；本轮不改变这些语义边界。API 组装依赖，runtime 持有锁、队列与信任资源，不能由叶模块重复创建。

## 兼容与源码身份

旧导入文件仅将模块名指向新模块对象，保留类、异常、补丁注入点和单例身份；不是复制实现。新业务代码直接导入所属目录。`generation/` 顶层仍有少量旧 Direct/Online 与公共辅助模块，尚未统一迁移，不应误称它们已无用途。

`source_layout.py` 列出迁移映射；运行身份同时覆盖实际实现、兼容文件和包入口。新路径不继承旧版本的证明身份；本轮没有修改旧证书或冻结哈希。源码一致性检测与内容摘要不等于端到端密码学证明。

## 不移动的材料

`artifacts/`、`knowledge_base/`、`benchmarks/`、`benchmark/`、`formal/`、`paper/`、`references/` 和旧研究文档可能被清单或证书绑定，先保持原址。顶层目录并非都已公开；不能整仓递归打包或推送。隐藏答案、密钥、本地配置和冻结实验不因重构而进入公开代码。

新研究说明进入 `research/`；旧路径由导航串联。不得为追求目录整齐修改历史成绩或认证状态。

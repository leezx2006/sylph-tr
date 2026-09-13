# 仓库布局与模块职责

本轮按职责搬迁真实实现，不新增工作流、DSL、协议库或成功判定。旧入口保持兼容，协议规则、性质和预算不因整理而变化。

下图对应本地物理目录 `D:\sylphtr`。这是选择性迁移的工作副本；原仓库与历史材料保留在 C 盘，不被删除或覆盖。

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
├── benchmarks/                 默认案例及 RAG 隔离所需清单；不含全量冻结实验
├── formal/                     形式化定义与证明，保持原址
├── configs/ constraints/ deploy/
├── tools/                      命令脚本与维护工具
├── docs/{user,architecture,development}/
└── .local/                     本地迁移清单与新验证结果，不纳入 Git
```

## 两层模型接口没有被省略

自然语言 → LLM 语义解译 → 需求检查与澄清 → 公开 RAG 与 LLM 动作规划 → 确定性编译 → Tamarin 分析与修复 → 独立保真审核 → 严格验收。

模块目录是职责划分，不是完整的单向依赖证明。当前动作计划仍兼任部分编译入口，部分接口仍经历史公共导出聚合；本轮不改变这些语义边界。API 组装依赖，runtime 持有锁、队列与信任资源，不能由叶模块重复创建。

## 兼容与源码身份

旧导入文件仅将模块名指向新模块对象，保留类、异常、补丁注入点和单例身份；不是复制实现。新业务代码直接导入所属目录。`generation/` 顶层仍有少量旧 Direct/Online 与公共辅助模块，尚未统一迁移，不应误称它们已无用途。

`source_layout.py` 列出迁移映射；运行身份同时覆盖实际实现、兼容文件和包入口。新路径不继承旧版本的证明身份；本轮没有修改旧证书或冻结哈希。源码一致性检测与内容摘要不等于端到端密码学证明。

## 留在原仓库的材料

原仓库 `C:\Users\Leezx\Documents\ChatGPT\论文B\sylph-tr-paper-b` 保留完整历史。旧 `artifacts/`、`benchmark/`、`data/`、`paper/`、`references/`、研究报告、上游下载目录和带隐藏答案绑定的 v3 库没有复制。普通构建缓存、原 `.git` 与机器密钥也没有复制。

当前源代码、测试、形式化源码、检索运行索引、嵌入模型、公开算子和 v1/v2 库材料保持原有相对路径。补齐了服务案例引用的公开漏洞模型及治理索引绑定的 `benchmarks/effectiveness/verifier-search-repair-v1.json`，未改变其字节或校验要求。库内证据不是本工作区的新认证，历史复现实验仍可能需要原仓库。新运行输出在本目录创建，旧信任根和任务资格不会自动继承。

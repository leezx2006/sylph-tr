# 开发入口

新增生产代码按 [模块职责](../architecture/repository-layout-zh.md) 放置，避免继续向旧 `benchmark/` 和 `generation/` 平铺实现。

[联合约束与局部证据更新](joint-local-evidence.md) 说明操作—环境更新、状态投影、诊断及未证明边界。

[编译器双向迹改造 V4](canonical-bisimulation-v4.md) 说明已接入的签名 MSR 核心双向证明、实际候选检查和仍未闭合的源 DSL/官方 Tamarin 义务。

测试目录按主要职责划分；一个文件可能同时含多个层次，不能只凭目录判断是否会调用外部工具。测试数据仍在 `tests/fixtures/`，独立假验证器仍在 `tests/fake_tamarin.py`。

```powershell
python tools/testing/run_test_group.py check
python tools/maintenance/check_repository_layout.py tests/integration/test_repository_layout.py -q
python -m sylph_tr --help
```

`check_repository_layout.py` 在测试主进程增加隐藏答案读取拒绝，不是通用子进程沙箱；只运行审查过的离线测试。真实 Tamarin、LLM 与依赖下载必须另行明确安排，不能把固定响应测试说成模型实验。

迁移工具位于 `tools/maintenance/`，只用于本次机械变换，不是服务启动前置步骤；已存在新实现时会拒绝重复运行。实际工作区与 HEAD 可不同，复现需绑定本轮源码清单，不能只记录 HEAD。

源码变化后需重新启动服务才能加载；本轮不自动切换常驻服务。

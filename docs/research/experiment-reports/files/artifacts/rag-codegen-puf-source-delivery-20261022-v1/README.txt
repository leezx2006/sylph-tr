本批推进登记的 puf-mutual-authentication 族，保留作者仓库 MIT 许可及固定提交 d91eda01515eade83e2a68cf38297ec594bc8c92。
4 个完整原始模型通过真实 Tamarin 解析。弱 PUF 的 12 条规则、1 条原有限制、3 项原有性质保留；原有 Sanity、Secrecy_A、MutualAuthentication_A 均实际 verified。
给 10 个诚实步骤增加新鲜动作观测，只增加一个接受路径引理，未增加限制或削弱 BreakPUF/RevealCRP。完整十步见证和观测模型原有三项性质均 verified。独立检查逐项对比整份规则、私有函数可见性、消息、全部性质和限制。
9 项当前回归及 18 个不同错误整模型检查通过，含公开化 PUF、修改泄露接口、改变身份绑定、删除步骤等。源码解析器在新目录复制重建后 9 个文件逐字节相同。
这些是来源候选，尚无符合现行 v3 的 PUF 计划对。实际现行 schema 和动作编译器分别拒绝 PUF 声明与求值操作，Lean 也未支持此转译。因此训练、验证、测试文件均为空，新增训练数及正式数均为 0；全局仍为 9,131 条探索数据。
强 PUF 和含噪声模型的安全性质没有运行；含噪声等式尚不受本源码解析器支持。原始 Sanity 不能单独当作完整执行证据，本批完整十步结果来自单独引理。
source-token-counts.json 只统计实际源代码 token，未冒称完整 v3 输入或 4090 显存实测。source-adaptation-gap 合同是待实现设计，不是现行 v3 需求计划。
重放核验可运行 scripts/verify_delivery.py（依赖当前原仓库和冻结工具模块）。构建脚本快照保留原目录约定；需要复建源码读取器时，把 scripts/prepare.py 放入 artifacts 下一个新的空目录执行，再对比读取器及源文件摘要；不覆盖已有交付。原生运行依赖 external-runtime-bindings.json 中的大型本地 VM 资产，它们不在本压缩包中。
未进行模型调用、训练、服务器或隧道操作。目标仍是 24 个原登记族各 500 条正式合格数据，本批没有宣称达标。

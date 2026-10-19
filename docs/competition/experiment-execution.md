# 当前实验执行与恢复

入口为 `tools/evaluation/run_current_experiments.py`。它调用现有需求展开、
canonical 编译、独立 lowering、修复合同、证书检查及 semantic-action 验证链，
不提供另一套编译器或验收规则。它不执行 LoRA 或其他模型推理。

## 当前清单与对照

`freeze` 生成闭合版本 `sylph-tr.current-experiments/2`，包含 18 行：

| 分组 | 行数 | 实际干预与测量 |
| --- | ---: | --- |
| offline/canonical | 6 | 当前公开正例、不签 challenge 的负例，以及编译偏离、比较遗漏、条件泄露和伪造能力阻断例。 |
| offline/transcript-repair | 4 | 同一冻结需求下，合法计划与遗漏 challenge 的错误计划，各自比较修复关闭/开启；合法输入不应被修改，错误输入仅允许冻结模板纠错。 |
| lean/certificate-search | 6 | 从实际编译/lowering 得到的状态构造合法、已封口未绑定变量、尚未封口未绑定变量三种静态前缀；各自比较证书门关闭/开启。两组都执行同一最终 Lean 静态检查。 |
| tamarin/target-model-analysis | 2 | 原始公开正例和不签 challenge 的协议负例。检查执行性和全部安全目标，不创建确认、审核资格或最终接受。 |

证书实验的静态变异不是实际协议攻击。开启证书门时，只有已有独立 Lean
核验可以授权已封口错误的剪枝；草稿中的开放义务必须保留。它不测量部分知识图枚举、
搜索完备性或任意协议的速度。配对计数和带测量开销的耗时按原值记录，不预设加速。

全部 18 行仍只属于一个 SignedChallenge 开发协议家族。其它公开来源的描述没有
因此成为已编码、已支持或隐藏评测样本。`inventory` 逐个登记所有 evaluation CLI；
历史实验和专用开发入口不会被自动混入当前分母。资源缺失检查使用现有
`tools/testing/check_historical_resources.py`，不生成替代原件。

原先 12 行模型比较草案中的动作修复消融不能由固定合法计划的代码生成触发。
当前清单把修复实验移到动作阶段。未来模型接口只登记同一输入下的直接代码提案和
候选检查比较，执行状态是 `deferred_server_and_authorization`，没有用替身填充模型效果。

## 离线执行

在已安装项目的虚拟环境、仓库根目录运行。每次选择新的冻结和运行目录：

```powershell
python tools/evaluation/run_current_experiments.py inventory --output artifacts/experiment-readiness-NEW/entries.json
python tools/evaluation/run_current_experiments.py freeze --output artifacts/experiment-readiness-NEW/frozen
python tools/evaluation/run_current_experiments.py dry-run --plan artifacts/experiment-readiness-NEW/frozen/plan.json
python tools/evaluation/run_current_experiments.py run --plan artifacts/experiment-readiness-NEW/frozen/plan.json --output artifacts/experiment-readiness-NEW/run --profiles offline --max-trials 2
python tools/evaluation/run_current_experiments.py resume --plan artifacts/experiment-readiness-NEW/frozen/plan.json --output artifacts/experiment-readiness-NEW/run --profiles offline
python tools/evaluation/run_current_experiments.py verify --output artifacts/experiment-readiness-NEW/run
```

`--max-trials` 只暂停调度，不缩小分母或重置预算。未选择分组为 `not_selected`，
选中但未执行为 `not_executed`。不支持和预期结构拒绝可以满足对应阶段的测试期望，
仍不能被记录为安全验证成功。unknown、超时、取消、预算耗尽和工具错误不会满足负例期望。

使用 `--profiles lean` 可运行六个真实 Lean 静态对照；固定工具链见
`formal/lean-toolchain`。Windows 可显式设置 `SYLPH_TR_LAKE_PATH` 为已有 Lake WSL 适配器。
缺失工具、失败回执或取消直接失败，不切换为 Python oracle。

## 资源、取消与身份

当前只允许顺序执行。每行、整个清单都使用 `execution.budget` 的同一预算栈；
Tamarin 在实际调用边界预留次数，启动失败也不退款。规则封口、良构检查和各 lemma
都计入调用额度。上限固定为每证明案例 12 次、整个清单 24 次；单调用 120 秒、
每证明案例 600 秒、整个运行累计 3600 秒。模型调用额度为零。

真实 Tamarin 的硬内存配置为每子进程 4 GiB 地址空间上限，进程组 RSS 另有轮询终止保护；
后者不等于 cgroup 的瞬时整组硬上限。宿主 RSS 采样为 20 ms，记录方法和采样器版本，
不包含不可见的 WSL 来宾内存。未测量的值保持空，不能当作零。
Lean 检查复用既有的调用超时、所有权和清理传输；本轮不从 Lean 编译通过推导
WSL 的硬地址空间限制有效，也不把上述 Tamarin 资格授予 Lean。

```powershell
python tools/evaluation/run_current_experiments.py cancel --output artifacts/experiment-readiness-NEW/run
```

取消传入现有工具执行链；取消发生在身份探针期间时，结束探针后不会启动协议子进程。
真实运行遇到未知、失败、取消或身份漂移停止调度。暂停恢复保留已执行记录和全部已花预算。
同一输出目录有 OS 独占锁，重复执行必须显式使用 resume。

第2版计划绑定包源码、Lean 源码、公开输入、执行脚本、pyproject/核心及测试依赖合同，
以及宿主 Python 解释器/可发现共享库字节、系统身份、核心依赖与采样器版本元数据。
上述配置或运行时变化会使旧计划失效；迁移到服务器需要重新冻结。版本元数据不等于
完整依赖包内容审计，操作系统、标准库、安装包内容和本机账户仍在可信基内。
实际 Lean 检查另绑定工具、
compiled olean 和 transport；真实证明另绑定 Tamarin/Maude 字节、版本及执行环境。
工具或来源变化后必须重新冻结，不能只修改旧摘要。

宿主记录使用 HMAC，密钥及最新预算检查点在 `.local/experiment-state/`，不放进公开证据包。
输出目录复制到另一位置不能得到本机恢复资格。回滚一份旧但签名有效的检查点会被私有
最新检查点拒绝。这个机制信任宿主账户和执行代码，不抵抗能够读取本机密钥的管理员，
更不是协议安全证明。跨机器分享只能作为标注来源的观察回放，不能自动取得证明复用资格。

`reconcile --output RUN` 可以恢复私有最新检查点的发布，并核验已写入但尚未登记的
宿主签名终结记录。纯离线试验中断按失败登记，保留部分工件并保守扣除该行全部时间额度。
外部工具试验中断且没有终结记录时继续阻断，不能因为锁已释放就假设子进程已经退出。
保留实际工具工件、调用预留和输出；必须核实进程回收后才能处理未完成尝试。
不能删除输出、重置额度后把它算作原实验的一次正常恢复。

## Linux 与本机资格

原生 Linux 的真实 `tamarin-prover` 与已识别 WSL 适配器现在都使用同一个 Linux
监督器。必须通过实际 bytearray 和 mmap 分配拒绝探针，才承认地址空间限制有效。
原生 Windows 的轻量测试程序仍只有原有的有界输出和生命周期行为，不能冒充 Linux 证明环境。

```powershell
python tools/evaluation/run_current_experiments.py preflight --tamarin PATH_TO_TAMARIN
```

这个命令只做版本、字节及资源能力探针，不运行协议证明。Linux 需要已有的
Tamarin 1.12.0、Maude 3.2.1、当前 Lean，以及允许 `RLIMIT_AS` 的实际执行环境。
不用注册的 WSL 版本号替代运行能力；不自动关闭/转换发行版、重启或安装工具。

本轮本机探针仍返回 `proof.runtime_unsupported`：硬地址空间限制未得到实证。
原生 Linux 适配的单元回归不代表已在将租赁的服务器完成真实资格验证。

## 真实证明授权与结论

`tamarin` 分组必须同时满足当前资源探针、固定计划/工具身份和单独批准的授权文件。
授权文件由操作人依据审阅后的计划提供，包含 schema、plan SHA、tool identity SHA、
两条证明 trial ID、完整 global limits、tool policy、scope=`public_declared_model_analysis_only`
以及 approved=true。dry-run 和 freeze 不创建批准文件。
同一授权在宿主私有登记中只能属于一个运行；另建输出目录不能重复消费该额度，
原运行恢复仍使用已记录的累计预算。该登记信任本机账户，与签名记录采用相同威胁边界。
授权校验与记账使用同一规范 JSON 身份，并保留数字和布尔的精确类型；
`true` 改成 `1`、`24` 改成 `24.0` 会被拒绝。合法 JSON 的键顺序或空白变化
不会产生新的授权，不能借此重新取得调用额度。

它只是公开给定模型分析的执行授权，不是用户对原始协议需求的确认。尚未确认的草案
不得进入生产确认流程，也不会取得独立审核或最终接受。真实证明成功仍不关闭源 DSL、
官方 Tamarin 语义、认证公式转移或自然语言保真义务。具体
`typed_signature_key_identity.concrete_refinement_unproved` blocker 保留。

实验汇总记录各阶段结果，`accepted=false`；严格结论只能由现有独立验收入口计算。
没有运行真实协议实验、模型调用或现场服务器验证时，分别报告未执行。

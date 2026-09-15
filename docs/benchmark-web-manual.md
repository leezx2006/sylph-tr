# Sylph-TR Benchmark Console 使用手册

> 历史说明：本文记录旧版四区 Benchmark Console，仅用于解释遗留评测界面。
> 当前 Typed DSL 工作台、统一生成链和部署方式以
> [`current-user-manual.md`](current-user-manual.md) 为准。

## 1. 手册范围

Sylph-TR Benchmark Console 是 benchmark 的浏览与分析前端。它用于：

- 查看当前固定基线；
- 理解三层验证链；
- 浏览协议家族、安全性质和最小漏洞变体；
- 检测 Oracle VM 上的 API、Sylph-TR、Tamarin 与 benchmark 语料；
- 直接上传任意 `.spthy` 或模块化 `.zip` 做通用 Tamarin 检查；
- 对实现指定 Action 接口的 LLM 输出执行 Benchmark 三层评测；
- 运行完整语料自检并自动加载结果；
- 导入已有运行报告并重新展示指标，作为离线备用；
- 生成可复制的本地 benchmark 命令。

在线控制台通过本机 `http://127.0.0.1:8788` 连接 Oracle VM 中的
Benchmark API。Tamarin 仍在 VM 内执行，浏览器只负责上传受限候选文件、提交
白名单参数、查询状态和展示报告。若 VM 或 API 没有运行，报告导入和命令生成器
仍可离线使用。

## 2. 访问方式

私有部署地址：

[Sylph-TR Benchmark Console](https://sylph-tr-benchmark.leezx9006.chatgpt.site)

该地址当前使用仅所有者可访问的发布方式。如果页面提示无权访问，请确认浏览器
登录的是拥有此站点权限的 OpenAI 账号。

本地开发版本位于：

```text
apps/benchmark-web/
```

本地启动需要 Node.js 22.13 或更新版本：

```bash
cd apps/benchmark-web
corepack enable
corepack install
pnpm install --frozen-lockfile
pnpm run dev
```

默认开发地址通常为 `http://localhost:3000/`。如果端口被占用，开发服务器会
打印实际使用的地址。

## 3. 页面结构

页面从上到下分为四个主要区域：

1. 总览与固定基线；
2. 三层证据链；
3. 协议语料；
4. 运行台。

顶部导航中的“总览”“协议集”“运行台”会滚动到相应区域。

## 4. 总览区域

### 4.1 固定基线

页面初次打开时显示 2026-07-27 Oracle VM 的固定验收结果：

- 13/13 验证目标通过；
- 7/7 参考模型通过；
- 6/6 漏洞变体被识别；
- 26/26 可达性 obligations 验证成功；
- 20/20 安全性质 verdict 与 oracle 一致；
- 56/56 语义约束与预期一致；
- 全链通过率、ADR 和 SC 均为 100%。

右侧圆形区域显示当前全链通过率。候选评测完成或导入已有报告后，这里的数字会
替换为当前结果。

### 4.2 四个核心数字

| 指标 | 含义 |
|---|---|
| 验证目标 | 完整通过四层流水线的目标数 / 总目标数 |
| 可达性 | 被证明可达的 exists-trace obligations / 总可达性 obligations |
| 性质裁决 | 与 oracle 预期一致的性质 / 总性质数 |
| 语义契约 | 与契约预期一致的结构和数据流约束 / 总语义约束 |

## 5. 四层证据链

### 第一层：语法与良构

对应 `syntax_wellformed`，检查：

- Tamarin 语法；
- 变量绑定、fact 元数和其他良构条件；
- 模块化 include 闭包；
- 路径穿越与非安全 include；
- evaluator 保留的 `SylphTR_` 前缀。

### 第二层：隐藏可达性

对应 `executability`。评测器向候选模型的隔离副本注入 evaluator 持有的
`exists-trace` lemmas，确认协议中的关键正常路径确实能够执行。

如果第一层失败或结果未知，第二层不会继续执行。

### 第三层：安全性质 Oracle

对应 `property_verification`。评测器注入隐藏的 all-traces lemmas，将 Tamarin
得到的 `verified` 或 `falsified` 与 oracle 对照。

第三层不是把所有 `verified` 都视为正确。对于已知漏洞变体，找到攻击并得到
`falsified` 才是正确结果。

### 第四层：语义契约

对应 `semantic_fidelity`。评测器解析候选规则、事实和项，核对密码学 builtin、
新鲜值来源、一次性状态是否线性、身份与 nonce 是否进入签名载荷，以及秘密或
长期密钥是否被直接送入 `Out`。每条约束都会展示预期布尔值、实际布尔值、
匹配状态和诊断证据。

第四层不额外启动 Tamarin 证明，因此通常很快；它补充前三层无法回答的
“候选是否仍在实现同一个协议”问题。

## 6. 协议集

### 6.1 筛选与搜索

协议表上方支持以下性质筛选：

- 全部；
- 机密性；
- 认证性；
- 抗重放；
- 密钥协商。

搜索框可按中文名称、案例 ID、密码学原语或漏洞变体名称过滤。

### 6.2 选择案例

点击协议行后，右侧详情面板会显示：

- 案例名称与 ID；
- obligation 数量；
- 安全参考模型状态；
- 漏洞变体名称；
- 变体引入的最小缺陷；
- 变体 ID；
- action fact 和安全性质数量；
- 当前导入报告中与此案例有关的记录数。

### 6.3 当前六个协议家族

| 案例 | 密码学原语 | 主要目标 | 漏洞变体 |
|---|---|---|---|
| `shared_key_message` | 对称加密 | 消息机密性、接收真实性 | 明文泄露 |
| `one_time_challenge` | 对称加密 | 响应对应性、抗重放 | 线性状态改为持久状态 |
| `signed_identity_binding` | 数字签名 | 双方身份绑定 | 接收方身份移出签名 |
| `signed_dh_binding` | DH + 数字签名 | 会话密钥协商 | 发起方 share 移出签名 |
| `public_key_encryption` | 非对称加密 | 消息机密性 | 私钥泄露 |
| `password_challenge` | 哈希 | 口令机密性、响应真实性 | 口令泄露 |

`public_key_encryption` 不声称发送者认证，因为任何知道公钥的人都能构造新的
密文。这个案例只验证公钥加密实际能够保证的机密性边界。

## 7. 连接 Oracle VM 后端

### 7.1 检测完整链路

1. 启动 Oracle VM；
2. 打开前端“运行台”；
3. 保持默认 API 地址 `http://127.0.0.1:8788`；
4. 点击“检测后端连接”。

检测成功时，页面会显示“已连接”，并分别给出四项结果：

| 检测项 | 含义 |
|---|---|
| API | 浏览器能够访问 VM 内的受限 HTTP 服务 |
| Sylph-TR | 后端能够加载当前 Sylph-TR 版本 |
| Tamarin | `tamarin-prover` 存在并能返回版本 |
| Benchmark 语料 | `oracle.yaml` 等案例契约可以加载 |

四项全部通过才表示前端到真实验证环境的链路完整。

### 7.2 先选择检查模式

运行台提供两种用途不同的模式：

| 模式 | 适用输入 | 实际检查内容 |
|---|---|---|
| 通用检查（默认） | 任意 Tamarin 协议 | 语法、良构、候选代码自行声明的 `exists-trace` 与 all-traces lemma |
| Benchmark 任务评测 | 为某个 Sylph-TR benchmark 任务生成的代码 | 语法良构、隐藏可达性 lemma、隐藏安全 Oracle |

通用检查不要求候选实现任何固定 Action fact，也不会把一个无关案例的隐藏
Oracle 套到候选上。若候选没有声明某类 lemma，页面会显示“未声明”；这只表示
没有可检查的性质，不能据此断言协议安全。

Benchmark 任务评测要求先选择案例。页面会显示该案例的 Action 接口，例如
`shared_key_message` 需要：

```text
MessageSecret/1
Sent/3
Received/3
```

只有候选的 Action fact 与接口匹配，隐藏 lemma 才能表达并检查该任务的正常路径
和安全目标。一个本身正确、但使用 `ALearns/3`、`BLearns/3` 等其他接口的协议，
不属于 `shared_key_message` 的合格候选；应先使用通用检查，而不是把接口不匹配
误读为“协议错误”。

### 7.3 上传并运行

1. 选择“通用检查”或“Benchmark 任务评测”；
2. 点击“选择代码”，或把文件拖入上传区域；
3. 如果选择任务评测，再选择对应案例并核对页面展示的 Action 接口；
4. 选择每次 Tamarin 调用的超时和并发数；
5. 点击“开始通用检查”或“开始任务评测”。

支持两种候选布局：

- 单文件 `.spthy`：前端会把它映射为所选案例的候选入口；
- 模块化 `.zip`：ZIP 根目录必须有 `main.spthy`。如果 ZIP 只有一个
  `.spthy` 文件，后端会把它作为入口；也允许所有文件外面有一层同名目录。

页面会依次显示上传、排队、Tamarin 验证和完成状态。后端返回的 `summary.json` 与
`per_case.jsonl` 会自动进入总览和协议详情，无须先生成报告再拖回前端。

评测结束后页面会自动定位到“评测结果”，其中包含：

- 最终判定和全链通过率；
- 语法与良构、可达性 lemma、安全性质 lemma/Oracle 三项分数；
- 每个案例或漏洞变体的独立结果；
- 三个 stage 的状态、耗时和诊断；
- 每条 obligation 的预期 verdict、实际 verdict、证明步数和是否匹配；
- 对未通过 stage 和不匹配 obligation 的汇总修复提示。

完整语料自检会在结果区左侧列出所有目标。点击案例即可切换右侧证据；单份候选
评测会直接展开该候选的全部证据。

通用检查不绑定案例。任务评测中的候选代码必须对应所选案例要求的 Action facts
和语义契约。文件名不必等于案例 ID；真正的映射由“对应 benchmark 案例”选项
决定。

### 7.4 运行完整语料自检

“运行语料自检”使用仓库自带的参考模型和可选漏洞变体，目的是检查 benchmark
与 Tamarin 环境本身，不是评测 LLM 生成代码。可在右侧设置“包含漏洞变体”、
并发数和超时，然后点击该按钮重新运行固定语料。

### 7.5 上传与执行安全边界

- 候选文件最大 5 MiB；
- ZIP 最多 64 个文件，且只允许 `.spthy`；
- 拒绝路径穿越、绝对路径、符号链接和加密 ZIP；
- 浏览器不能传入服务器路径、命令、输出目录或任意 Tamarin 参数；
- 每个任务使用独立目录，任务结束后删除上传源码；
- `summary.json`、`per_case.jsonl` 和诊断日志保留在 VM 的 artifacts 目录；
- API 同一时间只运行一个任务，避免多个 Tamarin 批次耗尽 VM 内存。
- Web 执行端将 Tamarin derivation check 内部上限设置为 30 秒；如果仍然超时，
  结果记为“未知/超时”，不会再误报为“良构错误”。

### 7.6 手动启动 API

如果 VM 中的后台服务没有启动，可以在仓库根目录运行：

```bash
sylph-tr benchmark serve \
  --host 0.0.0.0 \
  --port 8788 \
  --repository-root . \
  --cases benchmarks/sylph_tr_legacy/cases \
  --tamarin ~/.local/bin/tamarin-prover
```

VM 使用 NAT 时，还需要把宿主机 `127.0.0.1:8788` 转发到虚拟机
`8788` 端口。仓库提供的 VM 安装会注册
`sylph-tr-benchmark-api.service` 自动启动该服务。

## 8. 导入运行报告

### 8.1 支持的文件

作为离线备用，运行台支持导入两个报告文件：

- `summary.json`；
- `per_case.jsonl`。

点击“导入已有报告（备用）”选择文件。

当前不直接导入 `results.csv` 或 `logs/*.log`。

### 8.2 两种文件的区别

导入标准 `summary.json` 后：

- 顶部汇总数字会更新；
- 三层百分比会更新；
- 页面会显示导入文件名。

导入 `per_case.jsonl` 后：

- 前端从逐案例数据重新计算汇总；
- 协议列表会反映参考案例是否通过；
- 案例详情会显示相关导入记录数；
- ADR、PSR、VRA 等指标会根据 obligation 数据重新计算。

如果一个自定义 JSON 同时包含 `summary` 和 `results` 数组，前端也会读取
`results` 作为逐案例数据。

### 8.3 数据处理边界

报告解析完全发生在当前浏览器中：

- 不会把报告上传到服务器；
- 不会写入数据库；
- 不会修改本地报告；
- 刷新页面后恢复为固定基线。

因此导入功能适合查看可能包含本地路径和运行诊断信息的报告，但仍建议不要向
不受信任的网站提供敏感文件。

### 8.4 导入失败

出现“无法识别这个文件”时，依次检查：

1. 文件扩展名是否为 `.json` 或 `.jsonl`；
2. `summary.json` 是否包含数字字段 `total_cases` 和 `passed_cases`；
3. `per_case.jsonl` 是否每行都是独立且有效的 JSON；
4. 文件是否为空或被截断；
5. 是否误选了 `results.csv` 或原始 `.log` 文件。

## 9. 命令生成器

运行台右侧用于生成单行 CLI 命令。单行格式可以直接用于 PowerShell、CMD
和 Bash。

### 9.1 包含漏洞变体

打开“包含漏洞变体”后，命令增加：

```text
--include-variants
```

此模式用于 benchmark 自检，会同时运行参考模型和仓库中的漏洞变体。

`--include-variants` 不能与 `--candidates` 一起使用。评测 LLM 生成结果时需要
关闭变体自检，并手动添加 `--candidates`。

### 9.2 并发数

- `1`：最稳定，建议 Oracle VM 或内存较小的环境使用；
- `2`：适合普通开发机；
- `4`：速度更快，但同时运行多个 Tamarin 进程会占用更多内存。

### 9.3 超时

可选择 60、120、180 或 300 秒。该值是每次 Tamarin 调用的 wall-clock
上限，不是整批 benchmark 的总时间上限。

复杂协议证明不完整时可以增加超时，但增加超时不能修复不可终止的证明策略或
错误模型。

### 9.4 严格退出状态

生成的命令默认包含：

```text
--fail-on-case-failure
--fail-on-unknown
```

- oracle 不匹配或案例失败时，命令返回退出码 1；
- timeout、工具错误或无法判定时，命令返回退出码 2；
- 全部通过时返回 0。

这些选项适合 CI 和正式基线验收。

## 10. 推荐工作流

### 工作流 A：查看当前基线

1. 打开控制台；
2. 在总览确认 13/13；
3. 查看三层验证比例；
4. 进入“协议集”；
5. 逐个选择协议，阅读参考模型目标和最小漏洞；
6. 用性质筛选检查 benchmark 覆盖范围。

### 工作流 B：检查一份任意 Tamarin 代码

1. 打开“运行台”并检测后端连接；
2. 保持默认“通用检查”；
3. 上传 `.spthy` 或模块化 `.zip`；
4. 点击“开始通用检查”；
5. 先看语法与良构，再看候选自行声明的 lemma；
6. 对显示“未声明”的性质补充 lemma 后再运行。

### 工作流 C：评测一份 Benchmark 任务输出

1. 打开“运行台”；
2. 点击“检测后端连接”，确认四项均为绿色；
3. 切换到“Benchmark 任务评测”；
4. 选择代码应回答的案例，并核对 Action 接口；
5. 上传生成的 `.spthy`；模块化输出则打包为 `.zip`；
6. Oracle VM 建议并发数选择 1，超时选择 180 秒；
7. 点击“开始任务评测”；
8. 根据失败 stage 区分语法、接口/可执行性或安全性质问题。

### 工作流 D：重新运行完整语料

1. 检测后端连接；
2. 保持“包含漏洞变体”开启；
3. 点击“运行语料自检”；
4. 等待 13 个参考/变体目标完成；
5. 比较新结果与固定基线。

后端不可用时，可以使用等价命令：

```bash
sylph-tr benchmark run benchmarks/sylph_tr_legacy/cases --include-variants --timeout 180 --jobs 1 --output-dir artifacts/benchmark-console --fail-on-case-failure --fail-on-unknown
```

### 工作流 E：批量评测 LLM 生成结果

前端适合逐份交互评测。批量实验应先把生成模型整理为评测器支持的布局：

```text
runs/model-output/<case_id>.spthy
runs/model-output/<case_id>/main.spthy
runs/model-output/<case_id>/reference.spthy
```

同一个案例只能存在一种入口布局。然后运行：

```bash
sylph-tr benchmark run benchmarks/sylph_tr_legacy/cases --candidates runs/model-output --timeout 180 --jobs 1 --output-dir artifacts/model-run --fail-on-unknown
```

生成模型通常不会全部通过，因此探索阶段可以暂时不使用
`--fail-on-case-failure`；在 CI 或正式比较实验中应启用。

## 11. 指标解释

| 指标 | 解释 |
|---|---|
| PR | 被 Tamarin 成功解析的案例比例 |
| WFR | 同时通过语法与良构检查的案例比例 |
| ER | 所有 mandatory 可达性 obligations 均验证成功的案例比例 |
| VRA | 先计算每个案例的 property oracle 匹配率，再对案例取平均 |
| PSR | 预期为 `verified` 的性质中，实际证明成功的比例 |
| ADR | 预期为 `falsified` 的性质中，实际发现攻击的比例 |
| SC | 逐案例语义约束匹配率的宏平均 |
| 全链通过率 | 四个 stage 全部通过的案例比例 |

查看 LLM 生成能力时，不应只看 PSR：

- PSR 高但 ADR 低，可能说明评测器或模型倾向于“证明一切”；
- ADR 高但 ER 低，可能只是生成了不能正常执行的死协议；
- PR 高但 VRA 低，说明语法能力已具备，但协议语义或安全性质仍有问题。

## 12. 常见问题

### 为什么点击“检测后端连接”显示未连接？

依次确认：

1. Oracle VM 正在运行；
2. VM 内 `sylph-tr-benchmark-api.service` 状态为 active；
3. VirtualBox 已将宿主机 `127.0.0.1:8788` 转发到 VM 的 8788 端口；
4. 浏览器中的 API 地址仍是 `http://127.0.0.1:8788`。

前端不会在边缘 Web 环境执行 Tamarin。浏览器通过本机端口访问 VM，实际
Python pipeline 和 Tamarin 进程始终留在 VM 内。

### 为什么导入 `summary.json` 后案例行没有全部变化？

标准 `summary.json` 只有汇总，没有逐案例状态。需要导入
`per_case.jsonl` 才能更新协议行和案例记录数。

### 为什么刷新页面后导入结果消失？

这是当前版本的隐私设计：导入数据只保存在页面内存，不写入浏览器持久存储或
服务器。

### 上传的候选代码会保存在哪里？

代码只暂存在 VM 的独立任务目录，任务结束后自动删除。评测报告和日志保留在
VM 的 artifacts 目录用于复现和排错；前端刷新后不会自动恢复历史任务。

### 为什么 ZIP 被拒绝？

确认压缩包不超过 5 MiB、文件数不超过 64，并且内部只有 `.spthy` 文件。
模块化工程根目录应包含 `main.spthy`；不要包含绝对路径、`..`、符号链接或
加密条目。

### 为什么攻击发现率显示为破折号？

导入结果中没有任何预期为 `falsified` 的性质时，ADR 的分母为零，因此前端显示
“—”，而不是错误地显示 0% 或 100%。

### 为什么命令运行后提示找不到 Tamarin？

确认 `tamarin-prover` 位于 `PATH`，或者在命令中增加：

```text
--tamarin /absolute/path/to/tamarin-prover
```

### 为什么案例显示 CHECK？

这表示导入的逐案例记录中，对应参考案例的 `overall_outcome` 不是 `passed`。
应查看：

```text
artifacts/<run>/per_case.jsonl
artifacts/<run>/logs/<case_id>.log
```

判断是语法失败、可达性失败、oracle 不匹配、语义契约不一致还是未知结论。

## 13. 当前限制与后续方向

当前版本不包含：

- 暂停或取消正在运行的 Tamarin 作业；
- 实时 stdout/stderr 日志；
- 攻击轨迹图形化；
- 多次运行的持久化对比；
- 用户与项目级权限；
- `results.csv` 的可视化导入。

下一版可以优先增加任务取消、逐 stage 进度、日志流和历史运行对比。

## 14. 相关文档

- [Benchmark 协议语料与漏洞变体](benchmark-corpus.md)
- [四层验证与评测说明手册](validation-manual.md)
- [Benchmark 总体设计](benchmark-design.md)
- [前端开发说明](../apps/benchmark-web/README.md)

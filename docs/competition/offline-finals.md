# 密码技术竞赛决赛：离线运行与验收

面向团队提供的 11 月 26 日、现场不可联网的条件。这里不是赛事官方规则，也不沿用旧信息安全作品赛指南作为本届要求。

## 本地模式与启动

现有启动入口新增 `production` 和 `Offline` 选项，默认开发入口保持兼容。离线模式使用同一后端与编译检查链，只开放公开准备、历史摘要和取消。
它不是完整生成/证明模式，也不是操作系统网络沙箱。模型、LoRA、检索初始化、证明任务、重试、恢复分发及外部证据回调均被 HTTP 白名单阻断。
健康检查不启动模型、不执行 Lean/Tamarin，不探测向量资源；`degraded` 表示能力受限，不能改成“全部就绪”。公开草案不因准备或回放取得确认资格。

在已固定的参赛目录运行，不要从仍在修改的开发目录演示：

```powershell
$demoRoot = (Get-Location).Path
$py = Join-Path $demoRoot '.venv/Scripts/python.exe'
$node = Join-Path $demoRoot '.local/node/node.exe'
& $py tools/environment/console_build.py build --node $node
powershell.exe -NoProfile -ExecutionPolicy Bypass -File tools/environment/start_local_console.ps1 -Python $py -Node $node -RuntimeProfile core -Mode production -Offline -CheckOnly
powershell.exe -NoProfile -ExecutionPolicy Bypass -File tools/environment/start_local_console.ps1 -Python $py -Node $node -RuntimeProfile core -Mode production -Offline
```

构建只使用已安装的本地 vinext，不执行依赖安装。`console-build.json` 绑定前端源码、锁文件、产物和 Node 二进制；源码、产物或 Node 改变后启动失败，须显式重建。它是完整性记录，不是受信编译证明。
生产启动核对拥有的端口、API liveness、首页以及全部生成 JS/CSS 的 HTTP 响应与实际字节；这不代表协议严格接受。
当前 vinext 0.0.50 的 Windows 静态缓存使用反斜杠，导致 HTML 返回 200 而脚本 404。`start_node_console.mjs` 保留原 HTTP 服务，仅规范化缓存键，并拒绝别名碰撞、隐藏构建元数据和未经复核的新版本。第三方包未改写；这项兼容适配不能表述为官方发行版已修复。
可指定 `-FrontendPort 3300 -BackendPort 9788`，两个端口必须不同。停止入口读取本目录的进程身份记录，不按端口杀进程。

## 三个固定案例和一个修复对照

```powershell
& $py tools/evaluation/prepare_competition.py prepare --output artifacts/finals-public-NEW
& $py tools/evaluation/prepare_competition.py verify --bundle artifacts/finals-public-NEW
```

原入口生成完整六例，重点展示以下三个；其他案例仍保留，不删除不利结果。

| 案例 | 演示内容 | 预期解释 |
|---|---|---|
| signed-challenge | 真实需求展开、动作计划、canonical 编译、独立源目标核对 | 局部检查可通过；未确认、完整 refinement 未闭合，不能严格接受 |
| missing-comparison | 删除原需求规定的比较 | 建模错误在编译/语义检查处拒绝，不是已发现真实协议攻击 |
| conditional-compromise | 密钥仅在会话前不泄露 | 威胁时间语义无法准确表达时阻断，不能静默使用无泄露模型 |

`preparation.json` 的 `correction_control` 保存 transcript 漏字段的父计划、受限修复计划、修复合同与完整重检。它恢复原需求字段，不改变协议目标，不代表通用修复。固定计划来自公开人工编写草案，不能讲成现场 LoRA 输出。

`cases/*/request.json`、`environment.json`、`projection.json`、`model.spthy` 是可审查工件。
把 `public-observation.json` 导入现有控制台“运行历史”的“公开观察与回放”，再导出公开摘要。界面明确标记文件回放；摘要不含协议正文或凭据，不授予证明资格。
CLI 核验会检查与当前源码匹配；浏览器导入仅检查格式与内容摘要，不能认证来源。
内置浏览器不能保存下载时，可展开“无法下载？复制报告文本”，把同一份公开 JSON 保存到文件。下载链接的生成、文件保存和身份核对是三个独立步骤；未观察到下载完成时不能宣称原生下载已经通过。

## 故障恢复和现场顺序

1. 赛前先做完整离线准备、构建及固定版本回归；保存失败日志。
2. 冷启动前检查电源、磁盘、端口、工具和构建记录。不要在现场安装依赖。
3. 取消使用原接口。离线模式不允许恢复/重试执行；历史未完成任务须显示中断，不能自动续跑或复用旧成功。
4. 页面或后端退出：执行本目录 `stop_local_console.ps1`，再按同一命令启动；凭据与历史保留。PID、创建时间、命令行须匹配。遇到不匹配保留记录并人工核查，不能按名称批量结束进程。
5. 端口被占用：检查已有进程，选择另外两个端口，不能自动清理未知服务。
6. 源码/构建变动：返回已验证冻结目录，或重新构建并重做相关验收。不能改摘要绕过检查。
7. 实时操作失败：明确切换为原始工件回放，展示失败原因及已经验证的范围。

```powershell
powershell.exe -NoProfile -ExecutionPolicy Bypass -File tools/environment/stop_local_console.ps1 -CheckOnly
powershell.exe -NoProfile -ExecutionPolicy Bypass -File tools/environment/stop_local_console.ps1
```

## 仍需在现场设备完成的验收

真实断开网络、整机重启、另一名成员按说明操作，是独立的待执行步骤。进程重启、HTTP 白名单测试、替身测试不能替代它们。
记录设备、版本摘要、开始/结束时间、三例结果、取消/恢复、是否遗留进程、是否有外联尝试及报告导出文件。
成员测试至少包括启动、找到错误比较、辨别威胁阻断、查看修复前后差异和导出；没有人员记录时填“未执行”。

冻结源码包不含 `.venv`、Node、node_modules、Lean/WSL 或模型权重。通过目录链接复用开发机依赖也不等于可搬运的离线交付。换电脑前必须单独准备并核对依赖，断网冷启动通过后才能宣称该设备可现场运行。

LoRA 不进入本轮离线主流程。真实 Tamarin 需要硬内存门控通过、固定模型与命令、调用/时间/内存预算，并取得本轮授权。用户确认、独立保真、官方语义连接、实际目标安全及完整严格接受仍逐项登记，不因演示通过而关闭。

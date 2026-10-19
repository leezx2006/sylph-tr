# 信息安全竞赛作品赛准备

作品定位：**面向安全协议建模的需求保持与证据驱动验证系统**。

本目录是参赛准备材料，不是获奖承诺、已完成的真实模型实验或协议认证。
当前可重复的部分是生产编译/独立检查、一个实际纠错对照、公开工件核验和
可选真实 Lean 检查。真实模型、Tamarin 协议实验与独立保真审核分别待授权和完成。

- [作品报告草稿与架构](submission-draft.md)
- [实验设计、分母及隔离](experiment-protocol.md)
- [当前实验执行、预算与恢复](experiment-execution.md)
- [十分钟演示与恢复](demo-runbook.md)
- [答辩问答](questions.md)
- [资源、预算及授权条件](resources.md)

从仓库根目录使用已有环境，选择不存在的输出目录：

```powershell
.venv/Scripts/python.exe tools/evaluation/prepare_competition.py prepare --output artifacts/competition-readiness-NEW/public
.venv/Scripts/python.exe tools/evaluation/prepare_competition.py verify --bundle artifacts/competition-readiness-NEW/public
.venv/Scripts/python.exe tools/evaluation/prepare_competition.py summarize --plan artifacts/competition-readiness-NEW/public/experiment-plan.json --records artifacts/competition-readiness-NEW/public/observations-template.json
```

准备命令无 `--execute`，不会调用模型、Tamarin、网络或加载权重。
可显式追加 `--lean`，使用已安装的固定 Lean 编译正负协议的实际闭合核心实例；
负协议也能有非空执行，不能因此认定安全。Lean 编译和公理日志与原始实例一起保存。
完整构建与四个公理审计仍使用 `tools/reproducibility/reproduce.py formal`。

公开包内 `public-observation.json` 可以在 Web 控制台的「运行历史」导入。
它只展示公开阶段状态和摘要，始终标注文件回放、无证明权威；完整本地工件仍由 CLI 核验。
任务工作区也能导出白名单状态摘要，不导出输入、提示词、私有日志或凭据。
已有单项产物下载仍可能包含用户协议，不能把它当作匿名分享功能。

## 届次与官方材料

查阅日期：2026-10-18。本轮查到的已完成届次为第十九届（2026）；尚未定位到
2027 年作品赛完整参赛指南，下一届资格、日程、文件模板与限制均待官方确认。
不能把 2026 年规则自动写成 2027 年要求。

2026 年材料供准备参考：

- [高校正式转发的赛事通知](https://due.xjtu.edu.cn/info/1172/10355.htm)：列出创新、技术、应用、完整性和文档等评审维度，以及现场展示和源码检查安排。
- [承办高校的决赛报道](https://news.hit.edu.cn/2026/0825/c1510a243241/page.htm)：确认该届决赛已于八月举行。
- [竞赛章程](https://www.ciscn.cn/competitioncharter)：具体要求以目标届次指南为准。

原创性、队员资格和知识产权应由团队与指导教师按目标届次要求核实。
现有第三方来源、历史 V7 工件和 AI 辅助开发不得表述为团队独立完成的全新算法或实验。
项目原代码暂未授予开源许可，本专项不改变这一决定。

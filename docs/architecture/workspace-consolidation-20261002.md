# SylphTR 总工程整理记录

## 当前状态

日常入口是 `D:\SylphTR-Project`。主程序、旧编译工作区、论文 A/C、参考实现、研究原件和旧运行环境已集中到这个工程。主程序从新目录启动，旧入口继续有效。

**全盘物理合并尚未完成。** 两套论文 B 工作区、它们共用的 Git 主仓库和独立 RAG 数据仍有开发任务运行，当前通过工程内的目录链接提供入口。需要协调“解译模块”和“rag”两个对话暂缓写入后，再搬迁这四处实际目录。向其他对话发送暂停与恢复通知需要用户明确授权；本轮尚未收到该授权。

## 工程目录

| 目录 | 用途 |
|---|---|
| `src/sylph_tr/` | 主程序：解译、生成、编译、检索、验证、验收、运行时 |
| `apps/benchmark-web/` | 网页工作台 |
| `tests/`、`examples/` | 测试及可运行例子 |
| `configs/`、`constraints/`、`deploy/` | 配置、约束与部署 |
| `knowledge_base/` | 主程序当前使用的知识库 |
| `data/rag-workbench/` | 独立 RAG 开发数据入口，实际搬迁待完成 |
| `benchmarks/`、`benchmark/`、`formal/` | 现有评测、实验定义和形式化材料 |
| `paper/`、`references/`、`research/` | 主线论文、文献和研究资料 |
| `research/baselines/` | AutoSM、RARR、CrypFormBench 及 RAG-TR 研究工作区 |
| `research/materials/` | 原桌面论文、答辩材料、基准集、超图材料和论文下载 |
| `research/information-loss/original/` | 用户最初提供的信息缺失检查脚本，保留原件 |
| `workspaces/` | 有独立 Git 历史或未合并修改的工作区 |
| `archives/migrations/` | 过去的迁移、核对记录 |
| `archives/experiments/compiler-legacy/` | 旧编译工作区实验产物的实际文件 |
| `environments/legacy-python/` | 旧项目 Python 环境 |
| `.venv/`、`.local/` | 主程序环境、本地配置、运行日志和私有凭据 |
| `.consolidation/` | 历史内容存储、来源索引及本轮核验记录 |

主程序内部模块职责另见 [仓库布局](repository-layout-zh.md)。保留工作区不是将它们的 `src` 加入主程序导入路径；日常主程序只从根目录 `src` 导入。

## 工作区映射

| 工程内入口 | 原始入口 | 实际状态 |
|---|---|---|
| 工程根目录 | `D:\SylphTR-Unified-20261002` | 已搬入；原入口是目录链接 |
| `workspaces/compiler-legacy` | `D:\sylphtr` | 内容已搬入；原顶层及实验目录保留兼容空壳，内部是链接 |
| `workspaces/paper-a` | `D:\C盘迁移\2026-09-28\Documents\ChatGPT\论文A` | 已搬入 |
| `workspaces/paper-c` | `D:\C盘迁移\2026-09-28\Documents\ChatGPT\论文C` | 已搬入 |
| `workspaces/core-legacy` | `D:\sylph-tr` | 当前链接到原址；Git 公共目录及虚拟机资源的物理搬迁待完成 |
| `workspaces/paper-b-rag` | `D:\论文B` | 当前链接到原址；含 `sylph-tr-paper-b`、实验输出及盘点记录 |
| `workspaces/paper-b-layer1` | `D:\C盘迁移\2026-09-28\Documents\ChatGPT\论文B` | 当前链接到原址；含另一套 `sylph-tr-paper-b` 及解译实验 |
| `data/rag-workbench` | `D:\SylphTR-RAG-20260928` | 当前链接到原址；物理搬迁待完成 |

其中论文 B 两套代码仍有正在进行的独立修改。本轮整理没有用某一版本覆盖另一版本，也没有把它们未验收的修改自动发布到主程序。此前主线合并保留的来源快照与 Git 历史继续保留。

## 兼容方式

目录使用 Windows 目录链接；散落的单个文档使用 NTFS 硬链接，两个路径访问同一份物理文件。旧快捷方式、历史实验路径和 Git 工作树注册路径可以继续访问原入口。

`D:\sylphtr` 及其 `artifacts` 顶层被 Windows 拒绝整体重命名，故保留旧目录外壳，将内部项目和实验材料迁入工程后逐项接回链接。主程序服务不依赖这些旧源码副本。

WSL、Tamarin、Lean、Git、Node 和系统 Python 等共用工具仍使用本机安装；它们属于外部运行依赖。没有为了整理文件夹搬动 WSL 注册磁盘或修改工具版本。

## 已验证范围

- 主工程搬迁瞬间：231,793 个文件保留文件身份、大小和修改时间；2,204 个选取的源码及配置文件 SHA256 一致。
- 其余完成项目：迁移清单逐项比较 NTFS 文件身份、大小、修改时间、内部链接及选定文件 SHA256；结果见 `.consolidation/workspace-migration-20261002`。
- 总复核：65 项搬迁条目中 61 项已完成，4 项待物理搬迁；已完成部分合计核对 395,350 个文件条目、9,564 次选定文件哈希检查，未发现核验差异。另复核主程序 `src`、`tests`、`tools` 中 1,084 个选定文件哈希，本轮没有改动这些实现文件。
- 旧编译目录的一次非原子移动曾中断。已用保留副本恢复原工作区，再改用原子目录重命名及目录外壳方案；恢复时核对了 131,742 个条目，210 个恢复文件与保留原件哈希一致。保留原件存于 `.consolidation/migration-recovery-20261002`，未再次删除。
- 新目录：网页 HTTP 200、本地登录成功、后端健康正常，源码身份指向 `D:\SylphTR-Project\src\sylph_tr`。
- 迁移前后相同的 6 项路径与导入测试均通过；Python 依赖检查通过。
- Tamarin 合成正例成功，故意构造的负例失败；均完成语法、可达性及性质检查，无 unknown。
- 本地 RAG 的 BM25 查询返回 3 条结果。本轮未调用付费模型，也未重跑整个协议基准集或所有历史测试。

这些检查证明已完成部分的迁移与所测功能可用，不代表所有历史实验或自然语言协议建模均正确。新路径不会自动为旧证据签发审核或安全证明。

## 后续完成步骤

1. 获得向“解译模块”和“rag”发送暂停、恢复通知的明确授权，并等待它们保存到安全检查点。
2. 对四个待迁移目录记录新基线；先将工程内的临时入口移到保留区，再同盘搬入实际目录，建立旧路径兼容入口。
3. 验证文件、Git 工作树、索引、虚拟机路径及原有测试入口；完成后恢复开发任务。
4. 更新本记录，只有四项物理搬迁和复核全部完成后，才将全盘合并标为完成。

本轮有一次自动审批拦截恢复与移除空目录的组合操作，返回的原因仅为“blocked by policy”。随后采用保留副本恢复的方式继续；未绕过该删除拦截。

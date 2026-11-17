# SylphTR 跨电脑交接（2026-11-17）

此分支保存本机一套工作区的当前文件，包括未提交的修改。主入口是 `codex/merge-20261117-main`。其他 `codex/merge-20261117-*` 分支分别保留旧编译、论文 A/B/C 等不同版本，供比较和按需移植，不能把它们依次自动合并。

`SOURCE-MANIFEST.json` 记录来源路径、原提交、逐文件 SHA-256、缺失文件和排除项。快照使用已存在的旧远端主线 311a60c 作为比较基线；它不是已完成两台电脑语义整合的声明。原本本地的完整 Git 历史另存为 bundle，未混入此分支。

另一台电脑应先在自己的工程检查 `git status`，将需要保留的源码修改提交到独立分支，例如 `codex/other-pc-20261117`，排除密钥、虚拟机和缓存。之后推送该分支，再比较本分支。不要用文件夹覆盖或强制推送 main。

新目录获取本机主版本：

```powershell
git clone --branch codex/merge-20261117-main https://github.com/leezx2006/sylph-tr.git SylphTR-merge
cd SylphTR-merge
git lfs install
git lfs pull
```

运行环境需根据 pyproject.toml、constraints 和前端锁文件重建；WSL/VM、模型、密钥、独立 RAG 工作台、论文原件与 .consolidation 历史对象库仍在原电脑，不能认为普通 git clone 已包含这些材料。历史文档中的 legacy-python 环境已在清理中删除。

本次验证范围是文件传递及 Git/LFS 一致性，没有重跑全部业务测试，也没有合并另一台电脑的工作。

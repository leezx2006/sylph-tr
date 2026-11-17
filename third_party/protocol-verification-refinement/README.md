# Protocol verification refinement artifact

这里登记并接入 Arquint 等人论文 *Sound Verification of Security Protocols:
From Design to Interoperable Implementations* 的官方 artifact。

- 上游仓库：<https://github.com/viperproject/protocol-verification-refinement>
- 固定版本：Zenodo `v1.0.0`，DOI `10.5281/zenodo.7409708`
- 许可证：MPL-2.0
- 本地目录：`upstream/`（按需下载，不提交 Git）

来源、归档 SHA-256 和尺寸记录在 `PROVENANCE.json`。下载命令：

```powershell
sylph-tr refinement fetch --component specification-generator --component dh
sylph-tr refinement status
```

接入的是上游 I/O specification generator，而不是把论文结论当作 Sylph-TR
自身已经证明的性质。生成器是 Tamarin 的 Haskell fork，需要 Haskell Stack；其
输入还必须满足 `Setup_<Role>`、`St_<Role>_<Step>` 等格式约束。Sylph-TR 的核心
Protocol DSL 验证不依赖这些旧 artifact 格式，因此不会为了兼容它而重新禁止共享
状态、terminal state 或 actionless transition。

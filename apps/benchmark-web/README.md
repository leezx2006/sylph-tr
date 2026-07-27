# Sylph-TR Benchmark Console

Sylph-TR benchmark 的 Web 前端，用于浏览协议语料、漏洞变体和三层验证基线，
导入已有评测报告，以及生成本地 Tamarin 运行命令。

完整操作说明见
[Benchmark Console 使用手册](../../docs/benchmark-web-manual.md)。

## 功能

- 展示 7 个参考案例、6 个最小漏洞变体和三层验证链；
- 按安全性质筛选协议案例并查看变体缺陷；
- 在浏览器本地解析 `summary.json` 和 `per_case.jsonl`；
- 根据并发数、超时和变体选项生成 CLI 命令；
- 响应式布局，支持键盘操作和移动端。

在线版本不直接执行 Tamarin。正式验证仍通过仓库根目录下的
`sylph-tr benchmark run` 命令在本地或 Oracle VM 中运行。

## 本地运行

需要 Node.js 22.13 或更新版本：

```bash
npm ci
npm run dev
```

生产构建：

```bash
npm run build
```

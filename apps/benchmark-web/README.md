# Sylph-TR Benchmark Console

Sylph-TR benchmark 的 Web 前端，用于浏览协议语料、漏洞变体和三层验证基线，
导入已有评测报告，以及生成本地 Tamarin 运行命令。

完整操作说明见
[Benchmark Console 使用手册](../../docs/benchmark-web-manual.md)。

## 功能

- 展示 7 个参考案例、6 个最小漏洞变体和三层验证链；
- 按安全性质筛选协议案例并查看变体缺陷；
- 检测 Benchmark API、Sylph-TR、Tamarin 和语料是否完整连通；
- 向 Oracle VM 提交受控 benchmark 任务并自动加载运行报告；
- 在浏览器本地解析 `summary.json` 和 `per_case.jsonl`，作为离线备用方式；
- 根据并发数、超时和变体选项生成 CLI 命令；
- 响应式布局，支持键盘操作和移动端。

默认 API 地址是 `http://127.0.0.1:8788`。虚拟机和 Benchmark API
运行时，在线控制台可以通过本机端口转发提交真实 Tamarin 任务；后端不可用时，
仍可复制 `sylph-tr benchmark run` 命令手动运行并导入结果。

## Benchmark API

在仓库根目录启动：

```bash
sylph-tr benchmark serve \
  --host 127.0.0.1 \
  --port 8788 \
  --repository-root . \
  --cases benchmark/cases
```

接口只允许固定语料、是否包含变体、超时和并发数，不接受任意命令或文件路径。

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

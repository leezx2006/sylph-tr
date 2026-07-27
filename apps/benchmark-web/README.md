# Sylph-TR Benchmark Console

Sylph-TR benchmark 的 Web 前端，用于浏览协议语料、漏洞变体和三层验证基线，
直接上传 LLM 生成的 Tamarin 代码进行评测，以及生成本地 Tamarin 运行命令。

完整操作说明见
[Benchmark Console 使用手册](../../docs/benchmark-web-manual.md)。

## 功能

- 展示 7 个参考案例、6 个最小漏洞变体和三层验证链；
- 按安全性质筛选协议案例并查看变体缺陷；
- 检测 Benchmark API、Sylph-TR、Tamarin 和语料是否完整连通；
- 上传单文件 `.spthy` 或模块化 `.zip`，先做不绑定案例的通用 Tamarin
  检查（语法、良构和候选自带 lemma）；
- 对实现指定 Action 接口的候选，运行 Benchmark 隐藏 Oracle 三层评测；
- 向 Oracle VM 提交完整语料自检任务并自动加载运行报告；
- 展示最终判定、三层状态、逐条 obligation 预期/实际 verdict 和失败诊断；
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

`POST /api/checks` 用于任意候选的通用检查，不需要案例 ID；
`POST /api/candidate-runs` 用于按案例契约进行隐藏 Oracle 评测。接口只接受
`.spthy`/`.zip` 文件、受控选项和（任务评测时）案例 ID，不接受任意命令、
文件路径或 Tamarin 参数。上传上限为 5 MiB；ZIP 仅允许 `.spthy` 文件，
会拒绝路径穿越、符号链接、加密文件和异常文件数量。每次运行使用独立目录，
评测结束后删除上传源码，报告保留在 VM 的 artifacts 目录中。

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

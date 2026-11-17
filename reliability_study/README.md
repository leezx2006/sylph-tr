# LLM 生成 Tamarin 模型的语义可靠性研究

这是 CrypFormBench 的一个独立扩展层，目标是测量“形式上可验证”与“语义上忠实”之间的差距。它不改动原始 benchmark 数据和结果。

## 当前完成

- 相关工作定位与明确的 research gap；
- RQ、假设、实验规模、指标和人工标注方案；
- 1 个最小 Tamarin reference model 与 5 个受控语义变异；
- 可读取 `.spthy` 和 CrypFormBench JSON bundle 的静态风险筛查器；
- 保留版本、命令、日志和哈希的真实 Tamarin runner；
- 对现有 9 个模型、共 900 个 Tamarin generation 输出的静态筛查试点。

## 快速复现

在 `D:\CrypFormBench` 下运行：

```powershell
.\.venv\Scripts\python.exe -m unittest discover -s reliability_study\tests -v

.\.venv\Scripts\python.exe -m reliability_study.tools.mutate `
  --seed reliability_study\seeds\minimal_secrecy\reference.spthy `
  --out-dir reliability_study\seeds\minimal_secrecy\mutants

.\.venv\Scripts\python.exe -m reliability_study.tools.static_audit `
  reliability_study\seeds\minimal_secrecy `
  --out reliability_study\outputs\seed_mutation_audit.json
```

安装 Tamarin 后执行真实验证：

```powershell
.\.venv\Scripts\python.exe -m reliability_study.tools.run_tamarin `
  reliability_study\seeds\minimal_secrecy\reference.spthy `
  reliability_study\seeds\minimal_secrecy\mutants\*.spthy `
  --out reliability_study\outputs\tamarin `
  --timeout 600
```

## 诚实边界

当前 Windows 主机没有检测到 `tamarin-prover`、ProVerif、Docker 或已安装的 WSL Linux 发行版。因此没有伪造 verifier verdict；现有 pilot 仅为静态启发式筛查。`tools/run_tamarin.py` 找不到真实二进制时会失败退出，不会像原项目占位 adapter 那样返回假 `analyzable` 结果。

## 入口

- `RESEARCH_PLAN.md`：完整实验设计；
- `protocol/VALIDATION_PROTOCOL.md`：可直接用于方法章节和预注册的端到端验证方案；
- `protocol/EXPECTED_FINDINGS.md`：方向性预期、替代结果和可允许的论文主张；
- `protocol/ANNOTATION_CODEBOOK.md`：双人语义标注规范；
- `protocol/PREREGISTRATION_CHECKLIST.md`：执行和发布检查表；
- `schemas/experiment_record.schema.json`：实验记录 JSON Schema；
- `RELATED_WORK.md`：截至 2026-08-20 的相关工作与研究空位；
- `outputs/pilot_summary.md`：900 个现有生成样本的静态筛查汇总；
- `references/`：下载的一手论文 PDF 与来源清单。

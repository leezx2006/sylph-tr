from pathlib import Path
import sys

from docx import Document
from docx.enum.text import WD_ALIGN_PARAGRAPH
from docx.shared import Pt

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))

from tools.reports.build_sylph_tr_full_report import (
    AMBER,
    BLUE,
    BLUE_GRAY,
    GREEN,
    INK,
    LIGHT,
    MUTED,
    PALE_BLUE,
    add_body,
    add_bullet,
    add_callout,
    add_code,
    add_heading,
    add_number,
    add_table,
    configure_document,
    set_run_font,
)


OUTPUT = ROOT / "docs" / "reports" / "Sylph-TR_代码底层原理与工程梳理报告.docx"


def add_cover(doc: Document) -> None:
    spacer = doc.add_paragraph()
    spacer.paragraph_format.space_after = Pt(80)
    kicker = doc.add_paragraph()
    run = kicker.add_run("SYLPH-TR")
    set_run_font(run, size=21, bold=True, color=BLUE)
    kicker.paragraph_format.space_after = Pt(22)

    title = doc.add_paragraph()
    run = title.add_run("代码底层原理与工程梳理报告")
    set_run_font(run, size=25, bold=True, color=INK)
    title.paragraph_format.space_after = Pt(12)

    subtitle = doc.add_paragraph()
    run = subtitle.add_run("模块职责 · 数据流 · 算法原理 · 安全边界 · 技术债")
    set_run_font(run, size=12, color=MUTED)
    subtitle.paragraph_format.space_after = Pt(34)

    add_callout(
        doc,
        "审阅范围",
        "覆盖 verification、benchmark、CLI、受限 HTTP API、Web 控制台、案例契约、测试与报告生成代码。"
        "重点梳理当前可运行的 Benchmark，不把尚未实现的 Sylph-TR 微调模型写成现有能力。",
        fill=PALE_BLUE,
    )
    add_table(
        doc,
        ["项目", "内容"],
        [
            ["基线提交", "8d0455a · feat: add semantic fidelity benchmark layer"],
            ["代码语言", "Python 3 · TypeScript/React · YAML · Tamarin .spthy"],
            ["运行环境", "Windows 开发机 + Oracle VM（Tamarin Prover 1.12.0 / Maude 3.5.1）"],
            ["报告日期", "2026-07-27"],
        ],
        [1900, 7460],
    )
    note = doc.add_paragraph()
    note.alignment = WD_ALIGN_PARAGRAPH.CENTER
    run = note.add_run("工程审阅稿｜依据仓库源码、自动化测试与真实 VM 验证链路整理")
    set_run_font(run, size=9, color=MUTED)
    doc.add_page_break()


def build_report() -> Document:
    doc = Document()
    configure_document(doc)
    props = doc.core_properties
    props.title = "Sylph-TR 代码底层原理与工程梳理报告"
    props.subject = "Benchmark 实现原理、模块职责、风险与重构建议"
    props.author = "Sylph-TR Project"
    props.keywords = "Sylph-TR, Tamarin, Benchmark, Code Review, Semantic Contract"
    add_cover(doc)

    add_heading(doc, "执行摘要", 1)
    add_body(
        doc,
        "当前代码的本质不是“训练大模型”，而是一套面向 Tamarin 代码候选的确定性评测基础设施。"
        "它以案例契约为输入，以 Tamarin 进程作为形式化证明 oracle，以 Python pipeline 组织四层门禁，"
        "最后通过 CLI、HTTP API 和 Web 控制台输出可复现结果。",
    )
    for text in [
        "核心设计原则是分层失败：先确认候选可安全解析，再确认正常路径可达，再对隐藏安全性质执行 oracle 对照，最后检查有限结构与数据流约束。",
        "前 3 层依赖 Tamarin 的正式解析和证明能力；第 4 层采用自研 AST-lite 解析器，优点是快速、确定、可解释，缺点是覆盖有限。",
        "案例目录是评测真相来源：自然语言任务、Action 接口、隐藏 lemmas、预期 verdict、语义约束、漏洞变体和来源 hash 被固定在同一契约中。",
        "API 与前端只是评测器的运行入口和展示层，不替代 Tamarin，也不在浏览器中伪造证明结果。",
        "当前最大的概念缺口是自然语言没有直接进入第四层；semantic_contract.yaml 仍由人把协议意图预先编译为约束。",
    ]:
        add_bullet(doc, text)
    add_callout(
        doc,
        "工程结论",
        "代码已经形成可运行、可测试、可追溯的四层 Benchmark；但它验证的是“候选满足已编码契约”，"
        "不能宣称解决了任意自然语言描述与 Tamarin 代码的完整语义等价。",
        fill=GREEN,
    )

    add_heading(doc, "1. 系统边界与设计目标", 1)
    add_heading(doc, "1.1 Sylph-TR 与 Benchmark 的边界", 2)
    add_table(
        doc,
        ["对象", "职责", "当前状态"],
        [
            ["Sylph-TR 模型", "从自然语言协议生成/修复 Tamarin 代码", "目标系统；训练权重、推理服务和自动修复闭环尚未落地"],
            ["Benchmark", "评价候选是否可解析、可达、性质正确并满足有限语义约束", "已实现并可运行"],
            ["Tamarin", "提供正式解析、状态探索、证明与攻击轨迹", "Oracle VM 中真实运行"],
            ["Web 控制台", "上传代码、选择模式、检测连接、展示报告", "已部署；不执行证明"],
        ],
        [1900, 4800, 2660],
    )
    add_heading(doc, "1.2 代码遵循的五个底层原则", 2)
    principles = [
        ("确定性优先", "同一候选、案例、工具链和参数应产生同一分类与报告。"),
        ("门禁优先", "上游无法建立可信前提时，下游标为 skipped/unknown，而不是制造误导性失败。"),
        ("Oracle 分离", "隐藏 lemma 与预期 verdict 不写进候选；评测时临时注入，降低训练泄漏。"),
        ("证据优先", "每个 verdict 同时保留命令、stdout/stderr 摘要、时长、hash 和结构化 diagnostic。"),
        ("边界明确", "timeout、tool_error、候选错误、oracle 不匹配和语义契约不匹配分别分类。"),
    ]
    for title, detail in principles:
        add_body(doc, f"{title}：{detail}", bold_prefix=f"{title}：")

    add_heading(doc, "2. 总体架构与端到端数据流", 1)
    add_code(
        doc,
        "自然语言任务 / 案例契约\n"
        "        ↓\n"
        "候选 .spthy / 模块化 ZIP → 安全准备与 include 闭包 → 四层 Pipeline\n"
        "        ↓                                      ↓\n"
        "  文件/项目 SHA-256                  Tamarin 解析、证明 + AST-lite 契约检查\n"
        "        ↓                                      ↓\n"
        "       JSON / JSONL / CSV / logs ← 统一 StageResult / CaseResult\n"
        "                              ↓\n"
        "                     CLI / HTTP API / Web UI",
    )
    add_heading(doc, "2.1 运行节点", 2)
    add_table(
        doc,
        ["节点", "代码/组件", "底层职责", "信任边界"],
        [
            ["浏览器", "BenchmarkConsole.tsx", "收集输入、轮询任务、渲染结构化结果", "不信任上传内容，不运行 Tamarin"],
            ["静态站点", "Sites/vinext", "交付前端资源", "不保存候选和证明结果"],
            ["Oracle VM API", "server.py", "校验请求、隔离任务、启动评测进程", "受限来源与自定义 client header"],
            ["评测进程", "CLI + pipeline", "加载案例、执行四层、生成报告", "每任务独立目录与 timeout"],
            ["Tamarin/Maude", "外部工具链", "正式解析、可达性与性质证明", "固定工具链指纹"],
        ],
        [1300, 1900, 3300, 2860],
    )

    add_heading(doc, "3. verification：通用 Tamarin 检查底座", 1)
    add_heading(doc, "3.1 checker.py", 2)
    add_body(
        doc,
        "checker.py 是不依赖 Benchmark 案例契约的通用检查器。它发现 .spthy 工程、解析 include 入口、"
        "启动 tamarin-prover、分类返回值并汇总报告。其用途是回答“这份代码作为 Tamarin 工程是否基本可用”，"
        "而不是回答某个协议任务是否实现正确。",
    )
    add_table(
        doc,
        ["机制", "实现原理", "工程价值"],
        [
            ["进程隔离", "subprocess + 独立 timeout；Windows 使用 taskkill 终止进程树", "避免 Tamarin 卡死拖垮服务"],
            ["三态分类", "passed / failed / unknown，工具错误和超时不并入候选错误", "指标不被基础设施故障污染"],
            ["输出裁剪", "完整日志落盘，结构化报告只保留受限摘要", "兼顾诊断与响应大小"],
            ["并行评测", "按 jobs 调度多个独立文件", "提高批处理吞吐"],
            ["工具链指纹", "记录 Tamarin、Maude、二进制 SHA-256 与平台", "支持结果复现"],
        ],
        [1650, 4800, 2910],
    )
    add_heading(doc, "3.2 proofs.py", 2)
    add_body(
        doc,
        "proofs.py 把“运行一条指定 lemma 的证明”封装为 ProofResult。分类器从返回码和 Tamarin 输出中识别 "
        "verified、falsified、timeout、incomplete 与 tool_error。上层不直接解析字符串，而消费统一状态对象。",
    )
    add_callout(
        doc,
        "关键原则",
        "verified 与 falsified 都可能是正确答案；正确性由第三层将 observed verdict 与案例 oracle 的 expected verdict 对照后决定。",
        fill=PALE_BLUE,
    )

    add_heading(doc, "4. benchmark/schema.py：案例契约加载器", 1)
    add_body(
        doc,
        "schema.py 把散落在案例目录中的 YAML、Tamarin 片段和参考模型加载为 BenchmarkCase。"
        "它承担边界校验：字段类型、schema_version、文件存在性、hash、Action 接口、proof obligations、"
        "semantic constraints 和 variant overrides 必须在评测前一次性成立。",
    )
    add_table(
        doc,
        ["案例文件", "作用", "为什么分开"],
        [
            ["spec.md", "自然语言任务与威胁模型", "面向人和未来契约编译器"],
            ["reference.spthy", "黄金参考实现", "验证案例自身可运行"],
            ["action_interface.yaml", "必须暴露的 Action fact 名称与元数", "稳定候选与隐藏 lemma 的接口"],
            ["hidden_reachability.spthy.inc", "正常路径可达性 obligations", "防止性质在不可达系统中真空成立"],
            ["hidden_properties.spthy.inc", "安全性质与漏洞检测 obligations", "与候选和训练语料隔离"],
            ["oracle.yaml", "每条 lemma 的 expected verdict", "允许正例与反例统一评分"],
            ["semantic_contract.yaml", "有限结构/数据流语义约束", "第四层确定性检查输入"],
            ["variants.yaml", "漏洞变体、hash 与 oracle overrides", "衡量攻击发现能力"],
            ["provenance.yaml", "来源、许可和固定 hash", "数据治理与可复现"],
        ],
        [2200, 3900, 3260],
    )
    add_heading(doc, "4.1 变体展开", 2)
    add_body(
        doc,
        "expand_case_variants 不复制整个案例，而是在不可变基线契约上覆盖候选路径、property verdict 和 semantic expected。"
        "这种“基线 + 最小覆盖”设计减少重复配置，也能明确漏洞样本相对参考模型改变了什么。",
    )

    add_heading(doc, "5. preparation.py：候选安全准备", 1)
    add_body(
        doc,
        "准备阶段在任何证明前建立一个受控工程副本。它解析 include 图、拒绝越界路径和循环风险，"
        "计算项目级 hash，检查 Action fact 元数，并把隐藏片段只注入临时入口文件。原候选永远不被原地修改。",
    )
    for text in [
        "路径归一化后必须仍位于候选根目录，防止 ../ 逃逸。",
        "include 闭包按相对路径排序后共同参与项目 SHA-256，避免只哈希入口文件。",
        "隐藏 lemma 注入在临时目录完成，报告仍记录原始候选 hash 与注入片段 hash。",
        "Action arity 使用轻量结构扫描获得，确保隐藏 lemmas 引用的接口真实存在。",
    ]:
        add_bullet(doc, text)
    add_callout(
        doc,
        "安全含义",
        "准备阶段解决的是文件系统隔离、候选完整性和隐藏 oracle 注入边界；它不是一个完整的 Tamarin parser。",
        fill=AMBER,
    )

    add_heading(doc, "6. 四层 Pipeline 的底层原理", 1)
    add_heading(doc, "6.1 统一状态机", 2)
    add_table(
        doc,
        ["状态", "含义", "是否继续"],
        [
            ["passed / verified / matched", "本层满足预期", "进入下一层"],
            ["failed / mismatched", "候选确定性不满足本层", "后续 skipped"],
            ["unknown", "timeout、incomplete 或工具无法给出结论", "后续 skipped，单独统计"],
            ["skipped", "被上游门禁阻断", "停止"],
        ],
        [1900, 4500, 2960],
    )
    add_body(
        doc,
        "BenchmarkPipeline 按 stage 列表顺序执行。每个 stage 只接收 StageContext，并返回 StageResult。"
        "pipeline 不理解 Tamarin 细节，只负责门禁、耗时、异常边界、结果聚合和报告输出。这使 stage 可以独立测试和替换。",
    )

    add_heading(doc, "6.2 第一层：syntax_wellformed", 2)
    add_number(doc, "调用 preparation 构造临时候选工程并注入最小检查入口。")
    add_number(doc, "通过 tamarin-prover 进行真实解析和良构检查。")
    add_number(doc, "将语法错误、良构错误、内部推导超时和工具故障分开分类。")
    add_number(doc, "只有确定通过时才允许进入可达性证明。")
    add_body(
        doc,
        "底层思想是让 Tamarin 自己成为语法权威，Python 只做安全准备和状态归类，避免自研语法规则与正式工具漂移。",
    )

    add_heading(doc, "6.3 第二层：executability", 2)
    add_body(
        doc,
        "第二层把 hidden_reachability 中的 exists-trace lemmas 注入候选，并逐条启动 Tamarin。"
        "它验证协议的关键正常路径确实存在，同时检查候选是否暴露案例要求的 Action facts。",
    )
    add_callout(
        doc,
        "为什么必须在性质前运行",
        "如果协议永远无法完成，保密性或认证性 lemma 可能因前提永不发生而真空成立。可达性门禁消除这种假阳性。",
        fill=PALE_BLUE,
    )

    add_heading(doc, "6.4 第三层：property_verification", 2)
    add_body(
        doc,
        "第三层逐条运行 hidden_properties，并比较 expected 与 observed。expected=verified 用于安全正例，"
        "expected=falsified 用于已知漏洞变体。由此同时计算 VRA、PSR 和 ADR，而不是只统计“证明成功率”。",
    )
    add_table(
        doc,
        ["指标", "计算", "解释"],
        [
            ["VRA", "matched property obligations / 可评分 obligations", "性质 verdict 准确率"],
            ["PSR", "预期 verified 且实际 verified / 预期 verified", "正确模型证明能力"],
            ["ADR", "预期 falsified 且实际 falsified / 预期 falsified", "漏洞发现能力"],
        ],
        [1500, 4300, 3560],
    )

    add_heading(doc, "6.5 第四层：semantic_fidelity", 2)
    add_body(
        doc,
        "semantic.py 先移除注释，按 rule 边界和箭头分区解析 premises、action block 与 conclusions，"
        "再把 fact 名称、参数、持久标记、Fr、Out 和函数调用组织为 AST-lite SemanticModel。"
        "约束求值器在该模型上执行确定性布尔检查，并返回 expected、observed、diagnostic 和 evidence。",
    )
    add_table(
        doc,
        ["约束族", "检查内容", "典型漏洞"],
        [
            ["required_builtin", "必须声明指定密码学 builtin", "遗漏 equational theory"],
            ["action_arg_fresh", "Action 参数是否来自同规则 Fr", "nonce/密钥非新鲜"],
            ["action_arg_derived_from_fresh", "复合参数是否依赖新鲜值", "DH share 固定或复用"],
            ["action_arg_directly_output", "指定 Action 参数是否直接进入 Out", "预期公开路径缺失"],
            ["action_arg_not_directly_output", "敏感参数是否被明文输出", "明文/口令泄漏"],
            ["action_args_in_function", "多个 Action 参数是否共同进入密码函数", "身份、nonce 或 share 未绑定"],
            ["fact_arg_not_directly_output", "状态事实中的敏感值是否公开", "私钥/共享密钥泄漏"],
            ["required_linear_fact", "关键状态事实是否保持线性", "状态复用与重放"],
            ["function_payload_min_arity", "密码函数载荷字段是否足够", "签名/加密载荷不完整"],
        ],
        [2500, 3600, 3260],
    )
    add_callout(
        doc,
        "第四层真实边界",
        "当前实现不读取 spec.md 来自动生成契约，也不是完整 Tamarin AST。准确名称更接近 semantic constraint conformance；"
        "只有加入自然语言契约编译、人工确认和覆盖率检查后，才能接近 natural-language semantic fidelity。",
        fill="FCE8E6",
    )

    add_heading(doc, "7. pipeline.py：聚合、指标与报告", 1)
    add_body(
        doc,
        "pipeline.py 通过 StageResult → BenchmarkCaseResult → BenchmarkRunSummary 三层数据模型隔离细节。"
        "单个 obligation 的证据留在 stage details，案例级 outcome 用于门禁，run summary 用于统计。",
    )
    add_table(
        doc,
        ["输出", "粒度", "用途"],
        [
            ["summary.json", "一次运行", "工具链、参数、总量与宏平均指标"],
            ["per_case.jsonl", "一个案例一行", "前端展示、错误定位、后续统计"],
            ["results.csv", "一个案例一行", "表格分析与实验汇总"],
            ["logs/<case>.log", "一个案例", "完整命令和 stdout/stderr 诊断"],
        ],
        [2100, 2100, 5160],
    )
    add_body(
        doc,
        "VRA 与 SC 采用 obligation 宏平均，防止约束数量多的案例支配总分；pipeline_pass_rate 只有四层均满足时才计为通过。"
    )

    add_heading(doc, "8. server.py：受限 HTTP 任务服务", 1)
    add_body(
        doc,
        "服务使用标准库 ThreadingHTTPServer，对外提供健康检查、通用检查、Benchmark 候选任务、完整语料运行和任务轮询。"
        "长任务进入后台线程，浏览器通过 job_id 轮询状态；每个任务拥有独立目录，候选临时文件在终态发布前删除。",
    )
    add_table(
        doc,
        ["安全控制", "当前实现", "仍存在的限制"],
        [
            ["来源控制", "CORS allowlist + X-Sylph-TR-Client", "自定义 header 不是身份认证"],
            ["上传限制", "仅 .spthy/.zip，大小上限 5 MiB", "缺少内容恶意扫描"],
            ["ZIP 安全", "拒绝绝对路径、..、符号链接与异常结构", "尚无压缩比/文件数配额"],
            ["运行隔离", "任务目录、timeout、进程树终止", "未使用容器或 VM-per-job"],
            ["任务状态", "内存字典 + 线程锁", "重启丢失，不支持多实例"],
            ["结果保留", "报告落盘，候选运行后删除", "缺少生命周期与配额策略"],
        ],
        [1700, 3600, 4060],
    )

    add_heading(doc, "9. CLI：稳定的工程入口", 1)
    add_table(
        doc,
        ["命令", "底层调用", "用途"],
        [
            ["sylph-tr check", "verification/checker.py", "通用 .spthy 良构与工具检查"],
            ["benchmark validate", "schema.py", "只验证案例契约、hash 和隐藏义务"],
            ["benchmark run", "schema + four-stage pipeline", "运行参考、变体或模型候选"],
            ["benchmark serve", "server.py", "启动受限 HTTP API"],
        ],
        [2200, 3100, 4060],
    )
    add_body(
        doc,
        "CLI 是内部稳定边界：Web API 最终仍组装 CLI 参数或调用同一底层函数，因此本地、CI 与 VM 使用一致的评测逻辑。"
    )

    add_heading(doc, "10. Web 控制台的实现原理", 1)
    add_body(
        doc,
        "BenchmarkConsole.tsx 是一个客户端状态机。它维护连接状态、运行状态、评测模式、导入结果和当前选择，"
        "通过 fetch 调用 Oracle VM API，并将后端 JSON 转换为四层卡片、obligation 列表和宏观指标。",
    )
    add_table(
        doc,
        ["状态域", "关键类型", "作用"],
        [
            ["连接", "ConnectionState", "idle/checking/connected/degraded/offline"],
            ["远程任务", "RemoteRunState", "starting/queued/running/succeeded/failed"],
            ["评测模式", "EvaluationMode", "generic 与 benchmark 分流"],
            ["结果来源", "ResultMode", "baseline/generic/benchmark/imported"],
            ["数据模型", "StageResult / RunSummary", "与后端结构化报告对齐"],
        ],
        [1700, 3000, 4660],
    )
    add_heading(doc, "10.1 连接检测按钮", 2)
    add_body(
        doc,
        "按钮请求 /api/health，并同时检查 API、Sylph-TR 包、Tamarin 和案例语料。"
        "只有后端明确返回 benchmark_layers=4 与 semantic_contract=true，前端才认为完整链路可用。"
    )
    add_heading(doc, "10.2 为什么前端不直接证明", 2)
    add_body(
        doc,
        "Tamarin 和 Maude 是本地二进制工具，运行时间与内存不可预测，也不适合放进静态浏览器环境。"
        "前端负责输入与解释，Oracle VM 负责受控执行，这种分离同时满足安全性和可运维性。"
    )
    add_heading(doc, "10.3 当前前端技术债", 2)
    for text in [
        "BenchmarkConsole.tsx 体积较大，类型、API client、状态机和展示组件应拆分。",
        "基线 cases 与部分展示数据仍硬编码，后续应从后端 registry 动态获取。",
        "轮询缺少指数退避、取消令牌和持久任务恢复。",
        "没有用户身份、历史运行列表和跨设备结果保存。",
    ]:
        add_bullet(doc, text)

    add_heading(doc, "11. 测试体系与证据等级", 1)
    add_table(
        doc,
        ["层级", "测试机制", "能证明什么"],
        [
            ["单元/组件", "schema、准备、proof parser、四层 stage", "确定性业务逻辑"],
            ["fake Tamarin", "可编程替身输出 verified/falsified/timeout", "门禁、分类、报告和 API 状态机"],
            ["服务集成", "真实 HTTP server + 上传/轮询/清理", "前后端契约与安全边界"],
            ["前端", "production build、ESLint、rendered HTML", "构建和核心文本/结构存在"],
            ["真实集成", "Oracle VM Tamarin 1.12.0", "工具链兼容与实际证明链"],
        ],
        [1600, 3900, 3860],
    )
    add_callout(
        doc,
        "当前证据",
        "本地 29 项 Python 测试通过、1 项真实 Tamarin 测试按环境跳过；前端 build、2 项 HTML 测试和 ESLint 通过；"
        "Oracle VM 对共享密钥参考/漏洞对完成 2/2 四层真实抽样。",
        fill=GREEN,
    )
    add_body(
        doc,
        "fake Tamarin 只能证明控制逻辑，不证明正式语义。发布级论文数据仍应在固定 Oracle VM 上重跑全部 13 个目标，并归档报告 hash。"
    )

    add_heading(doc, "12. 关键指标的统计原理", 1)
    add_table(
        doc,
        ["指标", "分子 / 分母", "回答的问题"],
        [
            ["PR", "通过语法门禁案例 / 总案例", "能否被 Tamarin 接收"],
            ["WFR", "语法与良构通过案例 / 总案例", "工程模型是否结构正确"],
            ["ER", "mandatory 可达性通过案例 / 总案例", "正常路径是否真实存在"],
            ["VRA", "property verdict 匹配宏平均", "安全性质判断是否准确"],
            ["PSR", "正确证明的 expected verified / expected verified", "安全正例证明能力"],
            ["ADR", "正确发现的 expected falsified / expected falsified", "漏洞识别能力"],
            ["SC", "semantic constraint 匹配宏平均", "有限语义契约符合度"],
            ["Pipeline pass", "四层全通过案例 / 总案例", "端到端工程通过率"],
        ],
        [1800, 4100, 3460],
    )
    add_body(
        doc,
        "unknown 与 skipped 不应混入失败率：unknown 表示工具链没有结论，skipped 表示上游门禁阻断。"
        "报告必须同时展示它们，避免把基础设施不稳定误判为模型能力下降。"
    )

    add_heading(doc, "13. 代码审阅：主要优点", 1)
    for text in [
        "模块边界清楚：schema、prepare、stage、pipeline、server、UI 各自承担单一层级职责。",
        "真实形式化工具是权威：核心语法和证明不由正则表达式伪造。",
        "隐藏 oracle 与候选隔离：适合盲测和漏洞变体评价。",
        "状态分类细致：verified/falsified、unknown、tool_error 和 contract_mismatch 可区分。",
        "可复现信息充分：工具链、参数、候选、项目闭包、oracle 和 semantic hash 均进入报告。",
        "参考与漏洞变体统一建模：同一 pipeline 同时评价证明成功与攻击发现。",
        "临时文件与进程树治理较完整：降低长期服务泄漏候选和残留进程的风险。",
    ]:
        add_bullet(doc, text)

    add_heading(doc, "14. 代码审阅：限制、风险与根因", 1)
    add_table(
        doc,
        ["优先级", "问题", "底层根因", "影响"],
        [
            ["P0", "自然语言未进入 semantic_fidelity", "契约由人工预编译，缺少 NL→IR 编译器", "不能评价任意用户描述的语义忠实度"],
            ["P0", "没有真实 Sylph-TR 模型入口", "训练、adapter、推理服务尚未固化", "当前只能评代码，不能端到端评模型生成"],
            ["P1", "AST-lite 语义覆盖有限", "不是正式 Tamarin parser/AST", "复杂嵌套、等式或宏可能漏检/误检"],
            ["P1", "API 身份与队列较弱", "标准库内存服务定位为单用户原型", "不适合公网多租户和高并发"],
            ["P1", "攻击证据未结构化", "主要保留 verdict 与输出文本", "前端难展示反例步骤和修复定位"],
            ["P1", "案例规模偏小", "当前 6 个协议家族 + smoke", "统计结论与 OOD 泛化能力有限"],
            ["P2", "前端单文件过大", "快速迭代积累状态与展示逻辑", "维护和单元测试成本上升"],
            ["P2", "配置重复", "多个 YAML 各自保存相邻语义", "schema 漂移与人工维护风险"],
        ],
        [900, 2850, 3100, 2510],
    )

    add_heading(doc, "15. 推荐重构路线", 1)
    roadmap = [
        ("A. 自然语言契约链", "定义 semantic_contract v3；增加 NL→结构化 IR、字段来源、置信度、人工确认和 coverage/unmapped 报告。"),
        ("B. 语义解析升级", "优先接入正式 Tamarin parser/导出 AST；AST-lite 退化为快速预检器。"),
        ("C. 模型评测入口", "建立 generation registry，记录模型、adapter、prompt、seed、sampling 和数据 split。"),
        ("D. 证明证据结构化", "解析攻击轨迹为角色/消息/状态事件，并映射到自然语言契约字段。"),
        ("E. 服务工程化", "引入持久队列、数据库、对象存储、真实认证、配额和容器级任务隔离。"),
        ("F. 前端拆分", "拆出 api client、domain types、run state machine、results view 与 contract editor。"),
        ("G. 数据集扩充", "按协议家族建立 train/dev/ID/OOD/repair splits，并冻结私有盲测 oracle。"),
    ]
    for title, detail in roadmap:
        add_body(doc, f"{title}：{detail}", bold_prefix=f"{title}：")

    doc.add_page_break()
    add_heading(doc, "16. 建议的自然语言语义契约终态", 1)
    add_code(
        doc,
        "自然语言协议描述\n"
        "  ↓  Contract Compiler（LLM + 规则 + schema）\n"
        "semantic_contract v3（角色、知识、消息、保护、绑定、安全目标）\n"
        "  ↓  人工确认 / 冲突检查 / 覆盖率检查\n"
        "已确认契约 ───────────────┐\n"
        "                           ├→ 对齐器 → 缺失/冲突/多余行为 → 第四层 verdict\n"
        "候选 Tamarin → 正式 AST/IR ┘\n"
        "  ↓\n"
        "隐藏 lemmas 与 Tamarin proof/attack evidence",
    )
    add_body(
        doc,
        "终态中“契约”必须保存每条结构化要求来自自然语言的哪一句、由谁确认、如何映射到 Tamarin 事件或 term，"
        "并明确未覆盖内容。只有这样，第四层才真正具备自然语言到代码的可追溯语义比较能力。"
    )

    add_heading(doc, "附录 A：关键文件索引", 1)
    add_table(
        doc,
        ["文件", "核心职责"],
        [
            ["src/sylph_tr/verification/checker.py", "通用 Tamarin 检查、分类、批处理与报告"],
            ["src/sylph_tr/verification/proofs.py", "单 lemma 证明执行与 verdict 分类"],
            ["src/sylph_tr/verification/environment.py", "工具链版本与二进制指纹"],
            ["src/sylph_tr/benchmark/schema.py", "案例、oracle、变体与语义契约加载"],
            ["src/sylph_tr/benchmark/preparation.py", "include 闭包、安全复制、hash 与隐藏片段注入"],
            ["src/sylph_tr/benchmark/stages.py", "前三层 Tamarin stage"],
            ["src/sylph_tr/benchmark/semantic.py", "第四层 AST-lite 与约束求值器"],
            ["src/sylph_tr/benchmark/pipeline.py", "门禁、汇总、指标与报告输出"],
            ["src/sylph_tr/benchmark/generic.py", "无案例 oracle 的通用候选检查"],
            ["src/sylph_tr/benchmark/server.py", "HTTP API、任务状态、上传安全与执行"],
            ["src/sylph_tr/cli.py", "命令行入口和配置装配"],
            ["apps/benchmark-web/app/BenchmarkConsole.tsx", "前端状态机、API 调用与结果展示"],
            ["benchmarks/sylph_tr_legacy/cases/*", "协议任务、参考模型、隐藏 oracle、语义契约与漏洞变体"],
            ["tests/*", "fake Tamarin、API、pipeline、checker 与真实集成测试"],
        ],
        [4100, 5260],
    )

    add_heading(doc, "附录 B：审阅检查清单", 1)
    for text in [
        "候选、include 闭包、隐藏片段和工具链是否都有稳定 hash？",
        "timeout/tool_error 是否与模型错误分开统计？",
        "可达性是否在安全性质前执行，避免真空证明？",
        "漏洞变体是否以 expected=falsified 评价，而不是错误地要求 verified？",
        "第四层约束是否有自然语言来源、人工确认状态和未覆盖字段？",
        "前端展示的是后端结构化结果，还是本地模拟基线？",
        "正式实验是否在固定 Oracle VM 重跑并归档完整报告？",
        "是否明确区分 Benchmark 已实现能力与 Sylph-TR 模型规划？",
    ]:
        add_bullet(doc, text)

    return doc


def main() -> None:
    OUTPUT.parent.mkdir(parents=True, exist_ok=True)
    document = build_report()
    document.save(OUTPUT)
    print(OUTPUT)


if __name__ == "__main__":
    main()

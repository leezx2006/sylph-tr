"""Render only recorded experiment observations, retaining missing denominators.

Run with the bundled document Python for --pdf. No model/tool execution occurs.
"""
import argparse
from collections import Counter, defaultdict
import csv
import hashlib
import html
import json
from pathlib import Path
import statistics


GROUP_NAMES = {
    'formal-audit': '形式化定理审计', 'E1': 'E1 编译与范围覆盖',
    'E2': 'E2 实际目标故障检测', 'E2-certificate': 'E2 数值见证负对照',
    'E3': 'E3 双向具体迹重放', 'E3-closed': 'E3 闭合 Lean 实例',
    'E3-normalization': 'E3 Python / Lean 规范化', 'E4': 'E4 官方 Tamarin 对照',
    'E5-repair': 'E5 修复开关对照', 'E5-model': 'E5 模型表示试验', 'E6': 'E6 性能测量'}


def aggregate(manifest, results):
    by = defaultdict(list)
    for row in results['rows']:
        by[row['group']].append(row)
    supported = sum(c['expected_profile_supported'] for c in manifest['inputs'])
    expected = {'formal-audit': 1, 'E1': len(manifest['inputs']),
        'E2': len(manifest['fault_matrix']['controls']) + len(manifest['fault_matrix']['faults']),
        'E2-certificate': 4, 'E3': supported * len(manifest['trace_scenarios']) * len(manifest['trace_drivers']),
        'E3-closed': supported, 'E3-normalization': 1, 'E4': 4,
        'E5-repair': 4, 'E5-model': len(manifest['model_trials']),
        'E6': len(manifest['performance']['configurations']) * manifest['performance']['repeats']}
    summary = []
    for group, n in expected.items():
        rows = by[group]
        unexecuted = sum(r['status'] == 'not_executed' for r in rows)
        summary.append({'group': group, 'name': GROUP_NAMES[group], 'registered': n, 'observed': len(rows),
            'executed': len(rows) - unexecuted, 'not_executed_or_missing': unexecuted + max(0, n - len(rows)),
            'expectation_matched': sum(r.get('matches_expectation') is True for r in rows),
            'expectation_failed': sum(r.get('matches_expectation') is False for r in rows),
            'statuses': dict(Counter(r['status'] for r in rows))})
    perf = defaultdict(list)
    for r in by['E6']:
        perf[r['width'], r['keys']].append(r)
    performance = []
    for (width, keys), rows in sorted(perf.items()):
        entry = {'width': width, 'keys': keys, 'recorded': len(rows),
                 'passed': sum(r.get('matches_expectation') is True for r in rows)}
        for key in ('compile_seconds', 'lowering_seconds', 'lean_gate_seconds', 'python_peak_allocations_bytes', 'model_bytes'):
            values = [r[key] for r in rows if isinstance(r.get(key), (int, float))]
            entry[key] = {'n': len(values), 'median': statistics.median(values), 'minimum': min(values), 'maximum': max(values)} if values else None
        performance.append(entry)
    models = []
    for arm in ('direct_spthy', 'action_plan', 'action_plan_transcript_correction'):
        rows = [r for r in by['E5-model'] if r['arm'] == arm]
        dispatched = sum(r.get('model_host_calls', 0) for r in rows)
        registered = sum(r['arm'] == arm for r in manifest['model_trials'])
        models.append({'arm': arm, 'registered': registered,
            'recorded': len(rows), 'host_calls': dispatched,
            'kernel_checked': sum(r.get('kernel_checked') is True for r in rows),
            'not_executed': sum(r['status'] == 'not_executed' for r in rows) + max(0, registered - len(rows)),
            'statuses': dict(Counter(r['status'] for r in rows))})
    return {'groups': summary, 'performance': performance, 'model_arms': models,
        'trace_prefixes': sum(r.get('concrete_prefixes', 0) for r in by['E3']),
        'completed_schedules': sum(r.get('completed') is True for r in by['E3']),
        'rejected_schedules': sum(r.get('completed') is False for r in by['E3']),
        'source_snapshot_unchanged': results.get('source_snapshot_unchanged'),
        'execution_budget': results.get('execution_budget', {})}


def sections(manifest, results, summary):
    by = defaultdict(list)
    for r in results['rows']: by[r['group']].append(r)
    groups = {g['group']: g for g in summary['groups']}
    p = []
    def text(value): p.append(('text', value))
    def heading(value): p.append(('heading', value))
    def table(headers, rows, widths=None): p.append(('table', (headers, rows, widths)))
    heading('本次结论与适用边界')
    text('本报告记录当前工作区一次冻结后的开发实验。结果支持有限签名配置下的编译一致性、具体迹对应及故障拒绝能力；不能据此宣称原生编译器已完全正确，也不能宣称协议安全或自然语言需求保真已得到证明。')
    text(f"源码快照保持一致：{summary['source_snapshot_unchanged']}。登记时间：{manifest['registered_utc']}；结束时间：{results.get('finished_utc', '尚未结束')}。所有输入均为公开、合成的开发案例，没有隐藏测试集。")
    table(['实验', '登记', '已执行', '符合预期', '不符合', '未执行/缺失'],
          [[g['name'], g['registered'], g['executed'], g['expectation_matched'], g['expectation_failed'],
            g['not_executed_or_missing']] for g in summary['groups']], [0.40, .10, .12, .13, .10, .15])
    text('“符合预期”包括应拒绝输入被拒绝。E5 模型试验没有预设成功结论，表内的符合预期列不用于表示模型成功率。阶段 finished 仅表示调度结束，各试验的未执行状态均保留在分母中。')
    text('本次的主要未完成项是官方 Tamarin 对照和模型组比较：前者在内存隔离预检中被阻塞；后者首个真实调用超时后停止了剩余调用。因此这份报告属于当前编译器的开发验证报告，尚不是完整论文实验结果。')
    heading('E1 编译覆盖与源语言范围')
    text('登记 11 个输入，其中 8 个预期属于现有有限签名配置，3 个用于刻画范围边界。8 个支持案例来自同一 SignedChallenge 家族，包含角色改名、保留字卫生、嵌套 transcript、多密钥、源步骤重排及字段宽度变化。它们不能作为 8 个独立协议家族统计。')
    table(['案例', '预期支持', '实际状态', '符合预期'],
          [[r['case_id'], '是' if r['expected_profile_supported'] else '否', r['status'], str(r.get('matches_expectation'))]
           for r in by['E1']], [.43, .15, .25, .17])
    text('signed-receipt 是另一种无状态非单射收据设计；当前 source_semantics 接受合同要求会话状态，故该设计在源合同检查阶段被拒绝。它仍保留在覆盖分母中。其他边界为一次性注册和持久状态。未删改源合同以促成通过。')
    heading('E2 实际目标代码与证书的独立负对照')
    text('固定双密钥案例的需求、动作计划、IR 与 DSL，只修改实际 .spthy 字节。随后从修改后的字节重新解析代码与属性元数据，避免仅因陈旧哈希触发拒绝。4 个无害控制为原样、空白、前提顺序和私有绑定改名；14 个故障覆盖状态、事件参数、验证守卫、密钥、输出、注册、目标、额外限制及语法终止。')
    table(['干预', '元数据重读', '实际状态', '符合预期'],
          [[r['trial_id'], str(r.get('metadata_rebound')), r['status'], str(r.get('matches_expectation'))]
           for r in by['E2']], [.45, .17, .22, .16])
    text('missing_end 是语法负对照，不能算作语义缺陷检出。其余故障应在真实字节重读后检查语义。单一源案例和人工故障矩阵只能说明这些故障类别受到约束，不能估计未知编译器错误的总体检出率。独立的数值证书干预还包含事件顺序、守卫和 fresh 绑定，直接交由真实 Lean 检查器判定。')
    syntax_errors = [r for r in by['E2'] if r['trial_id'] == 'missing_end' and r['status'] == 'execution_error']
    if syntax_errors:
        text('主实验的 missing_end 行记录为 execution_error：目标解析器已报“缺少终止 end”，随后实验器仍尝试绑定规范报告，导致二次异常。这是实验器分类问题，不是错误模型被接受。主实验原始结果保留 17/18 符合预期，不作事后改写。v1.1 将语法拒绝单独记录，修复与边界复核另行登记在补充实验中。')
    heading('E3 双向具体迹与形式证据')
    text(f"本次记录 {groups['E3']['observed']}/{groups['E3']['registered']} 个具体调度，逐前缀比较 {summary['trace_prefixes']} 次世界快照；其中完整执行 {summary['completed_schedules']}，按调度被拒绝 {summary['rejected_schedules']}。两个方向分别使用源码解释器、实际目标解释器产生输入，再交叉重放。")
    text('场景包含单会话、两个顺序会话、两个及三个并发会话、重放、跨会话错配、错误密钥实例和攻击者构造的未约简投影项。对比线性/持久事实的完整参数与重数、fresh 使用、攻击者知识以及有序事件参数，不仅比较事件名称。负场景还要求在登记的最后一步拒绝，避免两个执行器提前失败造成假一致。')
    table(['证据', '实测状态'], [
        ['V4 定理审计', json.dumps(by['formal-audit'], ensure_ascii=False)],
        ['闭合 Lean 实例', f"{groups['E3-closed']['expectation_matched']}/{groups['E3-closed']['registered']} 个编译符合预期"],
        ['Python / Lean 规范化', f"{sum(r.get('vectors', 0) for r in by['E3-normalization'])} 个项实例，去重 {summary.get('normalizer_unique_vectors', '未记录')} 个；符合预期 {groups['E3-normalization']['expectation_matched']} 次"],
    ], [.28, .72])
    text('源码解释器直接执行原始动作，不读取编译器见证；目标解释器读取实际规则及 let 展开。两者共享项表示、规范化器和有限目标解析器，存在共同错误风险。规范化的 Lean 差分检查降低这一风险，但没有消除共享可信基。有限调度和有限项检查均不构成穷尽性证明。')
    text('已有 V4 证明覆盖核心项编码/解码、等式与规范化、替换、Dolev-Yao 推导、单步及任意有限核心迹的双向对应，以及核心事件性质。闭合实例把当前候选绑定到这些核心定理。尚缺原始 DSL 调度到核心语义、官方 Tamarin 规则/攻击者/管理步、实际公式解释和自然语言合同来源的连接证明。')
    heading('E4 官方 Tamarin 对照')
    runtime = results.get('preflight', {}).get('proof_runtime', {})
    text(f"真实运行预检 ready={runtime.get('ready')}。本次 Tamarin 证明调用计数：{results.get('execution_budget', {}).get('tamarin_calls', 0)}。登记 canonical 与持久状态故障的可执行性/单射认证共 4 行；未执行行不得当作已证明、攻击未找到或实验通过。")
    if not runtime.get('ready'):
        text('预检阻塞原因：' + json.dumps(runtime.get('reason', {}), ensure_ascii=False))
        guest = results.get('preflight', {}).get('guest_memory_diagnostic', {})
        text('本机 guest 诊断：' + json.dumps(guest, ensure_ascii=False))
        text('独立内存探针在成功设置并重读 64 MiB 的 RLIMIT_AS 后尝试分配 128 MiB，返回码 4 表示超限分配仍成功。现有证明运行器因此拒绝启动。未降低内存保障门槛，未将静态检查替代为官方工具结果。需修复真实硬内存隔离环境后另行登记 E4。')
    table(['登记试验', '实际状态'], [[r['trial_id'], r['status']] for r in by['E4']], [.65, .35])
    heading('E5 修复对照与真实模型小样本')
    text('修复对照对同一个冻结候选主动删除一个 transcript 字段，比较修复关闭/开启；开启只允许根据编译器的字段不匹配诊断修复动作计划，再重新编译，需求环境保持固定。这是修复机制的独立证据，不是整体系统收益或所有模块有效性的证明。')
    table(['登记试验', '修复开启', '实际状态', '符合预期'],
          [[r['trial_id'], str(r['correction_enabled']), r['status'], str(r.get('matches_expectation'))]
           for r in by['E5-repair']], [.46, .14, .24, .16])
    text('模型登记为 2 个公开案例 × 2 次重复 × 3 种表示：直接输出 Tamarin、动作计划、动作计划加确定性 transcript 修复。每次只调用一次生成接口，不提供参考动作计划或目标答案；调用请求、响应、原始 CLI 日志、用量记录与校验报告分别存档。三组只对有限规范符合度进行比较。直接代码组需要满足当前规范化命名和结构，因此不能把拒绝率解释为一般 Tamarin 建模准确率。')
    table(['表示', '登记', '调用', '内核通过', '未执行'],
          [[r['arm'], r['registered'], r['host_calls'], r['kernel_checked'], r['not_executed']]
           for r in summary['model_arms']], [.48, .13, .13, .14, .12])
    text(f"请求模型为 {manifest['model_requested']}，推理档位 low。CLI 未提供可信执行模型身份，seed/temperature 不受本次控制，提供方内部重试无法完整计数。主机调用上限 12，单次 90 秒，观测 token 上限 120000；观测用量不是计费硬上限。")
    text('样本仅用于发现格式和实现问题，不作统计显著性推断。未评估 RAG 消融、完整代理闭环、隐藏协议泛化、自然语言保真或最终安全性。缺少这些指标时不作零值填补。')
    if any(r.get('error') for r in by['E5-model']):
        table(['实际派发的模型试验', '状态 / 原因'], [[r['trial_id'], r['status'] + ': ' + str(r.get('error', r.get('reason', '')))[:900]]
            for r in by['E5-model'] if r['status'] != 'not_executed'], [.42, .58])
        timeouts = [r for r in by['E5-model'] if r.get('error', {}).get('type') == 'TimeoutError']
        if timeouts:
            skipped = sum(r['status'] == 'not_executed' for r in by['E5-model'])
            text(f'生成调用在 90 秒内没有完成且未返回候选，无法据此判断模型质量，也不足以区分连接问题与慢速推理。剩余 {skipped} 个登记试验停止派发；本次不计算三组的准确率或修复收益。用量未返回时，观测 token 为 0 不代表实际消耗或费用为 0。')
    heading('E6 性能与资源')
    text('6 个配置各登记 3 次顺序运行。编译和 lower_candidate 用 Python 单调时钟计时；Lean gate 包含重新绑定、真实子进程、模块导入及结果复核，不等于纯定理求值时间。内存使用 tracemalloc 的 Python 分配峰值，不含 Lean 子进程 RSS。没有冷热缓存随机化，不作渐近复杂度结论。')
    def measure(r, k, scale=1):
        x = r[k]
        return '-' if x is None else f"{x['median'] * scale:.2f} [{x['minimum'] * scale:.2f}, {x['maximum'] * scale:.2f}]"
    table(['字段/密钥', 'n / 通过', '编译 ms', 'lower ms', 'Lean gate s', 'Python KiB'],
          [[f"{r['width']}/{r['keys']}", f"{r['recorded']}/{r['passed']}", measure(r, 'compile_seconds', 1000),
            measure(r, 'lowering_seconds', 1000), measure(r, 'lean_gate_seconds'), measure(r, 'python_peak_allocations_bytes', 1/1024)]
           for r in summary['performance']], [.13, .12, .18, .18, .20, .19])
    text('各性能格给出中位数 [最小值, 最大值]；精确逐次数据在 measurements.csv 和 results.json。字段宽度与注册密钥数量是两组独立扩展，不是二维完整交叉设计。')
    arity_failures = [r for r in by['E6'] if r.get('error', {}).get('message', '').endswith('must be a list of at most 32 terms')]
    if arity_failures:
        text(f'字段宽度 32 的 {len(arity_failures)} 次运行在编译阶段均被 AST 参数上限拒绝：状态包含 owner，32 个字段形成 33 参数事实，超过当前每个事实最多 32 项的上限。该配置没有编译/Lean 耗时样本，表内用缺失符号显示；不能填为 0 毫秒，也不能从性能分母删除。字段宽度 31/32 的后续边界复核单列，不替换这些主实验失败。')
    if summary.get('followup'):
        heading('补充复核：报告分类与字段边界')
        text('该补充实验在观察主实验异常后登记，属于探索性复核，不是新的隐藏样本。主实验采用实验器 v1.0；v1.1 只修复语法负对照的报告分类。编译器及证明语义没有为追求通过而扩大上限。两个清单、源码快照与结果分别保留。')
        table(['登记复核', '实际状态', '符合预期'], [[r['trial_id'], r['status'], str(r.get('matches_expectation'))]
            for r in summary['followup']['rows']], [.40, .40, .20])
        text('补充源快照未变：' + str(summary['followup'].get('source_snapshot_unchanged')) +
            '。预算与调用：' + json.dumps(summary['followup'].get('execution_budget', {}), ensure_ascii=False))
    heading('失败、未完成项及后续实施顺序')
    failures = [(name, entry) for name, entry in results.get('groups', {}).items() if entry['status'] != 'finished']
    if failures:
        for name, entry in failures: text(name + ': ' + json.dumps(entry, ensure_ascii=False))
    for group in summary['groups']:
        if group['expectation_failed'] or group['not_executed_or_missing']:
            text(f"{group['name']}：不符合预期 {group['expectation_failed']}，未执行或缺失 {group['not_executed_or_missing']}。详细原因按原始行保存，不从分母删除。")
    text('下一步依次为：修复可审计的 Tamarin 硬内存执行环境并补跑 E4；对源码合同到核心规则的调度连接给出证明；接通官方目标语义与性质解释；扩展无状态接受、持久状态和更多密码构造；最后使用人工审核的多协议家族及冻结外部基准进行盲测、RAG/代理消融。以上工作完成前，生产端 full_compiler_correctness / protocol_security / natural_language_fidelity 标志仍为 false。')
    heading('复现与证据索引')
    text('固定清单：frozen-manifest.json；源码副本：source-snapshot/；输入：inputs/；逐行结果：results.json、measurements.csv；事件日志：observations.jsonl。E1/E2/E3/E5/E6 子目录保存实际模型、内核报告、具体前缀及调用响应；正式定理审计为 formal-audit.json。')
    text('清单 SHA-256：' + manifest['manifest_sha256'])
    text('源码集合 SHA-256：' + manifest['source_snapshot_sha256'])
    text('本次预算与实际计数：' + json.dumps(results.get('execution_budget', {}), ensure_ascii=False))
    text(f"Lean 实验预留 {results.get('lean_process_reservations')} 次，观测正式查询/编译子进程 {results.get('lean_process_calls_observed')} 次。Lean 工具版本探测另行包含在实际传输收据内，未计入查询次数。")
    text('在源码快照对应的仓库环境安装项目依赖，配置同版 Lean 与受支持的 Tamarin 运行器后，可执行 .venv/Scripts/python.exe tools/evaluation/run_compiler_v4_experiments.py --output <新目录>。每次新运行重新登记清单，拒绝覆盖旧实验；恢复后补跑应另建清单，不能改写本次结果。')
    return p


def render(root, *, pdf=False):
    root = Path(root).resolve()
    manifest = json.loads((root / 'frozen-manifest.json').read_text(encoding='utf-8'))
    results = json.loads((root / 'results.json').read_text(encoding='utf-8'))
    summary = aggregate(manifest, results)
    normalization = root / 'E3-normalization.json'
    if normalization.is_file():
        vectors = json.loads(normalization.read_text(encoding='utf-8'))['vectors']
        summary['normalizer_unique_vectors'] = len({json.dumps(t, sort_keys=True) for t in vectors})
    followup = root / 'supplemental/boundaries/results.json'
    if followup.is_file():
        summary['followup'] = json.loads(followup.read_text(encoding='utf-8'))
    (root / 'summary.json').write_text(json.dumps(summary, ensure_ascii=False, indent=2) + '\n', encoding='utf-8')
    rows = results['rows']
    fields = sorted(set(k for r in rows for k in r))
    with (root / 'measurements.csv').open('w', encoding='utf-8-sig', newline='') as stream:
        writer = csv.DictWriter(stream, fieldnames=fields)
        writer.writeheader()
        for r in rows:
            writer.writerow({k: json.dumps(v, ensure_ascii=False) if isinstance(v, (dict, list)) else v for k, v in r.items()})
    content = sections(manifest, results, summary)
    markup = ['<!doctype html><html lang="zh-CN"><meta charset="utf-8"><meta name="viewport" content="width=device-width"><title>SYLPH-TR V4 实验报告</title>',
        '<style>body{font:16px/1.75 system-ui,"Microsoft YaHei",sans-serif;max-width:1100px;margin:45px auto;padding:0 24px;color:#17263b}h1{font-size:32px}h2{font-size:23px;margin-top:38px}table{border-collapse:collapse;width:100%;font-size:14px;margin:18px 0}th,td{border-bottom:1px solid #dce3eb;padding:8px;text-align:left;overflow-wrap:anywhere}th{background:#edf2f7}p{overflow-wrap:anywhere}a{color:#125b9c}.meta{color:#53677d}</style>',
        '<h1>SYLPH-TR 编译器 V4 实验报告</h1><p class="meta">2026-10-18 · 公开开发实验 · 真实 Lean / 模型调用收据</p>',
        '<p><a href="results.json">原始结果</a> · <a href="measurements.csv">逐行 CSV</a> · <a href="frozen-manifest.json">冻结清单</a> · <a href="preflight.json">运行预检</a></p>']
    for kind, value in content:
        if kind in {'text', 'heading'}:
            tag = 'p' if kind == 'text' else 'h2'
            markup.append(f'<{tag}>{html.escape(value)}</{tag}>')
        else:
            headers, data, _ = value
            markup.append('<table><thead><tr>' + ''.join('<th>'+html.escape(str(v))+'</th>' for v in headers) + '</tr></thead><tbody>')
            markup.extend('<tr>' + ''.join('<td>'+html.escape(str(v))+'</td>' for v in r) + '</tr>' for r in data)
            markup.append('</tbody></table>')
    markup.append('</html>')
    (root / 'report.html').write_text('\n'.join(markup), encoding='utf-8')
    if not pdf: return summary
    from reportlab.lib import colors
    from reportlab.lib.enums import TA_LEFT
    from reportlab.lib.pagesizes import A4
    from reportlab.lib.styles import ParagraphStyle
    from reportlab.pdfbase import pdfmetrics
    from reportlab.pdfbase.ttfonts import TTFont
    from reportlab.platypus import SimpleDocTemplate, Paragraph, Spacer, Table, TableStyle, KeepTogether
    pdfmetrics.registerFont(TTFont('ReportChinese', 'C:/Windows/Fonts/simsun.ttc', subfontIndex=0))
    style = ParagraphStyle('body', fontName='ReportChinese', fontSize=9.3, leading=15.4,
        textColor=colors.HexColor('#17263b'), spaceAfter=8, wordWrap='CJK', splitLongWords=True)
    title = ParagraphStyle('title', parent=style, fontSize=23, leading=32, spaceAfter=12)
    sub = ParagraphStyle('sub', parent=style, fontSize=12.5, leading=19, spaceBefore=15, spaceAfter=8, keepWithNext=True)
    cell = ParagraphStyle('cell', parent=style, fontSize=8.1, leading=12, spaceAfter=0)
    flow = [Paragraph('SYLPH-TR 编译器 V4', title), Paragraph('实验报告 / 2026-10-18', sub),
            Paragraph('公开开发实验 · 源码与目标独立执行 · 真实 Lean 和模型调用收据', style), Spacer(1, 10)]
    width = A4[0] - 88
    def para(t, s=style): return Paragraph(html.escape(str(t)), s)
    for kind, value in content:
        if kind == 'text': flow.append(para(value))
        elif kind == 'heading': flow.append(para(value, sub))
        else:
            headers, data, widths = value
            widths = [width*v for v in widths] if widths else [width/len(headers)]*len(headers)
            grid = [[para(v, cell) for v in headers]] + [[para(v, cell) for v in r] for r in data]
            tab = Table(grid, colWidths=widths, repeatRows=1, hAlign='LEFT')
            tab.setStyle(TableStyle([('BACKGROUND', (0, 0), (-1, 0), colors.HexColor('#edf2f7')),
                ('LINEBELOW', (0, 0), (-1, -1), .35, colors.HexColor('#dce3eb')),
                ('VALIGN', (0, 0), (-1, -1), 'TOP'), ('LEFTPADDING', (0, 0), (-1, -1), 6),
                ('RIGHTPADDING', (0, 0), (-1, -1), 6), ('TOPPADDING', (0, 0), (-1, -1), 5),
                ('BOTTOMPADDING', (0, 0), (-1, -1), 5)]))
            flow.extend([tab, Spacer(1, 9)])
    def footer(canvas, doc):
        canvas.saveState()
        canvas.setStrokeColor(colors.HexColor('#dce3eb')); canvas.line(44, 36, A4[0]-44, 36)
        canvas.setFont('ReportChinese', 8); canvas.setFillColor(colors.HexColor('#53677d'))
        canvas.drawString(44, 23, 'SYLPH-TR / V4 development experiment / 2026-10-18')
        canvas.drawRightString(A4[0]-44, 23, str(doc.page)); canvas.restoreState()
    destination = root / 'output/pdf/compiler-v4-experiment-report.pdf'
    destination.parent.mkdir(parents=True, exist_ok=True)
    SimpleDocTemplate(str(destination), pagesize=A4, leftMargin=44, rightMargin=44,
        topMargin=42, bottomMargin=49, title='SYLPH-TR 编译器 V4 实验报告', author='SYLPH-TR').build(flow, onFirstPage=footer, onLaterPages=footer)
    digest = hashlib.sha256(destination.read_bytes()).hexdigest()
    (root / 'report-artifact.json').write_text(json.dumps({'pdf': str(destination), 'pdf_sha256': digest,
        'renderer_sha256': hashlib.sha256(Path(__file__).read_bytes()).hexdigest(),
        'main_results_sha256': hashlib.sha256((root / 'results.json').read_bytes()).hexdigest(),
        'main_manifest_sha256': manifest['manifest_sha256'],
        'main_frozen_renderer_sha256': manifest['source_manifest'].get('tools/evaluation/render_compiler_v4_report.py'),
        'followup_results_sha256': hashlib.sha256(followup.read_bytes()).hexdigest() if followup.is_file() else None}, indent=2), encoding='utf-8')
    return summary


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('results_directory', type=Path)
    parser.add_argument('--pdf', action='store_true')
    args = parser.parse_args()
    summary = render(args.results_directory, pdf=args.pdf)
    print(json.dumps(summary, ensure_ascii=False, indent=2))

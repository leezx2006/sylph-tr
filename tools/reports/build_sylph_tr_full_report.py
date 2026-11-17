"""Build the complete Sylph-TR engineering report as a polished DOCX."""

from __future__ import annotations

from pathlib import Path

from docx import Document
from docx.enum.section import WD_SECTION
from docx.enum.table import WD_CELL_VERTICAL_ALIGNMENT, WD_TABLE_ALIGNMENT
from docx.enum.text import WD_ALIGN_PARAGRAPH, WD_BREAK, WD_LINE_SPACING
from docx.oxml import OxmlElement
from docx.oxml.ns import qn
from docx.shared import Inches, Pt, RGBColor


ROOT = Path(__file__).resolve().parents[2]
OUTPUT = ROOT / "docs" / "reports" / "Sylph-TR_四层Benchmark完整工程汇报报告.docx"

BLUE = "2E74B5"
DARK_BLUE = "1F4D78"
INK = "243142"
MUTED = "5F6B78"
LIGHT = "F2F4F7"
BLUE_GRAY = "E8EEF5"
PALE_BLUE = "F4F7FB"
GREEN = "E7F4EA"
AMBER = "FFF4D6"
RED = "FCE8E6"
WHITE = "FFFFFF"
LINE = "CBD3DC"


def set_cell_shading(cell, fill: str) -> None:
    tc_pr = cell._tc.get_or_add_tcPr()
    shd = tc_pr.find(qn("w:shd"))
    if shd is None:
        shd = OxmlElement("w:shd")
        tc_pr.append(shd)
    shd.set(qn("w:fill"), fill)


def set_cell_margins(cell, top=80, start=120, bottom=80, end=120) -> None:
    tc = cell._tc
    tc_pr = tc.get_or_add_tcPr()
    tc_mar = tc_pr.first_child_found_in("w:tcMar")
    if tc_mar is None:
        tc_mar = OxmlElement("w:tcMar")
        tc_pr.append(tc_mar)
    for edge, value in (("top", top), ("start", start), ("bottom", bottom), ("end", end)):
        node = tc_mar.find(qn(f"w:{edge}"))
        if node is None:
            node = OxmlElement(f"w:{edge}")
            tc_mar.append(node)
        node.set(qn("w:w"), str(value))
        node.set(qn("w:type"), "dxa")


def set_table_borders(table, color=LINE, size="6") -> None:
    tbl_pr = table._tbl.tblPr
    borders = tbl_pr.find(qn("w:tblBorders"))
    if borders is None:
        borders = OxmlElement("w:tblBorders")
        tbl_pr.append(borders)
    for edge in ("top", "left", "bottom", "right", "insideH", "insideV"):
        tag = borders.find(qn(f"w:{edge}"))
        if tag is None:
            tag = OxmlElement(f"w:{edge}")
            borders.append(tag)
        tag.set(qn("w:val"), "single")
        tag.set(qn("w:sz"), size)
        tag.set(qn("w:space"), "0")
        tag.set(qn("w:color"), color)


def set_repeat_table_header(row) -> None:
    tr_pr = row._tr.get_or_add_trPr()
    tbl_header = OxmlElement("w:tblHeader")
    tbl_header.set(qn("w:val"), "true")
    tr_pr.append(tbl_header)


def set_table_geometry(table, widths: list[int], indent=120) -> None:
    total = sum(widths)
    table.autofit = False
    table.alignment = WD_TABLE_ALIGNMENT.LEFT
    tbl_pr = table._tbl.tblPr
    tbl_layout = tbl_pr.find(qn("w:tblLayout"))
    if tbl_layout is None:
        tbl_layout = OxmlElement("w:tblLayout")
        tbl_pr.append(tbl_layout)
    tbl_layout.set(qn("w:type"), "fixed")
    tbl_w = tbl_pr.find(qn("w:tblW"))
    if tbl_w is None:
        tbl_w = OxmlElement("w:tblW")
        tbl_pr.append(tbl_w)
    tbl_w.set(qn("w:w"), str(total))
    tbl_w.set(qn("w:type"), "dxa")
    tbl_ind = tbl_pr.find(qn("w:tblInd"))
    if tbl_ind is None:
        tbl_ind = OxmlElement("w:tblInd")
        tbl_pr.append(tbl_ind)
    tbl_ind.set(qn("w:w"), str(indent))
    tbl_ind.set(qn("w:type"), "dxa")
    grid = table._tbl.tblGrid
    for child in list(grid):
        grid.remove(child)
    for width in widths:
        grid_col = OxmlElement("w:gridCol")
        grid_col.set(qn("w:w"), str(width))
        grid.append(grid_col)
    for row in table.rows:
        for cell, width in zip(row.cells, widths):
            tc_pr = cell._tc.get_or_add_tcPr()
            tc_w = tc_pr.find(qn("w:tcW"))
            if tc_w is None:
                tc_w = OxmlElement("w:tcW")
                tc_pr.append(tc_w)
            tc_w.set(qn("w:w"), str(width))
            tc_w.set(qn("w:type"), "dxa")
            cell.width = Inches(width / 1440)
            set_cell_margins(cell)


def set_run_font(run, size=None, bold=None, color=None, name="Calibri", east_asia="Microsoft YaHei"):
    run.font.name = name
    run._element.get_or_add_rPr().get_or_add_rFonts().set(qn("w:ascii"), name)
    run._element.get_or_add_rPr().get_or_add_rFonts().set(qn("w:hAnsi"), name)
    run._element.get_or_add_rPr().get_or_add_rFonts().set(qn("w:eastAsia"), east_asia)
    if size is not None:
        run.font.size = Pt(size)
    if bold is not None:
        run.bold = bold
    if color:
        run.font.color.rgb = RGBColor.from_string(color)


def style_paragraph_runs(paragraph, size=11, color=INK, bold=None, name="Calibri") -> None:
    for run in paragraph.runs:
        set_run_font(run, size=size, bold=bold, color=color, name=name)


def add_page_field(paragraph) -> None:
    paragraph.alignment = WD_ALIGN_PARAGRAPH.RIGHT
    run = paragraph.add_run()
    fld_begin = OxmlElement("w:fldChar")
    fld_begin.set(qn("w:fldCharType"), "begin")
    instr = OxmlElement("w:instrText")
    instr.set(qn("xml:space"), "preserve")
    instr.text = " PAGE "
    fld_sep = OxmlElement("w:fldChar")
    fld_sep.set(qn("w:fldCharType"), "separate")
    fld_text = OxmlElement("w:t")
    fld_text.text = "1"
    fld_end = OxmlElement("w:fldChar")
    fld_end.set(qn("w:fldCharType"), "end")
    for element in (fld_begin, instr, fld_sep, fld_text, fld_end):
        run._r.append(element)
    set_run_font(run, size=9, color=MUTED)


def add_heading(doc: Document, text: str, level=1):
    paragraph = doc.add_heading(text, level=level)
    paragraph.paragraph_format.keep_with_next = True
    return paragraph


def add_body(doc: Document, text: str, *, bold_prefix: str | None = None):
    paragraph = doc.add_paragraph()
    if bold_prefix and text.startswith(bold_prefix):
        first = paragraph.add_run(bold_prefix)
        set_run_font(first, bold=True, size=11, color=INK)
        rest = paragraph.add_run(text[len(bold_prefix):])
        set_run_font(rest, size=11, color=INK)
    else:
        run = paragraph.add_run(text)
        set_run_font(run, size=11, color=INK)
    return paragraph


def add_bullet(doc: Document, text: str, level=0):
    style = "List Bullet" if level == 0 else "List Bullet 2"
    paragraph = doc.add_paragraph(style=style)
    paragraph.paragraph_format.keep_together = True
    run = paragraph.add_run(text)
    set_run_font(run, size=11, color=INK)
    return paragraph


def add_number(doc: Document, text: str):
    paragraph = doc.add_paragraph(style="List Number")
    paragraph.paragraph_format.keep_together = True
    run = paragraph.add_run(text)
    set_run_font(run, size=11, color=INK)
    return paragraph


def add_code(doc: Document, text: str):
    table = doc.add_table(rows=1, cols=1)
    set_table_geometry(table, [9360])
    set_table_borders(table, color="C7D1DD", size="4")
    cell = table.cell(0, 0)
    set_cell_shading(cell, PALE_BLUE)
    paragraph = cell.paragraphs[0]
    paragraph.paragraph_format.space_before = Pt(2)
    paragraph.paragraph_format.space_after = Pt(2)
    run = paragraph.add_run(text)
    set_run_font(run, size=9, color=DARK_BLUE, name="Consolas", east_asia="Microsoft YaHei")
    doc.add_paragraph().paragraph_format.space_after = Pt(0)
    return table


def add_callout(doc: Document, title: str, text: str, fill=BLUE_GRAY):
    table = doc.add_table(rows=1, cols=1)
    set_table_geometry(table, [9360])
    set_table_borders(table, color=BLUE, size="8")
    cell = table.cell(0, 0)
    set_cell_shading(cell, fill)
    paragraph = cell.paragraphs[0]
    first = paragraph.add_run(f"{title}  ")
    set_run_font(first, size=11, bold=True, color=DARK_BLUE)
    rest = paragraph.add_run(text)
    set_run_font(rest, size=10.5, color=INK)
    doc.add_paragraph().paragraph_format.space_after = Pt(0)


def add_table(doc: Document, headers: list[str], rows: list[list[str]], widths: list[int], *, header_fill=LIGHT):
    table = doc.add_table(rows=1, cols=len(headers))
    set_table_geometry(table, widths)
    set_table_borders(table)
    set_repeat_table_header(table.rows[0])
    for index, header in enumerate(headers):
        cell = table.rows[0].cells[index]
        set_cell_shading(cell, header_fill)
        cell.vertical_alignment = WD_CELL_VERTICAL_ALIGNMENT.CENTER
        paragraph = cell.paragraphs[0]
        paragraph.alignment = WD_ALIGN_PARAGRAPH.LEFT
        run = paragraph.add_run(header)
        set_run_font(run, size=9.5, bold=True, color=DARK_BLUE)
    for row_index, values in enumerate(rows):
        cells = table.add_row().cells
        if row_index % 2:
            for cell in cells:
                set_cell_shading(cell, "FAFBFC")
        for index, value in enumerate(values):
            cells[index].vertical_alignment = WD_CELL_VERTICAL_ALIGNMENT.TOP
            paragraph = cells[index].paragraphs[0]
            paragraph.paragraph_format.space_after = Pt(1)
            run = paragraph.add_run(str(value))
            set_run_font(run, size=9.2, color=INK)
    set_table_geometry(table, widths)
    doc.add_paragraph().paragraph_format.space_after = Pt(0)
    return table


def add_pipeline(doc: Document):
    rows = [
        ["输入", "自然语言协议 + 威胁模型 + 安全目标", "模型可见"],
        ["Sylph-TR", "微调专用 LLM 生成 .spthy / 计划 / 性质 / 修复", "项目主体，训练与推理仍在建设"],
        ["第 1 层", "syntax_wellformed：语法、良构、include 与候选安全", "Tamarin + 安全准备"],
        ["第 2 层", "executability：隐藏 exists-trace 多目标可达性", "Tamarin 证明"],
        ["第 3 层", "property_verification：隐藏安全 lemma 与 oracle 对照", "Tamarin 证明 / 攻击"],
        ["第 4 层", "semantic_fidelity：结构、状态与数据流语义契约", "AST-lite 确定性检查"],
        ["输出", "JSON / JSONL / CSV / 日志 + Web 可视化", "可复现评分"],
    ]
    add_table(doc, ["阶段", "职责", "实现性质"], rows, [1500, 5300, 2560], header_fill=BLUE_GRAY)


def configure_document(doc: Document) -> None:
    section = doc.sections[0]
    section.page_width = Inches(8.5)
    section.page_height = Inches(11)
    section.top_margin = Inches(1)
    section.right_margin = Inches(1)
    section.bottom_margin = Inches(1)
    section.left_margin = Inches(1)
    section.header_distance = Inches(0.492)
    section.footer_distance = Inches(0.492)
    section.different_first_page_header_footer = True

    styles = doc.styles
    normal = styles["Normal"]
    normal.font.name = "Calibri"
    normal.font.size = Pt(11)
    normal._element.rPr.rFonts.set(qn("w:ascii"), "Calibri")
    normal._element.rPr.rFonts.set(qn("w:hAnsi"), "Calibri")
    normal._element.rPr.rFonts.set(qn("w:eastAsia"), "Microsoft YaHei")
    normal.font.color.rgb = RGBColor.from_string(INK)
    normal.paragraph_format.space_before = Pt(0)
    normal.paragraph_format.space_after = Pt(6)
    normal.paragraph_format.line_spacing = 1.10

    heading_tokens = {
        "Heading 1": (16, BLUE, 16, 8),
        "Heading 2": (13, BLUE, 12, 6),
        "Heading 3": (12, DARK_BLUE, 8, 4),
    }
    for style_name, (size, color, before, after) in heading_tokens.items():
        style = styles[style_name]
        style.font.name = "Calibri"
        style.font.size = Pt(size)
        style.font.bold = True
        style.font.color.rgb = RGBColor.from_string(color)
        style._element.rPr.rFonts.set(qn("w:ascii"), "Calibri")
        style._element.rPr.rFonts.set(qn("w:hAnsi"), "Calibri")
        style._element.rPr.rFonts.set(qn("w:eastAsia"), "Microsoft YaHei")
        style.paragraph_format.space_before = Pt(before)
        style.paragraph_format.space_after = Pt(after)
        style.paragraph_format.keep_with_next = True

    for name in ("List Bullet", "List Bullet 2", "List Number"):
        style = styles[name]
        style.font.name = "Calibri"
        style.font.size = Pt(11)
        style._element.rPr.rFonts.set(qn("w:eastAsia"), "Microsoft YaHei")
        style.paragraph_format.space_after = Pt(8)
        style.paragraph_format.line_spacing_rule = WD_LINE_SPACING.MULTIPLE
        style.paragraph_format.line_spacing = 1.167
    styles["List Bullet"].paragraph_format.left_indent = Inches(0.5)
    styles["List Bullet"].paragraph_format.first_line_indent = Inches(-0.25)
    styles["List Number"].paragraph_format.left_indent = Inches(0.5)
    styles["List Number"].paragraph_format.first_line_indent = Inches(-0.25)
    styles["List Bullet 2"].paragraph_format.left_indent = Inches(0.75)
    styles["List Bullet 2"].paragraph_format.first_line_indent = Inches(-0.25)

    header = section.header
    paragraph = header.paragraphs[0]
    paragraph.alignment = WD_ALIGN_PARAGRAPH.LEFT
    paragraph.paragraph_format.space_after = Pt(2)
    run = paragraph.add_run("SYLPH-TR  ·  ENGINEERING REPORT")
    set_run_font(run, size=8.5, bold=True, color=MUTED)
    p_pr = paragraph._p.get_or_add_pPr()
    borders = OxmlElement("w:pBdr")
    bottom = OxmlElement("w:bottom")
    bottom.set(qn("w:val"), "single")
    bottom.set(qn("w:sz"), "6")
    bottom.set(qn("w:space"), "4")
    bottom.set(qn("w:color"), LINE)
    borders.append(bottom)
    p_pr.append(borders)
    add_page_field(section.footer.paragraphs[0])


def build_report() -> Document:
    doc = Document()
    configure_document(doc)
    props = doc.core_properties
    props.title = "Sylph-TR 四层 Benchmark 完整工程汇报报告"
    props.subject = "功能、结构、原理、验证与部署"
    props.author = "Sylph-TR Project"
    props.keywords = "Sylph-TR, Tamarin, LLM, Benchmark, Semantic Contract"

    # Cover
    cover = doc.add_paragraph()
    cover.paragraph_format.space_before = Pt(74)
    cover.paragraph_format.space_after = Pt(14)
    run = cover.add_run("SYLPH-TR")
    set_run_font(run, size=34, bold=True, color=BLUE)
    subtitle = doc.add_paragraph()
    subtitle.paragraph_format.space_after = Pt(18)
    run = subtitle.add_run("四层 Benchmark 完整工程汇报报告")
    set_run_font(run, size=23, bold=True, color=INK)
    strap = doc.add_paragraph()
    strap.paragraph_format.space_after = Pt(28)
    run = strap.add_run("功能 · 结构 · 原理 · 接口 · 部署 · 验证 · 路线图")
    set_run_font(run, size=12, color=MUTED)
    add_callout(
        doc,
        "项目定位",
        "Sylph-TR 是面向 Tamarin Prover 的专用大语言模型项目；Benchmark 是用于评估该模型生成结果的内部工程系统，不是项目本体。",
        fill=BLUE_GRAY,
    )
    meta = doc.add_table(rows=4, cols=2)
    set_table_geometry(meta, [2700, 6660])
    set_table_borders(meta, color="D8DEE6", size="4")
    for row, (label, value) in zip(
        meta.rows,
        [
            ("报告版本", "v1.0 / 2026-07-27"),
            ("工程版本", "Sylph-TR 0.3.0.dev0"),
            ("验证环境", "Oracle VM · Tamarin Prover 1.12.0 · Maude 3.5.1"),
            ("当前范围", "7 个参考案例 + 6 个最小漏洞变体 + 四层评测链"),
        ],
    ):
        set_cell_shading(row.cells[0], LIGHT)
        for index, value in enumerate((label, value)):
            run = row.cells[index].paragraphs[0].add_run(value)
            set_run_font(run, size=10, bold=index == 0, color=DARK_BLUE if index == 0 else INK)
    doc.add_paragraph()
    note = doc.add_paragraph()
    note.alignment = WD_ALIGN_PARAGRAPH.CENTER
    run = note.add_run("工程汇报稿｜依据当前仓库实现与真实验证结果编制")
    set_run_font(run, size=9, color=MUTED)
    doc.add_page_break()

    # Executive summary
    add_heading(doc, "执行摘要", 1)
    add_body(
        doc,
        "Sylph-TR 的目标是将自然语言安全协议、威胁模型和安全目标转换为可验证且语义忠实的 Tamarin `.spthy` 模型。当前仓库已经形成“项目本体规划 + 可运行 Benchmark 评测基础设施”的清晰分层：训练权重、推理服务与自动修复仍在建设；案例契约、四层评测、受限 API、Web 控制台和 Oracle VM 验证链已经可运行。",
    )
    add_pipeline(doc)
    add_heading(doc, "本次交付结论", 2)
    for text in [
        "第四层 `semantic_fidelity` 已接入顺序门禁 pipeline，不再只是 YAML 占位定义。",
        "7 个案例已升级到 `semantic_contract.yaml v2`，参考模型共有 30 条语义约束；参考与变体合计 56 条可评分约束。",
        "第四层采用 AST-lite 平衡结构解析，检查 builtin、新鲜值、状态线性、签名载荷和敏感数据流，不以全文字符串相等冒充语义判断。",
        "前端能够显示第四层状态、SC 指标和逐条布尔约束证据；后端健康接口报告四层能力。",
        "本地 29 项测试通过、1 项真实 Tamarin 测试按环境跳过；Oracle VM 上共享密钥参考/漏洞对 2/2 真实四层验证通过。",
    ]:
        add_bullet(doc, text)
    add_callout(
        doc,
        "重要边界",
        "“四层通过”不表示与自然语言完全等价。",
        fill=AMBER,
    )

    # 1
    add_heading(doc, "1. 项目定义、目标与边界", 1)
    add_heading(doc, "1.1 Sylph-TR 是什么", 2)
    add_body(
        doc,
        "Sylph-TR 是一个面向 Tamarin Prover 的专用 LLM 项目。它希望通过微调，使模型能够理解安全协议中的角色、密钥、消息流、攻击者能力和安全目标，并生成可由 Tamarin 验证的形式化模型。",
    )
    add_heading(doc, "1.2 Benchmark 是什么", 2)
    add_body(
        doc,
        "Benchmark 是 Sylph-TR 的内部评价系统。它接收 LLM 生成的 `.spthy` 候选，依据固定案例、隐藏证明义务和语义契约进行分层检查，输出可复现的指标和诊断。Benchmark 不负责生成代码，也不代表已经训练完成 Sylph-TR。",
    )
    add_heading(doc, "1.3 四类目标任务", 2)
    add_table(
        doc,
        ["任务", "输入", "目标输出", "当前状态"],
        [
            ["ModelGen", "协议描述 + 威胁模型 + 安全目标", "完整 `.spthy`", "评测器可用；模型未发布"],
            ["PlanGen", "自然语言协议", "角色、密钥、消息流、性质计划", "schema 已规划"],
            ["PropertyGen", "自然语言安全目标", "action facts + lemmas", "案例中已有参考义务"],
            ["ModelRepair", "候选 + Tamarin 诊断/攻击", "修复后的 `.spthy`", "反馈基础已具备；闭环待实现"],
        ],
        [1500, 2500, 3000, 2360],
    )
    add_heading(doc, "1.4 当前工程成熟度", 2)
    add_table(
        doc,
        ["模块", "状态", "说明"],
        [
            ["四层评测器", "已实现", "CLI、报告、门禁、指标、语义契约"],
            ["Benchmark API", "已实现", "健康检查、通用检查、候选评测、语料自检"],
            ["Web 控制台", "已实现", "代码上传、连接检测、结果展示、报告导入"],
            ["Oracle VM", "已实现", "Tamarin 1.12.0 真实执行环境"],
            ["数据集", "建设中", "7+6 工程语料；固定 ID/OOD split 尚未填充"],
            ["Paper A/B 联合主链", "已接入", "在线生成、Tamarin attestation 与候选独立认证"],
            ["生成服务", "已接入", "唯一 Typed DSL + verifier-guided workflow API"],
            ["自动修复", "待实现", "尚未形成验证反馈到再次生成的闭环"],
        ],
        [2200, 1500, 5660],
    )

    # 2
    add_heading(doc, "2. 总体架构与端到端数据流", 1)
    add_heading(doc, "2.1 逻辑架构", 2)
    add_pipeline(doc)
    add_heading(doc, "2.2 运行时部署架构", 2)
    add_table(
        doc,
        ["节点", "组件", "职责", "信任边界"],
        [
            ["浏览器", "Benchmark Console", "选择模式、上传代码、轮询、展示证据", "不执行 Tamarin"],
            ["Sites", "静态/边缘前端", "托管页面与客户端逻辑", "不保存候选代码"],
            ["宿主机", "127.0.0.1:8788", "通过端口转发访问 VM API", "本地网络边界"],
            ["Oracle VM", "Python API + pipeline", "隔离候选、编排四层、保存报告", "受控评测环境"],
            ["Oracle VM", "Tamarin + Maude", "语法、可达性和性质证明", "固定工具链"],
        ],
        [1400, 2100, 3300, 2560],
    )
    add_heading(doc, "2.3 两种前端评测模式", 2)
    add_table(
        doc,
        ["模式", "适用输入", "执行内容", "能否给出 Benchmark 结论"],
        [
            ["通用检查", "任意 `.spthy` / `.zip`", "语法、良构、候选自带 lemmas", "不能；未绑定案例 oracle"],
            ["Benchmark 任务评测", "实现指定 Action 接口的候选", "四层 pipeline + 案例契约", "能；给出逐层与逐约束结论"],
        ],
        [1800, 2600, 2900, 2060],
    )
    add_callout(
        doc,
        "模式设计原因",
        "任意 Tamarin 代码不一定实现某个 Benchmark 任务。先区分通用检查与任务评测，避免因接口不匹配把正确的独立协议误判为 Benchmark 失败。",
    )

    # 3
    add_heading(doc, "3. 仓库结构与模块职责", 1)
    add_code(
        doc,
        "sylph-tr/\n"
        "├─ src/sylph_tr/             Python 包、CLI、验证器与 API\n"
        "│  ├─ verification/           Tamarin 检查、证明解析、环境指纹\n"
        "│  └─ benchmark/              schema、隔离、四层 stage、报告、服务\n"
        "├─ benchmark/                 案例、隐藏义务、语义契约、切分说明\n"
        "├─ apps/benchmark-web/         Benchmark Web 控制台\n"
        "├─ tests/                     fake Tamarin、API、pipeline、真实集成测试\n"
        "├─ docs/                      设计、手册、模型卡、数据卡、汇报材料\n"
        "├─ configs/                   模型、训练和生成配置契约\n"
        "├─ data/                      训练数据构建约定\n"
        "├─ tools/                     环境、报告与工程辅助工具\n"
        "└─ third_party/ / references/ 第三方材料与研究参考",
    )
    add_heading(doc, "3.1 核心 Python 文件", 2)
    add_table(
        doc,
        ["文件", "职责", "关键技术"],
        [
            ["benchmark/schema.py", "加载与校验案例、oracle、变体和语义契约", "dataclass、版本化 YAML schema、SHA-256"],
            ["benchmark/preparation.py", "构建 include 闭包、复制隔离工程、注入隐藏片段", "路径规范化、临时目录、保留前缀"],
            ["benchmark/stages.py", "前三层具体 stage", "Tamarin 进程、proof oracle、门禁状态"],
            ["benchmark/semantic.py", "第四层 AST-lite 语义检测", "平衡括号、规则/事实/项解析、数据流证据"],
            ["benchmark/pipeline.py", "顺序执行、汇总、JSON/CSV/log 报告", "Protocol、故障隔离、宏平均指标"],
            ["benchmark/generic.py", "不绑定案例的通用检查", "候选自带 lemma 分类"],
            ["benchmark/server.py", "受限 HTTP API 与后台任务", "CORS、ZIP 安全、内存任务状态、串行锁"],
            ["verification/proofs.py", "单 lemma 证明与输出解析", "精确 lemma + quantifier、timeout、进程树终止"],
            ["cli.py", "check / benchmark validate / run / serve", "argparse、严格退出码"],
        ],
        [2500, 3600, 3260],
    )

    # 4
    add_heading(doc, "4. Benchmark 语料与案例契约", 1)
    add_heading(doc, "4.1 案例目录", 2)
    add_code(
        doc,
        "case_id/\n"
        "├─ spec.md                        模型可见任务\n"
        "├─ reference.spthy                参考模型\n"
        "├─ action_interface.yaml          Action fact 名称与元数\n"
        "├─ hidden_reachability.spthy.inc  隐藏 exists-trace lemmas\n"
        "├─ hidden_properties.spthy.inc    隐藏 all-traces lemmas\n"
        "├─ oracle.yaml                    证明预期\n"
        "├─ semantic_contract.yaml         第四层机器约束\n"
        "├─ variants.yaml                  漏洞变体与 oracle overrides\n"
        "└─ provenance.yaml                来源、许可、版本、hash",
    )
    add_heading(doc, "4.2 当前协议家族", 2)
    add_table(
        doc,
        ["案例", "密码学原语", "核心性质", "最小漏洞变体", "第四层重点"],
        [
            ["shared_key_message", "对称加密", "机密性、认证性", "明文泄露", "消息/共享密钥不直接公开"],
            ["one_time_challenge", "对称加密", "认证、抗重放", "状态复用", "挑战新鲜、状态线性"],
            ["signed_identity_binding", "签名", "身份绑定", "身份错绑", "签名覆盖双方身份与 nonce"],
            ["signed_dh_binding", "DH + 签名", "密钥协商", "Share 未绑定", "新鲜指数、签名载荷完整"],
            ["public_key_encryption", "非对称加密", "机密性", "私钥泄露", "消息/私钥不直接公开"],
            ["password_challenge", "哈希", "口令机密、认证", "口令泄露", "口令/挑战新鲜且口令不公开"],
            ["smoke_executable", "最小模型", "可达/公开与私密", "无正式变体", "公开值输出、秘密值不输出"],
        ],
        [2050, 1450, 1900, 1750, 2210],
    )
    add_heading(doc, "4.3 正例、反例与预期覆盖", 2)
    add_body(
        doc,
        "参考模型代表满足任务定义的黄金实现；漏洞变体只引入一个最小缺陷。`property_overrides` 指定该缺陷应改变哪些 Tamarin verdict，`semantic_overrides` 指定第四层应观察到哪些语义约束为 false。这样同一评测器既要证明安全模型，也要准确发现已知缺陷。",
    )
    add_callout(
        doc,
        "盲测要求",
        "公开仓库中的隐藏 lemma 只用于开发评测器。正式模型比较必须将测试集 oracle、hidden fragments 和 semantic contract 保存在受控评测环境，避免训练或 RAG 泄漏。",
        fill=AMBER,
    )

    # 5
    add_heading(doc, "5. 四层验证链：功能与原理", 1)
    add_heading(doc, "5.1 第一层：syntax_wellformed", 2)
    add_body(
        doc,
        "第一层在未注入任何 evaluator lemma 的隔离副本中调用 Tamarin，判断代码能否解析并通过良构检查。它同时验证候选工程边界，因此也是后续证明的安全入口。",
    )
    for text in [
        "递归解析 `.spthy` include 闭包，只允许 POSIX 相对路径。",
        "拒绝绝对路径、`..`、非 `.spthy` include、缺失文件和异常语法。",
        "拒绝候选使用 evaluator 保留前缀 `SylphTR_`。",
        "记录入口 hash、工程闭包 hash、include 列表、语法与良构布尔值。",
        "timeout 与工具错误记为 unknown，不伪装成候选失败。",
    ]:
        add_bullet(doc, text)
    add_heading(doc, "5.2 第二层：executability", 2)
    add_body(
        doc,
        "第二层将 evaluator 持有的多个 `exists-trace` lemma 注入临时副本，验证协议的关键正常路径确实可达。它先核对 Action fact 名称和元数，再逐条启动 Tamarin 证明。",
    )
    add_callout(
        doc,
        "为什么必须有可达性门禁",
        "缺少完成规则、状态转换断裂或将协议写成死系统时，某些安全性质可能因不存在执行轨迹而“空真”。第二层防止这种虚假安全。",
    )
    add_heading(doc, "5.3 第三层：property_verification", 2)
    add_body(
        doc,
        "第三层注入隐藏 all-traces 安全 lemmas，对每条 obligation 精确运行 Tamarin，并把 observed verdict 与 `oracle.yaml` 的 expected verdict 对照。`verified` 和 `falsified` 都可能是正确答案：前者用于安全参考性质，后者用于应当发现的攻击。",
    )
    add_table(
        doc,
        ["Tamarin 结果", "评测含义", "Stage 处理"],
        [
            ["verified", "性质被证明", "与 expected 相同则 matched"],
            ["falsified", "找到反例/攻击轨迹", "与 expected 相同则 matched"],
            ["timeout / incomplete", "证明搜索没有可靠结论", "unknown，阻断下游"],
            ["tool_error", "工具链或运行环境失败", "unknown，不计为候选安全/不安全"],
        ],
        [2000, 3900, 3460],
    )
    add_heading(doc, "5.4 第四层：semantic_fidelity", 2)
    add_body(
        doc,
        "第四层在前三层通过后运行。它不再次调用 Tamarin，而是解析候选的规则区段、facts 与嵌套项，检查影响协议意义的结构和数据流是否符合 `semantic_contract.yaml v2`。输出是逐条可解释的布尔约束证据。",
    )
    add_heading(doc, "5.5 顺序门禁状态机", 2)
    add_table(
        doc,
        ["上游结果", "下游行为", "总体含义"],
        [
            ["passed", "继续下一层", "已有证据满足当前门禁"],
            ["failed", "后续层记为 skipped", "已发现确定性候选/契约失败"],
            ["unknown", "后续层记为 skipped", "基础设施或证明搜索无可靠结论"],
            ["skipped", "不执行", "被前一层阻断"],
        ],
        [1600, 3000, 4760],
    )

    # 6
    add_heading(doc, "6. 第四层语义契约的详细设计", 1)
    add_heading(doc, "6.1 设计目标", 2)
    add_body(
        doc,
        "前三层主要回答“代码能否被 Tamarin 接受、路径能否执行、性质 verdict 是否符合 oracle”。第四层回答“候选是否仍然实现同一类协议”。其目标是以有限、确定、可解释的方式发现偷换原语、弱化绑定、复用一次性状态和直接泄露秘密等偏差。",
    )
    add_heading(doc, "6.2 semantic_contract.yaml v2", 2)
    add_code(
        doc,
        'schema_version: "2.0"\n'
        "summary: A fresh message is never sent in plaintext.\n"
        "vocabulary:\n"
        "  roles: [A, B]\n"
        "  primitives: [symmetric-encryption]\n"
        "constraints:\n"
        "  - id: message_not_public\n"
        "    type: action_arg_not_directly_output\n"
        "    description: The secret message is not a direct Out value.\n"
        "    parameters: {action: MessageSecret, arg: 0}",
    )
    add_body(
        doc,
        "`vocabulary` 用于人类理解和汇报；`constraints` 是机器执行部分。每条 constraint 具有稳定 ID、类型、说明、参数、expected 和 mandatory。expected/mandatory 默认为 true。",
    )
    add_heading(doc, "6.3 AST-lite 解析流程", 2)
    add_number(doc, "移除行注释和块注释，避免注释文本形成伪事实。")
    add_number(doc, "按行首关键字切分 rule 区段，并识别 premises、action block 和 conclusions。")
    add_number(doc, "使用括号、方括号、尖括号和引号平衡算法切分 fact 参数与函数参数。")
    add_number(doc, "构建 Rule / Fact / SemanticModel 数据结构，保留持久事实标记与原始项。")
    add_number(doc, "按 constraint 类型计算 observed、diagnostic 和结构化 evidence。")
    add_number(doc, "将 observed 与 expected 对照；mandatory mismatch 使第四层失败。")
    add_heading(doc, "6.4 当前九类约束", 2)
    add_table(
        doc,
        ["约束类型", "检查问题", "典型缺陷"],
        [
            ["required_builtin", "是否声明指定密码学原语", "用错误/更弱的 equational theory"],
            ["action_arg_fresh", "Action 参数是否直接来自同规则 Fr", "nonce/消息不是新鲜值"],
            ["action_arg_derived_from_fresh", "复合参数是否依赖 Fr", "DH share 不依赖新鲜指数"],
            ["action_arg_directly_output", "指定公开值是否进入 Out", "正常公开路径缺失"],
            ["action_arg_not_directly_output", "秘密 action 参数是否直接进入 Out", "明文/口令泄露"],
            ["action_args_in_function", "Action 字段是否被签名等函数绑定", "身份或 nonce 未签名"],
            ["fact_arg_not_directly_output", "事实中的敏感参数是否直接公开", "私钥/共享密钥泄露"],
            ["required_linear_fact", "一次性状态是否保持线性", "持久状态导致重放"],
            ["function_payload_min_arity", "函数载荷是否包含足够字段", "签名遗漏身份或 share"],
        ],
        [2800, 3600, 2960],
    )
    add_heading(doc, "6.5 误报/漏报边界", 2)
    add_body(
        doc,
        "AST-lite 解析器针对当前 Benchmark 使用的稳定 Tamarin 子集，不是完整 Tamarin AST。它能抵抗空白、注释和规则重命名，但暂不覆盖宏、复杂等式、process calculus 风格扩展或任意语义同构。后续应逐步引入正式 parser/AST、跨规则数据流图和更多隐藏语义 lemmas。",
    )
    add_callout(
        doc,
        "工程原则",
        "第四层只报告契约中明确编码的约束。未编码的语义不应被宣称已经验证。",
        fill=AMBER,
    )

    # 7
    add_heading(doc, "7. CLI、API 与运行功能", 1)
    add_heading(doc, "7.1 CLI 命令", 2)
    add_table(
        doc,
        ["命令", "用途", "主要输出"],
        [
            ["sylph-tr check", "批量通用语法/良构检查", "summary.json、per_file.jsonl、CSV、日志"],
            ["sylph-tr benchmark validate", "只校验案例 schema、hash 与义务", "契约有效/错误列表"],
            ["sylph-tr benchmark run", "运行四层 Benchmark", "summary.json、per_case.jsonl、results.csv、日志"],
            ["sylph-tr benchmark serve", "启动受限 HTTP API", "健康、任务创建和任务查询接口"],
        ],
        [2700, 3600, 3060],
    )
    add_heading(doc, "7.2 Benchmark API", 2)
    add_table(
        doc,
        ["方法与路径", "功能", "关键限制"],
        [
            ["GET /api/health", "检查 API、Sylph-TR、Tamarin、语料", "要求受信 origin / client header"],
            ["POST /api/checks", "提交任意候选做通用检查", "仅 `.spthy` / `.zip`，最大 5 MiB"],
            ["POST /api/candidate-runs", "按 case_id 运行四层候选评测", "必须满足 Action 接口"],
            ["POST /api/runs", "运行参考语料自检，可含变体", "只接受受控 jobs、timeout 等选项"],
            ["GET /api/runs/{job_id}", "轮询任务状态和结果", "当前任务状态只在内存中"],
        ],
        [2600, 3800, 2960],
    )
    add_heading(doc, "7.3 上传安全", 2)
    for text in [
        "单文件只接受 `.spthy`；模块化工程只接受 `.zip`。",
        "ZIP 最多 64 个文件，解压总量最多 5 MiB，只允许 `.spthy`。",
        "拒绝绝对路径、`..`、符号链接、加密条目和异常根目录。",
        "每个任务使用独立目录；候选源码在任务结束后删除，报告与日志保留。",
        "API 不接受任意 shell 命令、宿主文件路径或自由 Tamarin 参数。",
    ]:
        add_bullet(doc, text)

    # 8
    add_heading(doc, "8. Web 前端全部功能", 1)
    add_heading(doc, "8.1 页面结构", 2)
    add_table(
        doc,
        ["区域", "用户能做什么", "数据来源"],
        [
            ["总览", "查看 13 个目标的固定基线与四层核心数字", "内置基线 / 当前报告"],
            ["验证结构", "理解四层 stage 及指标", "当前 summary"],
            ["案例集", "筛选协议、查看 Action 接口和漏洞变体", "前端案例目录"],
            ["验证后端", "设置 API 地址、检测完整连接、查看组件状态", "/api/health"],
            ["运行台", "选择通用/Benchmark 模式、拖入代码、设置超时、启动任务", "受限 API"],
            ["结果区", "查看全链判定、四层卡片、逐条 proof/semantic obligation", "per_case 结果"],
            ["报告导入", "离线导入 summary.json / per_case.jsonl", "浏览器内存"],
            ["命令生成", "复制本地 CLI 命令", "用户选项"],
        ],
        [1800, 4500, 3060],
    )
    add_heading(doc, "8.2 第四层展示", 2)
    add_body(
        doc,
        "前端新增 `semantic_fidelity` 阶段卡、SC 指标和语义约束表。布尔 expected/observed 被显示为“满足/不满足”，`contract_mismatch` 显示为“契约不一致”。逐条表格沿用统一 obligation 模型，因此 proof verdict 与 semantic boolean 可以在同一证据视图中查看。",
    )
    add_heading(doc, "8.3 连接检测按钮", 2)
    add_body(
        doc,
        "“检测连接”调用 `/api/health`，同时确认 API、Sylph-TR 包、Tamarin 和案例语料。新版能力字段包含 `benchmark_layers: 4` 与 `semantic_contract: true`。按钮验证的是浏览器到 Oracle VM 后端的真实链路，不只是页面自身可访问。",
    )
    add_heading(doc, "8.4 结果阅读规则", 2)
    add_table(
        doc,
        ["显示", "含义", "下一步"],
        [
            ["全部通过", "四层均 passed", "可纳入统计，保留报告 hash"],
            ["发现攻击", "预期 falsified 且实际 falsified", "这是正确识别漏洞，不是工具失败"],
            ["契约不一致", "第四层 observed 与 expected 不同", "查看约束 ID、diagnostic 与 evidence"],
            ["未知", "timeout、incomplete 或工具错误", "增加超时或检查环境，不应当按失败计分"],
            ["已跳过", "被上游门禁阻断", "先修复最早失败层"],
        ],
        [1800, 4200, 3360],
    )

    # 9
    add_heading(doc, "9. 输出报告、数据结构与指标", 1)
    add_heading(doc, "9.1 报告文件", 2)
    add_table(
        doc,
        ["文件", "粒度", "用途"],
        [
            ["summary.json", "一次 run", "工具链、参数、汇总指标"],
            ["per_case.jsonl", "一行一个案例", "逐 stage、逐 obligation、hash 和诊断"],
            ["results.csv", "一行一个案例", "表格分析与实验汇总"],
            ["logs/<case>.log", "一个案例", "命令、stdout/stderr、完整 details"],
        ],
        [2400, 2200, 4760],
    )
    add_heading(doc, "9.2 核心数据字段", 2)
    add_table(
        doc,
        ["层级", "关键字段", "说明"],
        [
            ["Run", "toolchain、timeout、pipeline_stages", "固定实验条件"],
            ["Case", "case_id、variant_id、overall_outcome", "案例身份与总判定"],
            ["Hash", "source/project/oracle/semantic/fragment SHA-256", "确认候选、裁判和准备副本"],
            ["Stage", "outcome、observed_status、duration、diagnostic", "阶段判定与时间"],
            ["Obligation", "id、expected、observed、matched、evidence", "最小可解释评分单位"],
        ],
        [1700, 4200, 3460],
    )
    add_heading(doc, "9.3 指标定义", 2)
    add_table(
        doc,
        ["指标", "定义", "解释"],
        [
            ["PR", "语法通过案例 / 总案例", "基础代码生成合法性"],
            ["WFR", "语法与良构通过案例 / 总案例", "Tamarin 模型结构正确性"],
            ["ER", "全部 mandatory 可达性通过案例 / 总案例", "正常路径可执行性"],
            ["VRA", "逐案例 property oracle 匹配率的宏平均", "性质 verdict 准确度"],
            ["PSR", "预期 verified 中正确证明比例", "正向证明能力"],
            ["ADR", "预期 falsified 中正确发现攻击比例", "漏洞发现能力"],
            ["SC", "逐案例 semantic constraint 匹配率的宏平均", "有限语义保真度"],
            ["pipeline_pass_rate", "四层全部通过案例 / 总案例", "工程全链通过率"],
        ],
        [1550, 4400, 3410],
    )
    add_heading(doc, "9.4 为什么采用宏平均", 2)
    add_body(
        doc,
        "VRA 与 SC 先计算每个案例内部的匹配率，再对案例平均，避免拥有更多 obligations 的案例主导总分。原始 matched/total 同时保留，便于查看微平均与覆盖规模。",
    )

    # 10
    add_heading(doc, "10. 安全、隔离与可复现性", 1)
    add_heading(doc, "10.1 候选威胁模型", 2)
    add_body(
        doc,
        "评测器将候选入口、模块、候选 lemmas、include 路径和 ZIP 内容视为不可信。案例 schema、隐藏 fragments、oracle、语义契约和固定工具链属于 evaluator 信任边界。",
    )
    add_heading(doc, "10.2 隔离机制", 2)
    for text in [
        "每个 stage 创建新的临时目录，只复制经过闭包校验的文件。",
        "隐藏 lemmas 只注入临时入口，原始候选永不修改。",
        "每条证明使用独立 Tamarin 进程和独立 wall-clock timeout。",
        "POSIX 使用独立 session；Windows 使用新 process group，超时终止进程树。",
        "输出设置最大字符数，超出时保留头尾并标记 truncated。",
        "Web API 上传代码运行后删除，降低长期保存不可信源代码的风险。",
    ]:
        add_bullet(doc, text)
    add_heading(doc, "10.3 可复现性", 2)
    add_body(
        doc,
        "报告记录 Python、平台、Sylph-TR 版本、Tamarin 完整版本、二进制指纹、运行参数，以及候选、工程闭包、oracle、semantic contract 和隐藏 fragment 的 SHA-256。相同实验必须同时固定代码、案例、裁判文件和工具链。",
    )
    add_heading(doc, "10.4 当前安全限制", 2)
    add_table(
        doc,
        ["限制", "风险", "建议"],
        [
            ["无跨平台硬内存上限", "复杂证明可能消耗大量内存", "生产部署使用容器/VM cgroup"],
            ["API 无用户身份系统", "自定义 header 不是强认证", "增加真实认证和项目权限"],
            ["任务状态在内存", "服务重启丢失任务索引", "引入持久队列/数据库"],
            ["公开开发 oracle", "可能被训练/RAG 泄漏", "正式测试集放在私有 evaluator"],
        ],
        [2400, 3300, 3660],
    )

    # 11
    add_heading(doc, "11. 测试体系与当前验证证据", 1)
    add_heading(doc, "11.1 自动化测试分层", 2)
    add_table(
        doc,
        ["层次", "覆盖", "特点"],
        [
            ["单元/组件", "schema、准备、输出分类、语义约束", "快速、确定性"],
            ["fake Tamarin", "门禁、oracle、timeout、报告、API", "无需安装 Tamarin"],
            ["前端", "生产构建、服务端渲染、元数据、lint", "验证可部署性"],
            ["真实集成", "Oracle VM 的 Tamarin parser 与 proof summary", "验证工具链兼容性"],
        ],
        [1800, 4400, 3160],
    )
    add_heading(doc, "11.2 本次本地结果", 2)
    add_callout(
        doc,
        "本地回归",
        "29 项 Python 测试通过，1 项真实 Tamarin 集成测试因本机未配置 tamarin-prover 而按预期 skipped；前端 production build、2 项 rendered HTML 测试和 ESLint 均通过。",
        fill=GREEN,
    )
    add_heading(doc, "11.3 Oracle VM 真实验证", 2)
    add_table(
        doc,
        ["项目", "结果"],
        [
            ["工具链", "Tamarin Prover 1.12.0；Maude 3.5.1"],
            ["抽样案例", "shared_key_message 参考模型 + plaintext_leak 变体"],
            ["总判定", "2/2 四层全链 passed"],
            ["可达性", "4/4 obligations verified"],
            ["性质", "4/4 oracle matched；ADR 100%"],
            ["语义契约", "8/8 constraints matched；SC 100%"],
            ["API 健康", "status=ok；benchmark_layers=4；semantic_contract=true"],
        ],
        [2600, 6760],
        header_fill=GREEN,
    )
    add_heading(doc, "11.4 固定语料基线", 2)
    add_body(
        doc,
        "此前 Oracle VM 已完成 7 个参考模型与 6 个漏洞变体的 13/13 三层基线。第四层对全部 13 个目标的契约直接回归已通过；本次真实 Tamarin 抽样证明了新四层 pipeline 与运行服务能够协同工作。发布论文级结果前仍建议在固定 VM 上重跑完整 13 目标四层基线并归档报告。",
    )

    # 12
    add_heading(doc, "12. 使用与运维操作手册", 1)
    add_heading(doc, "12.1 本地安装与测试", 2)
    add_code(
        doc,
        "python -m pip install -e .\n"
        "python -m unittest discover -s tests -v\n"
        "sylph-tr benchmark validate benchmarks/sylph_tr_legacy/cases",
    )
    add_heading(doc, "12.2 运行参考语料", 2)
    add_code(
        doc,
        "sylph-tr benchmark run benchmarks/sylph_tr_legacy/cases \\\n"
        "  --include-variants \\\n"
        "  --output-dir artifacts/benchmark-run \\\n"
        "  --timeout 120 --jobs 1 \\\n"
        "  --fail-on-case-failure --fail-on-unknown",
    )
    add_heading(doc, "12.3 评测 LLM 生成候选", 2)
    add_code(
        doc,
        "sylph-tr benchmark run benchmarks/sylph_tr_legacy/cases \\\n"
        "  --candidates runs/model-output \\\n"
        "  --output-dir artifacts/model-evaluation \\\n"
        "  --fail-on-case-failure --fail-on-unknown",
    )
    add_heading(doc, "12.4 前端推荐流程", 2)
    for text in [
        "打开 Benchmark Console，确认选择的是“通用检查”还是“Benchmark 任务评测”。",
        "点击“检测连接”，确认 API、Sylph-TR、Tamarin 和语料均为正常。",
        "通用检查可直接拖入任意 `.spthy`/`.zip`；任务评测还需选择 case_id。",
        "查看最终 verdict，再按 01→04 顺序定位最早失败层。",
        "在逐条 obligations 中检查 expected、observed、matched 和 diagnostic。",
        "保存 VM 中的报告目录；正式实验同时记录模型/提示词/采样参数。",
    ]:
        add_number(doc, text)
    add_heading(doc, "12.5 常见故障定位", 2)
    add_table(
        doc,
        ["现象", "可能原因", "处理"],
        [
            ["连接离线", "VM/API/端口转发未启动", "检查 systemd 服务和 127.0.0.1:8788"],
            ["interface_error", "Action fact 缺失或元数不符", "按案例接口修改候选"],
            ["timeout / unknown", "证明搜索过慢", "增加 timeout，检查 lemma 或模型状态空间"],
            ["oracle_mismatch", "Tamarin verdict 与案例预期不同", "查看目标 lemma 的日志/攻击"],
            ["contract_mismatch", "结构或数据流违背语义契约", "查看约束 evidence，修复原语/绑定/公开路径"],
            ["ZIP 被拒绝", "路径、格式、大小或文件数异常", "只保留安全 `.spthy` 工程结构"],
        ],
        [1900, 3400, 4060],
    )

    # 13
    add_heading(doc, "13. 工程评价、限制与风险", 1)
    add_heading(doc, "13.1 当前优势", 2)
    for text in [
        "项目本体与 Benchmark 边界明确，避免把评测工具误当成已训练模型。",
        "分层门禁抑制空真、工具超时和协议偷换导致的虚假高分。",
        "案例、oracle、语义契约和变体均版本化，适合做可复现研究。",
        "通用检查与任务评测分离，降低对独立正确协议的误判。",
        "Web/API/VM 构成端到端可操作链路，非纯文档设计。",
        "第四层输出逐条 evidence，便于修复与后续自动反馈。",
    ]:
        add_bullet(doc, text)
    add_heading(doc, "13.2 主要不足", 2)
    add_table(
        doc,
        ["优先级", "不足", "影响"],
        [
            ["P0", "无已发布微调模型、权重、训练/推理入口", "尚不能展示 Sylph-TR 本体生成能力"],
            ["P0", "数据规模小且固定 split 为空", "无法得出统计稳健的 ID/OOD 结论"],
            ["P1", "第四层是有限 AST-lite 解析", "可能漏掉等价改写或复杂跨规则语义"],
            ["P1", "攻击轨迹未结构化", "前端只能显示 verdict/诊断，难以解释攻击步骤"],
            ["P1", "API 任务串行且状态不持久", "高并发、取消、历史对比能力不足"],
            ["P2", "前端案例目录硬编码", "可能与后端案例 schema 漂移"],
            ["P2", "无强认证与多租户权限", "不适合直接作为公共评测服务"],
        ],
        [1000, 4200, 4160],
    )
    add_heading(doc, "13.3 结论使用限制", 2)
    add_callout(
        doc,
        "不要过度解读",
        "13/13 或 SC=100% 表示当前小规模语料与已编码约束上的工程验收成功，不代表模型在真实世界协议上已经达到 100% 正确率，也不代表自然语言到 Tamarin 的生成系统已经完成。",
        fill=RED,
    )

    # 14
    add_heading(doc, "14. 建议路线图与验收标准", 1)
    add_table(
        doc,
        ["阶段", "建议工作", "完成定义"],
        [
            ["A. 固化四层基线", "在 Oracle VM 重跑完整 13 目标；归档报告与工具链 hash", "四层 13/13；报告可复现"],
            ["B. 扩展语义层", "正式 AST、跨规则数据流、更多约束、隐藏语义 lemmas", "新增错误样本有单测与真实回归"],
            ["C. 建立数据集", "扩至多个真实协议；固定 dev/ID/OOD/repair split", "数据卡、来源、许可、泄漏审计完整"],
            ["D. 评测 Paper A/B", "固化模型 revision、契约、Tamarin 与消融条件", "可重复运行并产出认证证据链"],
            ["E. 推理与批评测", "自然语言→`.spthy` CLI/API；批量输出目录契约", "一键生成并进入 Benchmark"],
            ["F. 自动修复", "将最早失败层、攻击和语义 evidence 反馈模型", "限定轮次内修复率可统计"],
            ["G. 平台化", "任务取消、流式日志、持久化、案例 registry API、权限", "多用户安全运行与历史对比"],
        ],
        [1800, 4300, 3260],
    )
    add_heading(doc, "14.1 推荐优先顺序", 2)
    add_number(doc, "先固化完整四层真实基线，避免前端固定数字与后端新能力产生版本差异。")
    add_number(doc, "实现后端案例 registry API，让前端动态读取 Action 接口与语义约束数量。")
    add_number(doc, "扩充公开开发集和私有盲测集，再训练模型，避免在过小 benchmark 上过拟合。")
    add_number(doc, "最后接入自动修复闭环，因为高质量、可解释的四层诊断已是其输入基础。")
    add_heading(doc, "14.2 最终工程判断", 2)
    add_body(
        doc,
        "从工程角度看，Sylph-TR 仓库已经拥有一个结构合理、可运行、可复现且能够继续扩展的评测底座。第四层的加入让评测从“代码可验证”推进到“代码在有限契约内仍实现同一个协议”。项目下一阶段的关键不再是继续堆叠页面或脚手架，而是扩大可信语料、固化训练与推理入口，并用私有盲测证明模型本体的真实泛化能力。",
    )

    # Appendices
    add_heading(doc, "附录 A：状态与结果词汇表", 1)
    add_table(
        doc,
        ["词汇", "适用层", "含义"],
        [
            ["passed", "Stage/Case", "当前阶段或全部阶段满足预期"],
            ["failed", "Stage/Case", "观察到确定性不匹配"],
            ["unknown", "Stage/Case", "超时、工具错误或无法可靠分类"],
            ["skipped", "Stage", "被上游门禁阻断"],
            ["verified", "Tamarin proof", "lemma 被证明"],
            ["falsified", "Tamarin proof", "找到反例/攻击"],
            ["matched", "第 3/4 层", "observed 与 expected 一致"],
            ["oracle_mismatch", "第 2/3 层", "Tamarin verdict 与预期不同"],
            ["contract_mismatch", "第 4 层", "语义布尔结果与预期不同"],
            ["interface_error", "第 2 层", "Action fact 名称或元数不满足案例接口"],
        ],
        [2200, 2200, 4960],
    )
    add_heading(doc, "附录 B：关键文件索引", 1)
    add_table(
        doc,
        ["主题", "文件"],
        [
            ["项目入口说明", "README.md"],
            ["Benchmark 快速说明", "benchmark/README.md"],
            ["案例契约", "benchmarks/sylph_tr_legacy/cases/README.md"],
            ["总体研究设计", "docs/benchmark-design.md"],
            ["四层验证手册", "docs/validation-manual.md"],
            ["Web 使用手册", "docs/benchmark-web-manual.md"],
            ["第四层实现", "src/sylph_tr/benchmark/semantic.py"],
            ["评测 pipeline 与指标", "src/sylph_tr/benchmark/pipeline.py"],
            ["Web 主界面", "apps/benchmark-web/app/BenchmarkConsole.tsx"],
            ["测试", "tests/test_benchmark_pipeline.py；tests/test_benchmark_server.py"],
        ],
        [2600, 6760],
    )
    add_heading(doc, "附录 C：报告审阅清单", 1)
    for text in [
        "是否明确区分 Sylph-TR 模型本体与 Benchmark？",
        "是否只陈述已经实现或有证据的能力？",
        "是否同时报告 PR/WFR/ER/VRA/PSR/ADR/SC，而非只看证明成功率？",
        "是否记录模型、数据 split、prompt、采样参数、工具链和所有 hash？",
        "是否使用私有盲测 oracle，避免训练/RAG 泄漏？",
        "是否把 timeout/tool_error 与候选失败分开统计？",
        "是否检查第四层约束覆盖范围，避免把有限契约称为完整语义等价？",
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

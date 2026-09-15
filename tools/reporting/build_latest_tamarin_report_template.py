from pathlib import Path

from docx import Document
from docx.shared import Inches, Pt, RGBColor
from docx.enum.text import WD_ALIGN_PARAGRAPH
from docx.enum.table import WD_TABLE_ALIGNMENT, WD_CELL_VERTICAL_ALIGNMENT
from docx.enum.style import WD_STYLE_TYPE
from docx.oxml import OxmlElement
from docx.oxml.ns import qn


ROOT = Path(__file__).resolve().parents[2]
OUT = ROOT / "docs" / "reports" / "Tamarin_Benchmark_最新方案汇报模板.docx"

BLUE = "2E74B5"
DARK_BLUE = "1F4D78"
INK = "0B2545"
MUTED = "667085"
LIGHT_BLUE = "E8EEF5"
LIGHT_GRAY = "F2F4F7"
CALLOUT = "F4F6F9"
WHITE = "FFFFFF"
BLACK = "111111"
GOLD = "8A6D1D"
RED = "9B1C1C"
GREEN = "2F6B4F"


def set_run_font(run, size=None, bold=None, italic=None, color=None,
                 latin="Calibri", east_asia="DengXian"):
    run.font.name = latin
    rpr = run._element.get_or_add_rPr()
    rpr.rFonts.set(qn("w:ascii"), latin)
    rpr.rFonts.set(qn("w:hAnsi"), latin)
    rpr.rFonts.set(qn("w:eastAsia"), east_asia)
    if size is not None:
        run.font.size = Pt(size)
    if bold is not None:
        run.bold = bold
    if italic is not None:
        run.italic = italic
    if color is not None:
        run.font.color.rgb = RGBColor.from_string(color)


def set_cell_margins(cell, top=80, start=120, bottom=80, end=120):
    tc_pr = cell._tc.get_or_add_tcPr()
    tc_mar = tc_pr.first_child_found_in("w:tcMar")
    if tc_mar is None:
        tc_mar = OxmlElement("w:tcMar")
        tc_pr.append(tc_mar)
    for name, value in (("top", top), ("start", start), ("bottom", bottom), ("end", end)):
        node = tc_mar.find(qn(f"w:{name}"))
        if node is None:
            node = OxmlElement(f"w:{name}")
            tc_mar.append(node)
        node.set(qn("w:w"), str(value))
        node.set(qn("w:type"), "dxa")


def shade_cell(cell, fill):
    tc_pr = cell._tc.get_or_add_tcPr()
    shd = tc_pr.find(qn("w:shd"))
    if shd is None:
        shd = OxmlElement("w:shd")
        tc_pr.append(shd)
    shd.set(qn("w:fill"), fill)


def set_cell_width(cell, dxa):
    tc_pr = cell._tc.get_or_add_tcPr()
    tc_w = tc_pr.find(qn("w:tcW"))
    if tc_w is None:
        tc_w = OxmlElement("w:tcW")
        tc_pr.append(tc_w)
    tc_w.set(qn("w:w"), str(dxa))
    tc_w.set(qn("w:type"), "dxa")


def set_repeat_table_header(row):
    tr_pr = row._tr.get_or_add_trPr()
    hdr = OxmlElement("w:tblHeader")
    hdr.set(qn("w:val"), "true")
    tr_pr.append(hdr)


def set_table_geometry(table, widths_dxa, indent_dxa=120):
    total = sum(widths_dxa)
    table.alignment = WD_TABLE_ALIGNMENT.LEFT
    table.autofit = False
    tbl_pr = table._tbl.tblPr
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
    tbl_ind.set(qn("w:w"), str(indent_dxa))
    tbl_ind.set(qn("w:type"), "dxa")
    layout = tbl_pr.find(qn("w:tblLayout"))
    if layout is None:
        layout = OxmlElement("w:tblLayout")
        tbl_pr.append(layout)
    layout.set(qn("w:type"), "fixed")

    grid = table._tbl.tblGrid
    for child in list(grid):
        grid.remove(child)
    for width in widths_dxa:
        col = OxmlElement("w:gridCol")
        col.set(qn("w:w"), str(width))
        grid.append(col)
    for row in table.rows:
        for idx, cell in enumerate(row.cells):
            set_cell_width(cell, widths_dxa[idx])
            set_cell_margins(cell)
            cell.vertical_alignment = WD_CELL_VERTICAL_ALIGNMENT.CENTER


def set_paragraph_shading(paragraph, fill):
    p_pr = paragraph._p.get_or_add_pPr()
    shd = p_pr.find(qn("w:shd"))
    if shd is None:
        shd = OxmlElement("w:shd")
        p_pr.append(shd)
    shd.set(qn("w:fill"), fill)


def set_paragraph_border(paragraph, side="bottom", color="D7DBE2", size="8", space="4"):
    p_pr = paragraph._p.get_or_add_pPr()
    borders = p_pr.find(qn("w:pBdr"))
    if borders is None:
        borders = OxmlElement("w:pBdr")
        p_pr.append(borders)
    border = OxmlElement(f"w:{side}")
    border.set(qn("w:val"), "single")
    border.set(qn("w:sz"), size)
    border.set(qn("w:space"), space)
    border.set(qn("w:color"), color)
    borders.append(border)


def add_page_number(paragraph):
    paragraph.alignment = WD_ALIGN_PARAGRAPH.RIGHT
    r1 = paragraph.add_run("第 ")
    set_run_font(r1, size=9, color=MUTED)
    fld_begin = OxmlElement("w:fldChar")
    fld_begin.set(qn("w:fldCharType"), "begin")
    instr = OxmlElement("w:instrText")
    instr.set(qn("xml:space"), "preserve")
    instr.text = " PAGE "
    fld_end = OxmlElement("w:fldChar")
    fld_end.set(qn("w:fldCharType"), "end")
    r1._r.append(fld_begin)
    r1._r.append(instr)
    r1._r.append(fld_end)
    r2 = paragraph.add_run(" 页")
    set_run_font(r2, size=9, color=MUTED)


def add_heading(doc, text, level=1):
    p = doc.add_heading(text, level=level)
    p.paragraph_format.keep_with_next = True
    return p


def add_body(doc, text, bold_prefix=None):
    p = doc.add_paragraph(style="Normal")
    if bold_prefix and text.startswith(bold_prefix):
        r1 = p.add_run(bold_prefix)
        set_run_font(r1, bold=True, color=INK)
        r2 = p.add_run(text[len(bold_prefix):])
        set_run_font(r2)
    else:
        r = p.add_run(text)
        set_run_font(r)
    return p


def add_bullet(doc, text, level=0):
    p = doc.add_paragraph(style="List Bullet" if level == 0 else "List Bullet 2")
    r = p.add_run(text)
    set_run_font(r)
    return p


def add_number(doc, text):
    p = doc.add_paragraph(style="List Number")
    r = p.add_run(text)
    set_run_font(r)
    return p


def add_formula(doc, equation, label=None):
    p = doc.add_paragraph(style="Formula")
    r = p.add_run(equation)
    set_run_font(r, size=11.2, color=INK, latin="Cambria Math", east_asia="DengXian")
    if label:
        rr = p.add_run(f"    {label}")
        set_run_font(rr, size=9, color=MUTED)
    set_paragraph_shading(p, CALLOUT)
    return p


def add_code(doc, text):
    p = doc.add_paragraph(style="Code Block")
    for idx, line in enumerate(text.splitlines()):
        if idx:
            p.add_run().add_break()
        r = p.add_run(line)
        set_run_font(r, size=8.6, color=BLACK, latin="Consolas", east_asia="DengXian")
    set_paragraph_shading(p, LIGHT_GRAY)
    return p


def add_callout(doc, title, text, kind="info"):
    color = BLUE if kind == "info" else GOLD if kind == "caution" else RED if kind == "risk" else GREEN
    p = doc.add_paragraph(style="Callout")
    r1 = p.add_run(title + "  ")
    set_run_font(r1, bold=True, color=color)
    r2 = p.add_run(text)
    set_run_font(r2, color=BLACK)
    set_paragraph_shading(p, CALLOUT)
    set_paragraph_border(p, side="left", color=color, size="18", space="8")
    return p


def add_table(doc, headers, rows, widths_dxa, first_col_center=True, font_size=9.0):
    table = doc.add_table(rows=1, cols=len(headers))
    table.style = "Table Grid"
    hdr = table.rows[0]
    set_repeat_table_header(hdr)
    for idx, text in enumerate(headers):
        cell = hdr.cells[idx]
        shade_cell(cell, LIGHT_BLUE)
        p = cell.paragraphs[0]
        p.alignment = WD_ALIGN_PARAGRAPH.CENTER
        r = p.add_run(str(text))
        set_run_font(r, size=9.3, bold=True, color=INK)
    for row_data in rows:
        row = table.add_row()
        for idx, text in enumerate(row_data):
            p = row.cells[idx].paragraphs[0]
            p.alignment = WD_ALIGN_PARAGRAPH.CENTER if first_col_center and idx == 0 else WD_ALIGN_PARAGRAPH.LEFT
            r = p.add_run(str(text))
            set_run_font(r, size=font_size)
    set_table_geometry(table, widths_dxa)
    spacer = doc.add_paragraph()
    spacer.paragraph_format.space_after = Pt(1)
    return table


def configure_styles(doc):
    styles = doc.styles
    normal = styles["Normal"]
    normal.font.name = "Calibri"
    normal._element.rPr.rFonts.set(qn("w:ascii"), "Calibri")
    normal._element.rPr.rFonts.set(qn("w:hAnsi"), "Calibri")
    normal._element.rPr.rFonts.set(qn("w:eastAsia"), "DengXian")
    normal.font.size = Pt(11)
    normal.font.color.rgb = RGBColor.from_string(BLACK)
    normal.paragraph_format.space_before = Pt(0)
    normal.paragraph_format.space_after = Pt(6)
    normal.paragraph_format.line_spacing = 1.25

    for name, size, color, before, after in (
        ("Heading 1", 16, BLUE, 18, 10),
        ("Heading 2", 13, BLUE, 14, 7),
        ("Heading 3", 12, DARK_BLUE, 10, 5),
    ):
        st = styles[name]
        st.font.name = "Calibri"
        st._element.rPr.rFonts.set(qn("w:ascii"), "Calibri")
        st._element.rPr.rFonts.set(qn("w:hAnsi"), "Calibri")
        st._element.rPr.rFonts.set(qn("w:eastAsia"), "DengXian")
        st.font.size = Pt(size)
        st.font.bold = True
        st.font.color.rgb = RGBColor.from_string(color)
        st.paragraph_format.space_before = Pt(before)
        st.paragraph_format.space_after = Pt(after)
        st.paragraph_format.keep_with_next = True

    for name, left, first, after in (
        ("List Bullet", 0.375, -0.188, 4),
        ("List Bullet 2", 0.70, -0.18, 4),
        ("List Number", 0.375, -0.188, 4),
    ):
        st = styles[name]
        st.font.name = "Calibri"
        st._element.rPr.rFonts.set(qn("w:eastAsia"), "DengXian")
        st.font.size = Pt(11)
        st.paragraph_format.left_indent = Inches(left)
        st.paragraph_format.first_line_indent = Inches(first)
        st.paragraph_format.space_after = Pt(after)
        st.paragraph_format.line_spacing = 1.25

    formula = styles.add_style("Formula", WD_STYLE_TYPE.PARAGRAPH)
    formula.font.name = "Cambria Math"
    formula.font.size = Pt(11.2)
    formula.paragraph_format.alignment = WD_ALIGN_PARAGRAPH.CENTER
    formula.paragraph_format.space_before = Pt(5)
    formula.paragraph_format.space_after = Pt(7)
    formula.paragraph_format.left_indent = Inches(0.12)
    formula.paragraph_format.right_indent = Inches(0.12)
    formula.paragraph_format.keep_together = True

    code = styles.add_style("Code Block", WD_STYLE_TYPE.PARAGRAPH)
    code.font.name = "Consolas"
    code.font.size = Pt(8.6)
    code.paragraph_format.left_indent = Inches(0.16)
    code.paragraph_format.right_indent = Inches(0.16)
    code.paragraph_format.space_before = Pt(5)
    code.paragraph_format.space_after = Pt(8)
    code.paragraph_format.line_spacing = 1.05
    code.paragraph_format.keep_together = True

    callout = styles.add_style("Callout", WD_STYLE_TYPE.PARAGRAPH)
    callout.font.name = "Calibri"
    callout._element.rPr.rFonts.set(qn("w:eastAsia"), "DengXian")
    callout.font.size = Pt(10.5)
    callout.paragraph_format.left_indent = Inches(0.15)
    callout.paragraph_format.right_indent = Inches(0.12)
    callout.paragraph_format.space_before = Pt(6)
    callout.paragraph_format.space_after = Pt(8)
    callout.paragraph_format.line_spacing = 1.20
    callout.paragraph_format.keep_together = True


def configure_page(doc):
    section = doc.sections[0]
    section.page_width = Inches(8.5)
    section.page_height = Inches(11)
    section.top_margin = Inches(1)
    section.bottom_margin = Inches(1)
    section.left_margin = Inches(1)
    section.right_margin = Inches(1)
    section.header_distance = Inches(0.492)
    section.footer_distance = Inches(0.492)

    header = section.header.paragraphs[0]
    r = header.add_run("TAMIGEN-BENCH  |  最新研究方案与对照实验")
    set_run_font(r, size=8.5, color=MUTED, bold=True)
    set_paragraph_border(header, color="D7DBE2", size="6", space="3")
    add_page_number(section.footer.paragraphs[0])


def add_cover(doc):
    p = doc.add_paragraph()
    p.paragraph_format.space_before = Pt(68)
    p.alignment = WD_ALIGN_PARAGRAPH.CENTER
    r = p.add_run("技术汇报模板")
    set_run_font(r, size=11, bold=True, color=GOLD)

    p = doc.add_paragraph()
    p.alignment = WD_ALIGN_PARAGRAPH.CENTER
    p.paragraph_format.space_before = Pt(16)
    p.paragraph_format.space_after = Pt(12)
    r = p.add_run("Tamarin 代码生成 Benchmark")
    set_run_font(r, size=27, bold=True, color=INK)

    p = doc.add_paragraph()
    p.alignment = WD_ALIGN_PARAGRAPH.CENTER
    p.paragraph_format.space_after = Pt(8)
    r = p.add_run("整体生成与多模块生成的验证驱动对照研究")
    set_run_font(r, size=15.5, color=DARK_BLUE)

    p = doc.add_paragraph()
    p.alignment = WD_ALIGN_PARAGRAPH.CENTER
    p.paragraph_format.space_after = Pt(24)
    r = p.add_run("指标体系 · 语义契约 · 评测器 · 实验与汇报模板")
    set_run_font(r, size=12, color=MUTED)

    line = doc.add_paragraph()
    line.paragraph_format.space_after = Pt(34)
    set_paragraph_border(line, color=BLUE, size="14", space="4")

    add_callout(doc, "研究核心", "在相同模型、协议和验证环境下，比较一次生成单文件完整模型与生成多个可互相包含的模块文件；最终由 Tamarin、私有 oracle、隐藏 lemma 和语义契约进行确定性裁判。")

    p = doc.add_paragraph()
    p.alignment = WD_ALIGN_PARAGRAPH.CENTER
    p.paragraph_format.space_before = Pt(72)
    p.paragraph_format.space_after = Pt(5)
    r = p.add_run("适用于组会、开题、中期检查与论文方案汇报")
    set_run_font(r, size=11, color=MUTED, bold=True)
    p = doc.add_paragraph()
    p.alignment = WD_ALIGN_PARAGRAPH.CENTER
    r = p.add_run("版本 2.0  |  2026 年 7 月")
    set_run_font(r, size=10, color=MUTED)
    doc.add_page_break()


def build():
    doc = Document()
    configure_styles(doc)
    configure_page(doc)
    props = doc.core_properties
    props.title = "Tamarin Benchmark 最新方案汇报模板"
    props.subject = "整体生成与多模块生成的验证驱动对照实验"
    props.author = "项目组"
    props.keywords = "Tamarin, Benchmark, modular generation, LLM, LoRA, CoT, RAG"
    add_cover(doc)

    add_heading(doc, "汇报摘要", 1)
    add_body(doc, "本项目拟构建一个面向大语言模型生成 Tamarin 符号协议模型的验证驱动 Benchmark。研究不使用另一个 LLM 作为最终裁判，而是由固定版本的 Tamarin、私有 oracle、隐藏可达性与安全 lemma、人工制定的形式化语义契约进行自动判断。核心实验比较两种生成方式：一次生成单文件完整模型，以及按职责生成多个可互相包含的模块文件。")
    add_callout(doc, "一句话问题", "模块化生成能否提高 Tamarin 代码的完全正确率、语义忠诚度和攻击发现能力，以及这种收益是否以更高的生成成本、接口错误或证明成本为代价？")

    add_heading(doc, "已经确认的设计选择", 2)
    add_table(doc, ["事项", "已确认选择", "研究含义"], [
        ("分块形式", "保留为多个可互相包含的模块文件", "模块化不是临时提示步骤，而是最终代码组织方式"),
        ("入口文件", "main.spthy 作为统一运行入口", "通过 #include 递归加载其余模块"),
        ("性质集合", "每个协议建立自己的 oracle 性质集合", "使用覆盖率而非固定的绝对数量进行比较"),
        ("证明比较", "不要求具体证明路径完全相同", "先检查 verdict 与 oracle 一致，再比较步骤、时间和资源"),
        ("裁判方式", "无 LLM-as-a-Judge", "语法、轨迹、性质和语义均由确定性评测器判断"),
        ("机器学习学习", "属于个人知识准备", "不作为 Benchmark 的独立模块或指标"),
    ], [1440, 3240, 4680], font_size=8.8)

    add_heading(doc, "汇报目录", 2)
    for item in [
        "1 研究动机、目标与贡献",
        "2 整体生成与多模块生成的对照实验",
        "3 多模块文件与接口设计",
        "4 Benchmark 数据、任务与安全性质集合",
        "5 指标公式与严格完全正确判定",
        "6 无 LLM 裁判的语义忠诚度验证",
        "7 评测器架构与自动运行流程",
        "8 实验控制、统计分析与结果表格",
        "9 证明成本、冗余性与用户研究",
        "10 阶段计划、风险与汇报话术",
    ]:
        add_bullet(doc, item)
    doc.add_page_break()

    add_heading(doc, "1 研究动机、目标与贡献", 1)
    add_heading(doc, "1.1 研究动机", 2)
    add_body(doc, "仅检查生成代码能否被 Tamarin 解析，会把大量语义错误、不可执行模型和空洞证明误判为成功。一个模型可能语法正确，却没有任何完整协议轨迹；也可能通过删除泄露规则、弱化攻击者或错误绑定身份得到虚假的安全结论。因此，代码生成能力必须沿着“语法—良构—执行—性质—语义”逐层验证。")
    add_code(doc, "语法解析\n  → 良构检查\n    → 完整轨迹可达\n      → 安全性质结果与 oracle 一致\n        → 协议语义契约满足\n          → 完全正确")

    add_heading(doc, "1.2 研究目标", 2)
    for text in [
        "建立可复现的 Tamarin 代码生成 Benchmark 和私有测试集。",
        "比较单文件整体生成与多文件模块化生成的能力差异。",
        "用 Tamarin 证明、反例轨迹和语义契约取代主观 LLM 评分。",
        "同时评估证明安全的能力与发现协议攻击的能力。",
        "将正确性、证明效率、代码冗余和人类可读性分层报告。",
        "支持后续比较 Base、LoRA、结构化 CoT、RAG 和 Repair。",
    ]:
        add_bullet(doc, text)

    add_heading(doc, "1.3 预期贡献", 2)
    add_table(doc, ["贡献", "内容", "验证方式"], [
        ("Benchmark", "按协议组织的自然语言、oracle、参考模型、隐藏测试与模块接口", "数据审计和泄漏检查"),
        ("生成范式", "整体生成与多模块生成的配对对照", "相同协议、模型、种子和预算"),
        ("指标体系", "FCR 主指标与分层诊断指标", "Tamarin 自动运行与语义契约检查"),
        ("评测器", "解析、注入、证明、结果归一化和报告", "单元测试、黄金模型与变异测试"),
        ("工程研究", "证明成本、状态爆炸、冗余和代码认知", "资源记录与用户研究"),
    ], [1560, 4680, 3120], font_size=8.8)

    add_heading(doc, "2 整体生成与多模块生成的对照实验", 1)
    add_heading(doc, "2.1 两个实验条件", 2)
    add_table(doc, ["条件", "生成方式", "最终产物", "Tamarin 入口"], [
        ("Whole", "一次调用生成全部代码", "单个 main.spthy", "main.spthy"),
        ("Modular", "按语义职责生成多个模块", "main.spthy + modules/*.spthy", "main.spthy"),
    ], [1320, 3000, 3000, 2040])
    add_callout(doc, "公平性原则", "两组最终都必须表示同一协议、面对同一 oracle，并由同一评测器运行。区别只在生成和代码组织方式，不能在分块组完成后再调用额外 LLM 自动修正接口错误。", kind="caution")

    add_heading(doc, "2.2 研究问题与假设", 2)
    add_table(doc, ["编号", "研究问题", "可检验假设"], [
        ("RQ1", "模块化是否提高完全正确率？", "H1: FCR_modular > FCR_whole"),
        ("RQ2", "模块化改善了哪一层能力？", "PR、WFR、ER、VRA、SC 的增益不同"),
        ("RQ3", "模块接口错误是否抵消局部生成收益？", "ICR 与 ASR 是模块化失败的主要解释变量"),
        ("RQ4", "模块化是否改善安全性质覆盖与攻击发现？", "Coverage 与 ADR 提升"),
        ("RQ5", "模块化是否增加生成或证明成本？", "总 Token、调用次数和成本可能增加"),
        ("RQ6", "模块化是否改善冗余性和可读性？", "死代码下降，理解时间缩短"),
    ], [960, 4560, 3840], font_size=8.7)

    add_heading(doc, "2.3 需要控制的变量", 2)
    add_table(doc, ["类别", "固定内容"], [
        ("模型", "基础模型、LoRA 权重、量化方式、推理框架"),
        ("提示", "协议信息量、威胁模型、输出约束；只改变生成组织策略"),
        ("采样", "温度、top-p、随机种子和每案例采样次数"),
        ("检索", "RAG 索引、top-k、模板和可访问语料"),
        ("验证", "Tamarin 版本、heuristic、CPU 配额、timeout 和容器镜像"),
        ("数据", "相同 Train/Dev/Test Private 划分与协议家族隔离"),
    ], [1800, 7560])

    add_heading(doc, "2.4 两种预算设置", 2)
    add_body(doc, "主实验使用等总 Token 预算，避免模块化仅因获得更多生成资源而占优；补充实验使用真实调用方式，报告模块化带来的额外调用次数、Token、延迟和成本。")
    add_formula(doc, "B_whole = Σₖ B_modular,k", "等总 Token 预算")
    add_table(doc, ["预算设置", "回答的问题", "报告内容"], [
        ("Equal-budget", "相同生成资源下分块是否更准确？", "正确率、覆盖率、攻击发现率"),
        ("Realistic-budget", "实际使用时收益是否值得额外成本？", "调用数、Token、延迟、成本"),
    ], [1800, 4320, 3240])

    add_heading(doc, "3 多模块文件与接口设计", 1)
    add_heading(doc, "3.1 推荐目录", 2)
    add_code(doc, "case_id/\n├── main.spthy\n├── interface.yaml\n├── modules/\n│   ├── 00_signature.spthy\n│   ├── 10_environment.spthy\n│   ├── 20_initiator.spthy\n│   ├── 30_responder.spthy\n│   ├── 40_restrictions.spthy\n│   └── 50_properties.spthy\n├── oracle.yaml\n├── semantic_contract.yaml\n└── hidden_lemmas.spthy.inc")
    add_body(doc, "main.spthy 是统一运行入口；模块文件只包含 theory body items，不重复声明 theory、begin 或 end。Tamarin 的集成预处理器允许通过 #include 使用相对路径包含其他文件，并允许递归包含。")
    add_code(doc, "theory Protocol_Modular\nbegin\n\n#include \"modules/00_signature.spthy\"\n#include \"modules/10_environment.spthy\"\n#include \"modules/20_initiator.spthy\"\n#include \"modules/30_responder.spthy\"\n#include \"modules/40_restrictions.spthy\"\n#include \"modules/50_properties.spthy\"\n\nend")

    add_heading(doc, "3.2 模块职责", 2)
    add_table(doc, ["模块", "主要内容", "局部检查"], [
        ("Signature", "builtins、functions、equations、macros", "声明完整、arity、等式理论"),
        ("Environment", "PKI、长期密钥、注册、泄露与攻击者能力", "威胁模型和泄露条件忠实"),
        ("Initiator", "发起方状态机、fresh 值、消息构造", "状态连接、Out、事件参数"),
        ("Responder", "接收、解构、验证、回复和完成", "In、状态转换、身份绑定"),
        ("Restrictions", "Equality、Unique、OnlyOnce 等限制", "限制不会删除合法轨迹"),
        ("Properties", "可执行性、保密、认证和一致性 lemma", "公式 guardedness 与事件对应"),
    ], [1680, 4440, 3240], font_size=8.8)

    add_heading(doc, "3.3 接口契约", 2)
    add_code(doc, "state_facts:\n  - {name: St_A_1, arity: 3, params: [A, B, nonce]}\n  - {name: St_B_1, arity: 4, params: [B, A, nonce, session_key]}\naction_facts:\n  - {name: Running, arity: 3, params: [A, B, sid]}\n  - {name: Commit,  arity: 3, params: [B, A, sid]}\nreserved_prefixes: [Bench_]")
    add_body(doc, "接口检查器必须验证 fact 名称、arity、参数顺序、生产/消费关系和 action fact 的使用位置。Bench_ 前缀保留给评测器，候选代码不得自行声明，以防伪造隐藏测试事件。")

    add_heading(doc, "3.4 模块化特有指标", 2)
    add_formula(doc, "ICR = (1/N) Σᵢ 𝕀[案例 i 的所有跨模块接口一致]", "接口一致率")
    add_formula(doc, "BSRᵢ = (1/Kᵢ) Σₖ Bᵢₖ", "模块局部成功率")
    add_formula(doc, "ASR = (1/N) Σᵢ 𝕀[所有模块可组成良构理论]", "组装成功率")
    add_callout(doc, "解释价值", "如果模块局部成功但 ASR 低，说明问题主要来自跨模块接口；如果 BSR 本身较低，说明分块没有降低局部生成难度。")

    add_heading(doc, "4 Benchmark 数据、任务与安全性质集合", 1)
    add_heading(doc, "4.1 任务范围", 2)
    add_table(doc, ["任务", "第一阶段", "说明"], [
        ("ModelGen", "核心", "生成整体或模块化完整 Tamarin 工程"),
        ("ModelRepair", "核心扩展", "根据日志、失败 lemma 或攻击轨迹进行最小修复"),
        ("PlanGen", "后续", "用于分析结构化 CoT 的协议理解能力"),
        ("PropertyGen", "后续", "单独评估自然语言安全需求形式化能力"),
    ], [1680, 1920, 5760])

    add_heading(doc, "4.2 数据隔离", 2)
    add_table(doc, ["集合", "用途", "约束"], [
        ("Train", "LoRA 训练", "按协议家族与 Test Private 隔离"),
        ("RAG Corpus", "推理检索", "不含测试参考模型、同源变体、oracle 和隐藏 lemma"),
        ("Dev", "调 prompt、接口和评测器", "允许反复查看，不进入最终结论"),
        ("Test Private", "论文最终评测", "开发期间不可见，实验结束后公开"),
    ], [1440, 2520, 5400])

    add_heading(doc, "4.3 每协议安全性质集合", 2)
    add_formula(doc, "Gᵢ = Gᵢᶜᵒᵐᵐᵒⁿ ∪ Gᵢˢᵖᵉᶜⁱᶠⁱᶜ")
    add_body(doc, "不同协议不强制具有相同性质数量。每个协议根据自身机制建立 oracle 集合：适用的公共性质加协议专属性质。公共分类可包括可执行性、保密性、认证、非注入一致性、注入一致性、抗重放、前向安全和密钥泄露安全。")
    add_formula(doc, "Coverageᵢ = |CorrectPropertiesᵢ| / |Gᵢ|", "单协议性质覆盖率")
    add_formula(doc, "MacroCoverage = (1/N) Σᵢ Coverageᵢ")
    add_formula(doc, "MicroCoverage = Σᵢ |CorrectPropertiesᵢ| / Σᵢ |Gᵢ|")
    add_callout(doc, "三层覆盖", "必须区分 lemma 是否存在、lemma 是否正确表达目标语义、Tamarin verdict 是否与 oracle 一致。不能只按名称或数量计算覆盖。", kind="caution")

    add_heading(doc, "5 指标公式与严格完全正确判定", 1)
    add_heading(doc, "5.1 基础状态", 2)
    add_table(doc, ["符号", "定义", "回答的问题"], [
        ("Pᵢ", "𝕀[parser 成功]", "代码能否被读取？"),
        ("Wᵢ", "𝕀[无良构、arity、binding、guardedness 错误]", "结构是否合法？"),
        ("Eᵢ", "所有必要 exists-trace witness 均被证明", "协议是否真实可执行？"),
        ("Vᵢⱼ", "𝕀[候选 verdict = oracle verdict]", "第 j 个性质结论是否正确？"),
        ("Sᵢ", "所有 mandatory 语义约束均满足", "协议含义是否忠实？"),
    ], [1200, 5040, 3120], font_size=8.7)

    add_heading(doc, "5.2 诊断指标", 2)
    add_formula(doc, "PR = (1/N) Σᵢ Pᵢ", "语法解析率")
    add_formula(doc, "WFR = (1/N) Σᵢ Wᵢ", "良构率")
    add_formula(doc, "SSR = (1/N) Σᵢ PᵢWᵢ", "语法成功率")
    add_formula(doc, "Eᵢ = ∏ᵣ₌₁^{qᵢ} 𝕀[第 r 个必要 witness 被证明]")
    add_formula(doc, "ER = (1/N) Σᵢ Eᵢ", "严格可执行率")
    add_formula(doc, "VRA = (1/N) Σᵢ[(1/mᵢ)Σⱼ Vᵢⱼ]", "安全性质结果正确率")

    add_heading(doc, "5.3 主指标 FCR", 2)
    add_formula(doc, "Fᵢ = Pᵢ · Wᵢ · Eᵢ · (∏ⱼ₌₁^{mᵢ} Vᵢⱼ) · Sᵢ")
    add_formula(doc, "FCR = (1/N) Σᵢ Fᵢ", "Fully Correct Rate")
    add_body(doc, "所有因子均为二值变量，乘法表示逻辑合取。语法很好不能抵消错误的安全结论，部分语义正确也不能抵消遗漏身份绑定等强制约束。SC 加权分数用于诊断，严格判定使用 mandatory contract 的合取 Sᵢ。")

    add_heading(doc, "5.4 正向证明与攻击发现", 2)
    add_formula(doc, "PSR = 正确得到 verified 的正向性质数 / 正向性质总数")
    add_formula(doc, "ADR = 正确得到 falsified 的负向性质数 / 负向性质总数")
    add_formula(doc, "BalancedVerdict = (PSR + ADR) / 2")
    add_body(doc, "PSR 回答“应该安全时能否证明”，ADR 回答“存在漏洞时能否发现攻击”。负向性质必须包含参考攻击轨迹或漏洞类别，防止模型通过削弱攻击者获得虚假高分。")

    add_heading(doc, "6 无 LLM 裁判的语义忠诚度验证", 1)
    add_heading(doc, "6.1 可证明边界", 2)
    add_callout(doc, "严格表述", "系统证明的是候选 Tamarin 模型满足预先形式化的语义契约，而不是证明任意自由自然语言与任意代码完全等价。自然语言到契约的转换属于 Benchmark 的可信基础。", kind="caution")
    add_formula(doc, "Cᵢ ⊨ Γᵢ  ⇔  ∀φ ∈ Γᵢ, Cᵢ ⊨ φ")
    add_body(doc, "Γᵢ 应覆盖角色、消息结构、身份与 nonce 绑定、密钥生命周期、状态顺序、攻击者能力、泄露条件、action events 和必要执行场景。评测阶段由确定性编译器将契约转换成隐藏 Tamarin lemmas 和静态结构检查。")

    add_heading(doc, "6.2 语义契约样例", 2)
    add_code(doc, "mandatory:\n  roles: [Initiator, Responder]\n  fresh_values: [nonce, session_key]\n  required_actions: [Start/3, Running/3, Commit/3, Secret/1]\n  message_bindings:\n    - {step: 1, fields: [A, B, nonce]}\n  compromise_rules: [RevealLongTermKey]\n  required_scenarios: [honest_complete]\n  forbidden_patterns: [private_channel_without_spec]")
    add_formula(doc, "SCᵢ = (Σₖ wᵢₖCᵢₖ) / (Σₖ wᵢₖ)", "诊断性语义得分")
    add_formula(doc, "Sᵢ = ∏ₖ∈Mandatory Cᵢₖ", "严格语义通过变量")

    add_heading(doc, "6.3 防止候选代码自我声明正确", 2)
    add_body(doc, "不能直接相信候选代码自己写入的 Running、Commit 或 Secret，因为它可能让 action fact 声称发送了正确消息，而实际 Out 的是另一项。评测器应保留 Bench_ 前缀，通过固定接口和 AST 检查把隐藏事件绑定到实际 In、Out、Fr 和状态 facts。")
    add_callout(doc, "可信接口", "模块化生成必须先固定 state/action 接口；隐藏 lemma 由 Benchmark 注入，模型不得改写 oracle、timeout、攻击者模型或保留事件。")

    add_heading(doc, "7 评测器架构与自动运行流程", 1)
    add_heading(doc, "7.1 总体流程", 2)
    add_code(doc, "候选工程\n  ↓ Schema / 路径 / 保留前缀检查\n#include 展开与 Tamarin parser\n  ↓ 良构和接口一致性检查\n隐藏 lemma 与语义契约注入\n  ↓ 独立临时目录运行 Tamarin\n统一解析 verified / falsified / parse_error / timeout / unknown\n  ↓ oracle 比较与逐案例评分\nper_case.jsonl + summary.json + raw logs")

    add_heading(doc, "7.2 推荐代码结构", 2)
    add_code(doc, "evaluator/\n├── schemas.py\n├── project_loader.py\n├── include_checker.py\n├── interface_checker.py\n├── injector.py\n├── contract_compiler.py\n├── runner.py\n├── parser.py\n├── scorer.py\n├── evaluate_case.py\n├── evaluate_all.py\n└── tests/\n    ├── fixtures/\n    ├── test_parser.py\n    ├── test_interface.py\n    ├── test_injection.py\n    └── test_scorer.py")

    add_heading(doc, "7.3 统一状态", 2)
    add_table(doc, ["状态", "含义", "严格处理"], [
        ("verified", "Tamarin 完成相应证明", "与 oracle 比较"),
        ("falsified", "找到反例或攻击轨迹", "与 oracle 比较"),
        ("parse_error", "无法解析", "P=0，停止后续证明"),
        ("wellformed_error", "arity、binding、guardedness 等错误", "W=0"),
        ("timeout", "资源上限内未完成", "not certified，单独统计"),
        ("unknown", "输出无法归一化或工具异常", "单独统计并触发回归检查"),
        ("resource_failure", "内存或进程资源超限", "工程失败，不等同语义反例"),
    ], [1800, 4320, 3240], font_size=8.7)

    add_heading(doc, "7.4 评测器自身验证", 2)
    for text in [
        "黄金模型：参考实现应稳定得到 oracle 结果。",
        "Parser fixtures：覆盖六类状态、异常输出和版本差异。",
        "接口测试：覆盖 fact 名称、arity、参数顺序和循环 include。",
        "注入测试：确保隐藏 lemma 位于 theory end 前且候选无法覆盖。",
        "变异测试：删除 Fr、交换身份、错误密钥、删除状态连接、泄露秘密。",
        "批量回归：重复运行的汇总结果一致，失败案例不污染其他案例。",
    ]:
        add_bullet(doc, text)
    add_formula(doc, "MutationScore = 被评测器检测出的非等价变异数 / 全部非等价变异数")

    add_heading(doc, "8 实验控制、统计分析与结果表格", 1)
    add_heading(doc, "8.1 配对实验", 2)
    add_body(doc, "同一协议、同一随机种子同时产生 Whole 和 Modular 结果，因此应使用配对分析。每个案例的严格结果差值为 Dᵢ = Fᵢᵐᵒᵈ − Fᵢʷʰᵒˡᵉ；Dᵢ=1 表示只有模块化成功，Dᵢ=-1 表示只有整体生成成功。")
    add_formula(doc, "ΔFCR = FCR_modular − FCR_whole")
    add_formula(doc, "ΔM = (1/N) Σᵢ(Mᵢᵐᵒᵈ − Mᵢʷʰᵒˡᵉ)", "任意配对指标 M")
    add_body(doc, "二值 FCR 使用 McNemar 检验；连续或比例指标报告配对 bootstrap 置信区间，并根据分布选择配对检验。所有主次指标、样本排除和 timeout 规则应在实验前固定。")

    add_heading(doc, "8.2 主结果表模板", 2)
    add_table(doc, ["方法", "PR", "WFR", "ER", "VRA", "SC", "FCR", "ADR"], [
        ("Whole / Base", "【填】", "【填】", "【填】", "【填】", "【填】", "【填】", "【填】"),
        ("Modular / Base", "【填】", "【填】", "【填】", "【填】", "【填】", "【填】", "【填】"),
        ("Whole / LoRA+CoT+RAG", "【填】", "【填】", "【填】", "【填】", "【填】", "【填】", "【填】"),
        ("Modular / LoRA+CoT+RAG", "【填】", "【填】", "【填】", "【填】", "【填】", "【填】", "【填】"),
    ], [2040, 960, 960, 960, 1080, 960, 1080, 1320], font_size=8.3)

    add_heading(doc, "8.3 模块与覆盖结果模板", 2)
    add_table(doc, ["方法", "ICR", "BSR", "ASR", "MacroCoverage", "MicroCoverage"], [
        ("Whole", "—", "—", "—", "【填】", "【填】"),
        ("Modular", "【填】", "【填】", "【填】", "【填】", "【填】"),
    ], [1680, 1200, 1200, 1200, 2040, 2040])

    add_heading(doc, "8.4 消融实验模板", 2)
    add_table(doc, ["配置", "生成组织", "LoRA", "CoT", "RAG", "Repair", "FCR"], [
        ("C1", "Whole", "×", "×", "×", "×", "【填】"),
        ("C2", "Modular", "×", "×", "×", "×", "【填】"),
        ("C3", "Whole", "√", "√", "√", "×", "【填】"),
        ("C4", "Modular", "√", "√", "√", "×", "【填】"),
        ("C5", "Whole", "√", "√", "√", "√", "【填】"),
        ("C6", "Modular", "√", "√", "√", "√", "【填】"),
    ], [1080, 1800, 1080, 1080, 1080, 1200, 2040], font_size=8.5)

    add_heading(doc, "9 证明成本、冗余性与用户研究", 1)
    add_heading(doc, "9.1 证明结果与证明步骤", 2)
    add_callout(doc, "最终建议", "不比较两个模型的具体证明路径是否逐步相同。先要求 verdict 与 oracle 一致，再在两种方法都正确的配对样例上比较证明时间、搜索步骤和资源。")
    add_formula(doc, "𝒞 = {(i,j) | ŷᵢⱼʷʰᵒˡᵉ = ŷᵢⱼᵐᵒᵈ = yᵢⱼ}")
    add_formula(doc, "ΔSteps = (1/|𝒞|) Σ_(i,j)∈𝒞 (Stepsᵢⱼᵐᵒᵈ − Stepsᵢⱼʷʰᵒˡᵉ)")
    add_formula(doc, "ΔTime = (1/|𝒞|) Σ_(i,j)∈𝒞 (Timeᵢⱼᵐᵒᵈ − Timeᵢⱼʷʰᵒˡᵉ)")

    add_heading(doc, "9.2 资源与状态爆炸", 2)
    add_table(doc, ["指标", "定义", "处理建议"], [
        ("ProofTime", "逐 lemma 与总 wall-clock 时间", "中位数、分位数和超时率"),
        ("ProofSteps", "Tamarin 报告的证明步骤", "只在正确配对集合上比较"),
        ("PeakMemory", "进程峰值内存", "作为工程指标，不直接证明语义错误"),
        ("TimeoutRate", "超过固定时间上限的比例", "与 falsified 分开"),
        ("ResourceFailure", "内存超限或异常退出", "记录为不可认证"),
    ], [1800, 3960, 3600], font_size=8.8)

    add_heading(doc, "9.3 代码冗余", 2)
    add_formula(doc, "SizeRatioᵢ = LOC_candidate / LOC_reference")
    add_formula(doc, "DeadCodeRateᵢ = 无用或不可达代码元素数 / 全部代码元素数")
    add_body(doc, "不能仅因候选代码较长就判定冗余。优先检查未使用 functions、无人消费或产生的 facts、不可达规则、重复规则、未被性质使用的 action facts 和无意义状态。冗余指标只在语义正确或至少可执行的模型上解释。")

    add_heading(doc, "9.4 代码认知用户研究", 2)
    add_body(doc, "形式化指标之外，可开展盲测用户研究，比较 Whole 与 Modular 的可读性、注释有用性和错误定位能力。该部分独立报告，不混入 FCR。")
    add_table(doc, ["维度", "测量方式", "结果字段"], [
        ("理解正确率", "回答协议角色、消息和性质问题", "正确率"),
        ("理解时间", "完成阅读任务所需时间", "秒/分钟"),
        ("错误定位", "找出状态、身份或密钥建模错误", "成功率与时间"),
        ("可读性", "随机盲测 Likert 量表", "均值与置信区间"),
        ("注释质量", "正确性、必要性和帮助程度", "分项评分"),
        ("AI 痕迹", "判断是否由大模型生成并说明原因", "判断率与理由编码"),
    ], [1680, 4800, 2880], font_size=8.8)

    add_heading(doc, "10 阶段计划、风险与汇报话术", 1)
    add_heading(doc, "10.1 开发阶段", 2)
    add_table(doc, ["阶段", "工作", "验收标准"], [
        ("M1", "确定 5 个协议、模块边界和接口 schema", "Whole/Modular 黄金模型可运行"),
        ("M2", "Runner、parser、状态归一化", "六类状态 fixture 全覆盖"),
        ("M3", "隐藏 exists-trace 与 oracle 比较", "ER、VRA、PSR、ADR 正确"),
        ("M4", "语义契约与 FCR", "mandatory contract 可追溯"),
        ("M5", "模块接口、ICR、BSR、ASR", "可定位跨模块错误"),
        ("M6", "批量实验和统计报告", "固定种子可复现"),
        ("M7", "成本、冗余和用户研究", "独立次级结果"),
        ("M8", "容器、README 与数据发布", "一键 smoke/full 运行"),
    ], [1080, 4320, 3960], font_size=8.7)

    add_heading(doc, "10.2 主要风险", 2)
    add_table(doc, ["风险", "后果", "缓解措施"], [
        ("语义契约不完整", "通过的模型仍可能歪曲协议", "双人标注、变异测试、公开契约"),
        ("模块化预算更大", "不公平放大实验收益", "等预算主实验 + 实际预算补充实验"),
        ("接口约束过强", "只测模板填空能力", "同时保留开放 Whole 基线并报告约束范围"),
        ("Tamarin 不终止", "无法区分未知与错误", "verified/counterexample/unknown 三分结果"),
        ("训练或 RAG 泄漏", "高分来自记忆", "协议家族隔离、相似度审计和私有测试"),
        ("运行时间受硬件影响", "成本比较不可复现", "固定容器、硬件、线程和重复运行"),
    ], [2040, 3120, 4200], font_size=8.7)

    add_heading(doc, "10.3 汇报话术模板", 2)
    add_callout(doc, "开场", "现有代码生成评测往往把“能解析”当作成功，但 Tamarin 模型还可能不可执行、空洞证明或改变协议含义。我们的核心贡献是把评测升级为验证驱动的多层判定。")
    add_callout(doc, "方法", "我们对同一协议进行配对对照：一次生成完整单文件，与生成多个可 include 的职责模块。两者最终使用同一 Tamarin、同一 oracle 和同一隐藏测试。")
    add_callout(doc, "结果填空", "模块化使 FCR 从【填写】提升至【填写】，主要改善【填写指标】；代价是调用数增加【填写】、接口失败率为【填写】。在双方均正确的样例上，证明时间【降低/增加】【填写】。", kind="success")
    add_callout(doc, "结论填空", "实验说明模块化的主要价值是【填写】，主要瓶颈是【填写】。下一阶段将通过【填写】改善接口一致性、语义契约覆盖和证明稳定性。", kind="caution")

    add_heading(doc, "附录 A：公式速查", 1)
    add_table(doc, ["指标", "公式或定义", "用途"], [
        ("PR", "(1/N)ΣPᵢ", "解析能力"),
        ("WFR", "(1/N)ΣWᵢ", "良构能力"),
        ("SSR", "(1/N)ΣPᵢWᵢ", "进入证明阶段的比例"),
        ("ER", "(1/N)ΣEᵢ", "严格可执行率"),
        ("VRA", "平均 verdict 与 oracle 一致率", "性质结果正确性"),
        ("PSR", "正向 verified 正确数 / 正向性质数", "证明安全能力"),
        ("ADR", "负向 falsified 正确数 / 负向性质数", "发现攻击能力"),
        ("Coverage", "正确建模性质数 / |Gᵢ|", "安全性质覆盖"),
        ("FCR", "(1/N)ΣFᵢ", "严格完全正确率"),
        ("ICR", "接口全部一致的案例比例", "跨模块一致性"),
        ("BSR", "成功模块数 / 模块总数", "局部生成质量"),
        ("ASR", "可组装成良构理论的案例比例", "工程组装能力"),
        ("ΔSteps", "双方正确集合上的配对步骤差", "证明效率"),
        ("DeadCodeRate", "无用元素数 / 全部元素数", "代码冗余"),
    ], [1560, 5040, 2760], font_size=8.5)

    add_heading(doc, "附录 B：汇报前检查清单", 1)
    for text in [
        "研究问题是否明确区分整体生成与多模块生成？",
        "模块文件是否通过 main.spthy 的 #include 统一运行？",
        "两组是否使用相同协议、模型、种子、Tamarin 和资源上限？",
        "主实验是否控制总 Token 预算？",
        "每个协议是否具有独立 oracle 性质集合与 mandatory semantic contract？",
        "是否同时报告 PSR 和 ADR，而不是只报告 verified？",
        "timeout、unknown、resource_failure 是否与 falsified 分开？",
        "证明步骤是否只在双方 verdict 正确的配对集合上比较？",
        "冗余和可读性是否作为次级结果而非 FCR 的替代品？",
        "结果表是否报告置信区间、样本量和排除规则？",
    ]:
        add_bullet(doc, text)

    add_heading(doc, "参考资料", 1)
    refs = [
        "Tamarin Prover Manual, Advanced Features: integrated preprocessor and #include.",
        "Tamarin Prover Manual, Property Specification: trace properties and observational equivalence.",
        "Tamarin Prover Manual, Modeling Issues: exist-trace lemmas and vacuous proofs.",
        "Tamarin Prover Manual, Limitations: symbolic model, undecidability and possible non-termination.",
        "Basin, Cremers, Dreier, Sasse. Modeling and Analyzing Security Protocols with Tamarin, Draft v0.9.5, 2025.",
    ]
    for ref in refs:
        add_bullet(doc, ref)

    OUT.parent.mkdir(parents=True, exist_ok=True)
    doc.save(OUT)
    print(OUT)


if __name__ == "__main__":
    build()

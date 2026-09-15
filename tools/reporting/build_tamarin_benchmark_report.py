from pathlib import Path
from docx import Document
from docx.shared import Inches, Pt, RGBColor
from docx.enum.text import WD_ALIGN_PARAGRAPH
from docx.enum.table import WD_TABLE_ALIGNMENT, WD_CELL_VERTICAL_ALIGNMENT
from docx.enum.style import WD_STYLE_TYPE
from docx.enum.section import WD_SECTION
from docx.oxml import OxmlElement
from docx.oxml.ns import qn
from docx.enum.text import WD_BREAK


ROOT = Path(__file__).resolve().parents[2]
OUT = ROOT / "docs" / "reports" / "Tamarin_Benchmark_指标体系与评测器设计.docx"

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


def set_run_font(run, size=None, bold=None, italic=None, color=None,
                 latin="Calibri", east_asia="DengXian"):
    run.font.name = latin
    run._element.get_or_add_rPr().rFonts.set(qn("w:ascii"), latin)
    run._element.get_or_add_rPr().rFonts.set(qn("w:hAnsi"), latin)
    run._element.get_or_add_rPr().rFonts.set(qn("w:eastAsia"), east_asia)
    if size is not None:
        run.font.size = Pt(size)
    if bold is not None:
        run.bold = bold
    if italic is not None:
        run.italic = italic
    if color is not None:
        run.font.color.rgb = RGBColor.from_string(color)


def set_cell_margins(cell, top=80, start=120, bottom=80, end=120):
    tc = cell._tc
    tcPr = tc.get_or_add_tcPr()
    tcMar = tcPr.first_child_found_in("w:tcMar")
    if tcMar is None:
        tcMar = OxmlElement("w:tcMar")
        tcPr.append(tcMar)
    for m, v in (("top", top), ("start", start), ("bottom", bottom), ("end", end)):
        node = tcMar.find(qn(f"w:{m}"))
        if node is None:
            node = OxmlElement(f"w:{m}")
            tcMar.append(node)
        node.set(qn("w:w"), str(v))
        node.set(qn("w:type"), "dxa")


def shade_cell(cell, fill):
    tcPr = cell._tc.get_or_add_tcPr()
    shd = tcPr.find(qn("w:shd"))
    if shd is None:
        shd = OxmlElement("w:shd")
        tcPr.append(shd)
    shd.set(qn("w:fill"), fill)


def set_cell_width(cell, dxa):
    tcPr = cell._tc.get_or_add_tcPr()
    tcW = tcPr.find(qn("w:tcW"))
    if tcW is None:
        tcW = OxmlElement("w:tcW")
        tcPr.append(tcW)
    tcW.set(qn("w:w"), str(dxa))
    tcW.set(qn("w:type"), "dxa")


def set_repeat_table_header(row):
    trPr = row._tr.get_or_add_trPr()
    tblHeader = OxmlElement("w:tblHeader")
    tblHeader.set(qn("w:val"), "true")
    trPr.append(tblHeader)


def set_table_geometry(table, widths_dxa, indent_dxa=120):
    total = sum(widths_dxa)
    table.alignment = WD_TABLE_ALIGNMENT.LEFT
    table.autofit = False
    tblPr = table._tbl.tblPr
    tblW = tblPr.find(qn("w:tblW"))
    if tblW is None:
        tblW = OxmlElement("w:tblW")
        tblPr.append(tblW)
    tblW.set(qn("w:w"), str(total))
    tblW.set(qn("w:type"), "dxa")
    tblInd = tblPr.find(qn("w:tblInd"))
    if tblInd is None:
        tblInd = OxmlElement("w:tblInd")
        tblPr.append(tblInd)
    tblInd.set(qn("w:w"), str(indent_dxa))
    tblInd.set(qn("w:type"), "dxa")
    tblLayout = tblPr.find(qn("w:tblLayout"))
    if tblLayout is None:
        tblLayout = OxmlElement("w:tblLayout")
        tblPr.append(tblLayout)
    tblLayout.set(qn("w:type"), "fixed")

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
    pPr = paragraph._p.get_or_add_pPr()
    shd = pPr.find(qn("w:shd"))
    if shd is None:
        shd = OxmlElement("w:shd")
        pPr.append(shd)
    shd.set(qn("w:fill"), fill)


def set_paragraph_border(paragraph, side="bottom", color="D7DBE2", size="8", space="4"):
    pPr = paragraph._p.get_or_add_pPr()
    pBdr = pPr.find(qn("w:pBdr"))
    if pBdr is None:
        pBdr = OxmlElement("w:pBdr")
        pPr.append(pBdr)
    border = OxmlElement(f"w:{side}")
    border.set(qn("w:val"), "single")
    border.set(qn("w:sz"), size)
    border.set(qn("w:space"), space)
    border.set(qn("w:color"), color)
    pBdr.append(border)


def add_page_number(paragraph):
    paragraph.alignment = WD_ALIGN_PARAGRAPH.RIGHT
    run = paragraph.add_run("第 ")
    set_run_font(run, size=9, color=MUTED)
    fldChar1 = OxmlElement("w:fldChar")
    fldChar1.set(qn("w:fldCharType"), "begin")
    instrText = OxmlElement("w:instrText")
    instrText.set(qn("xml:space"), "preserve")
    instrText.text = " PAGE "
    fldChar2 = OxmlElement("w:fldChar")
    fldChar2.set(qn("w:fldCharType"), "end")
    run._r.append(fldChar1)
    run._r.append(instrText)
    run._r.append(fldChar2)
    run2 = paragraph.add_run(" 页")
    set_run_font(run2, size=9, color=MUTED)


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
    style = "List Bullet" if level == 0 else "List Bullet 2"
    p = doc.add_paragraph(style=style)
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
    set_run_font(r, size=11.5, color=INK, latin="Cambria Math", east_asia="DengXian")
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
        set_run_font(r, size=8.7, color=BLACK, latin="Consolas", east_asia="DengXian")
    set_paragraph_shading(p, LIGHT_GRAY)
    return p


def add_callout(doc, title, text, kind="info"):
    color = BLUE if kind == "info" else GOLD if kind == "caution" else RED
    p = doc.add_paragraph(style="Callout")
    r1 = p.add_run(title + "  ")
    set_run_font(r1, bold=True, color=color)
    r2 = p.add_run(text)
    set_run_font(r2, color=BLACK)
    set_paragraph_shading(p, CALLOUT)
    set_paragraph_border(p, side="left", color=color, size="18", space="8")
    return p


def add_table(doc, headers, rows, widths_dxa):
    table = doc.add_table(rows=1, cols=len(headers))
    table.style = "Table Grid"
    hdr = table.rows[0]
    set_repeat_table_header(hdr)
    for idx, text in enumerate(headers):
        cell = hdr.cells[idx]
        shade_cell(cell, LIGHT_BLUE)
        p = cell.paragraphs[0]
        p.alignment = WD_ALIGN_PARAGRAPH.CENTER
        r = p.add_run(text)
        set_run_font(r, size=9.5, bold=True, color=INK)
    for row_data in rows:
        row = table.add_row()
        for idx, text in enumerate(row_data):
            p = row.cells[idx].paragraphs[0]
            p.alignment = WD_ALIGN_PARAGRAPH.CENTER if idx == 0 and len(text) < 15 else WD_ALIGN_PARAGRAPH.LEFT
            r = p.add_run(text)
            set_run_font(r, size=9.2)
    set_table_geometry(table, widths_dxa)
    spacer = doc.add_paragraph()
    spacer.paragraph_format.space_after = Pt(2)
    return table


def add_heading(doc, text, level=1):
    p = doc.add_heading(text, level=level)
    p.paragraph_format.keep_with_next = True
    return p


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

    for name, size, color, before, after in [
        ("Heading 1", 16, BLUE, 18, 10),
        ("Heading 2", 13, BLUE, 14, 7),
        ("Heading 3", 12, DARK_BLUE, 10, 5),
    ]:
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

    for name, left, first, after in [
        ("List Bullet", 0.375, -0.188, 4),
        ("List Bullet 2", 0.70, -0.18, 4),
        ("List Number", 0.375, -0.188, 4),
    ]:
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
    formula.font.size = Pt(11.5)
    formula.paragraph_format.alignment = WD_ALIGN_PARAGRAPH.CENTER
    formula.paragraph_format.space_before = Pt(5)
    formula.paragraph_format.space_after = Pt(7)
    formula.paragraph_format.left_indent = Inches(0.12)
    formula.paragraph_format.right_indent = Inches(0.12)
    formula.paragraph_format.keep_together = True

    code = styles.add_style("Code Block", WD_STYLE_TYPE.PARAGRAPH)
    code.font.name = "Consolas"
    code.font.size = Pt(8.7)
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

    hp = section.header.paragraphs[0]
    hp.alignment = WD_ALIGN_PARAGRAPH.LEFT
    r = hp.add_run("TAMIGEN-BENCH  |  指标体系与评测器设计")
    set_run_font(r, size=8.5, color=MUTED, bold=True)
    set_paragraph_border(hp, color="D7DBE2", size="6", space="3")

    fp = section.footer.paragraphs[0]
    add_page_number(fp)


def add_cover(doc):
    p = doc.add_paragraph()
    p.paragraph_format.space_after = Pt(0)
    p.paragraph_format.space_before = Pt(70)
    p.alignment = WD_ALIGN_PARAGRAPH.CENTER
    r = p.add_run("技术报告")
    set_run_font(r, size=11, bold=True, color=GOLD)

    p = doc.add_paragraph()
    p.alignment = WD_ALIGN_PARAGRAPH.CENTER
    p.paragraph_format.space_before = Pt(16)
    p.paragraph_format.space_after = Pt(12)
    r = p.add_run("Tamarin 符号模型生成 Benchmark")
    set_run_font(r, size=27, bold=True, color=INK)

    p = doc.add_paragraph()
    p.alignment = WD_ALIGN_PARAGRAPH.CENTER
    p.paragraph_format.space_after = Pt(26)
    r = p.add_run("指标体系、推理逻辑与评测器实现方案")
    set_run_font(r, size=16, color=DARK_BLUE)

    line = doc.add_paragraph()
    line.paragraph_format.space_after = Pt(36)
    set_paragraph_border(line, color=BLUE, size="14", space="4")

    add_callout(
        doc,
        "核心判定",
        "一个生成模型只有同时满足可解析、良构、完整轨迹可达、安全性质结果正确和协议语义忠实，才被判定为完全正确。",
    )

    p = doc.add_paragraph()
    p.alignment = WD_ALIGN_PARAGRAPH.CENTER
    p.paragraph_format.space_before = Pt(82)
    p.paragraph_format.space_after = Pt(5)
    r = p.add_run("面向 LoRA + 结构化 CoT + RAG 的验证驱动评测")
    set_run_font(r, size=11, color=MUTED, bold=True)

    p = doc.add_paragraph()
    p.alignment = WD_ALIGN_PARAGRAPH.CENTER
    r = p.add_run("版本 1.0  |  2026 年 7 月")
    set_run_font(r, size=10, color=MUTED)
    doc.add_page_break()


def build_document():
    doc = Document()
    configure_styles(doc)
    configure_page(doc)
    props = doc.core_properties
    props.title = "Tamarin 符号模型生成 Benchmark：指标体系、推理逻辑与评测器实现方案"
    props.subject = "Tamarin Benchmark evaluation methodology"
    props.author = "项目组"
    props.keywords = "Tamarin, Benchmark, LLM, LoRA, CoT, RAG, formal verification"

    add_cover(doc)

    add_heading(doc, "摘要", 1)
    add_body(doc, "本文档给出面向大语言模型生成 Tamarin 符号模型的完整评测方案。方案将评测拆分为语法与良构性、符号可执行性、安全性质结果、协议语义保真、验证反馈修复、结构化推理、检索增强和跨协议泛化八个部分，并给出可直接实现的数学定义、判定流程、数据契约和评测器架构。")
    add_body(doc, "核心原则是：评测器必须是确定性的验证裁判。LLM 负责生成模型，Tamarin 与 benchmark 持有的 oracle、隐藏 lemma 和语义契约负责判定，不能再用另一个 LLM 代替形式化验证。")
    add_callout(doc, "推荐主指标", "Fully Correct Rate（FCR）应作为论文唯一主指标；PR、WFR、ER、VRA 和 SC 用于解释失败原因；PSR/ADR、RSR/ARR 和 OOD 指标用于支撑安全性、修复能力与泛化能力主张。")

    add_heading(doc, "内容导航", 2)
    for item in [
        "1 研究问题与评测推理链",
        "2 Benchmark 功能与任务",
        "3 核心指标、公式与解释",
        "4 扩展指标：修复、CoT、RAG 与泛化",
        "5 评测器总体架构",
        "6 数据契约与案例组织",
        "7 自动运行、解析与评分实现",
        "8 测试、复现与阶段计划",
        "附录 A 公式速查；附录 B 配置样例",
    ]:
        add_bullet(doc, item)

    doc.add_page_break()

    add_heading(doc, "1 研究问题与评测推理链", 1)
    add_heading(doc, "1.1 为什么不能只检查代码能否解析", 2)
    add_body(doc, "Tamarin 模型存在逐层依赖关系：代码首先要满足语法和良构要求；随后角色规则必须组成至少一条完整轨迹；安全 lemma 的结果必须符合参考预期；最后，模型还要忠实表达自然语言协议。任何一层失败，后续结果都不能证明模型正确。")
    add_code(doc, "语法解析\n  → 良构性\n    → 完整轨迹可达\n      → 安全性质结果正确\n        → 协议语义忠实\n          → 完全正确")
    add_body(doc, "例如，一个没有角色完成规则的模型可能仍然证明保密性，因为 Secret 或 Commit 事件永远不会发生。这属于空洞证明。又如，模型可能通过删除密钥泄露规则或使用不真实的安全信道弱化攻击者，导致安全性质被错误证明。")

    add_heading(doc, "1.2 指标设计的推理原则", 2)
    for text in [
        "严格性：主指标使用逻辑合取，只要关键条件有一项失败，该案例就不计为完全正确。",
        "可诊断性：将语法、可执行性、性质结果和语义保真分别统计，定位模型失败来源。",
        "防投机性：由 benchmark 注入隐藏的可执行性与安全测试 lemma，避免模型自行弱化评价标准。",
        "安全平衡：同时包含应证明的正例和应被攻击推翻的反例，避免只会宣布“安全”。",
        "可复现性：固定 Tamarin 版本、超时、prompt、随机种子、RAG 索引和模型权重。",
    ]:
        add_bullet(doc, text)

    add_heading(doc, "1.3 Benchmark、训练语料与 RAG 库的边界", 2)
    add_table(doc, ["集合", "用途", "约束"], [
        ("Train", "LoRA 训练", "允许模型学习；与测试协议按家族隔离"),
        ("RAG Corpus", "推理时检索", "不得包含测试参考模型、同源变体和隐藏 oracle"),
        ("Dev", "调 prompt、调参、调解析器", "可反复查看结果，不用于最终结论"),
        ("Test Private", "最终论文评测", "模型开发期间不可见，实验完成后再公开"),
    ], [1440, 2880, 5040])

    add_heading(doc, "2 Benchmark 功能与任务", 1)
    add_table(doc, ["任务", "输入", "输出", "主要检查"], [
        ("PlanGen", "自然语言协议", "结构化建模计划", "角色、密钥、fresh 值、消息、威胁与性质理解"),
        ("ModelGen", "协议、威胁模型、安全目标", "完整 .spthy", "原生 Tamarin 规则与 action facts 生成"),
        ("PropertyGen", "协议模型、自然语言性质", "action facts 与 lemma", "安全需求形式化能力"),
        ("ModelRepair", "错误模型、日志或攻击轨迹", "最小修复", "错误定位、修复正确性与迭代效率"),
    ], [1260, 2520, 2160, 3420])
    add_callout(doc, "实现顺序", "第一版先完成 ModelGen 与 ModelRepair。PlanGen 用于解释结构化 CoT，PropertyGen 可在评测器稳定后单独扩展。")

    add_heading(doc, "3 核心指标、公式与解释", 1)
    add_heading(doc, "3.1 符号与状态约定", 2)
    add_table(doc, ["符号", "含义"], [
        ("N", "测试协议案例数量"),
        ("mᵢ", "案例 i 中待检查的安全 lemma 数量"),
        ("qᵢ", "案例 i 中必要的可达性或语义约束数量"),
        ("yᵢⱼ", "案例 i 的第 j 个 lemma 的参考结果"),
        ("ŷᵢⱼ", "Tamarin 对候选模型给出的实际结果"),
        ("𝕀[·]", "指示函数：条件成立取 1，否则取 0"),
    ], [1800, 7560])

    add_heading(doc, "3.2 语法解析率 PR", 2)
    add_body(doc, "Pᵢ 表示候选 `.spthy` 是否通过 Tamarin 的词法与语法解析。解析错误包括缺少 begin/end、括号或箭头错误、非法关键字以及 lemma 公式格式错误。")
    add_formula(doc, "Pᵢ = 𝕀[Tamarin parser 成功]")
    add_formula(doc, "PR = (1/N) · Σᵢ₌₁ᴺ Pᵢ", "语法解析率")
    add_body(doc, "PR 衡量最基础的 Tamarin 表面语法掌握程度，但不能说明变量、fact 或性质公式在语义上良构。")

    add_heading(doc, "3.3 良构率 WFR 与语法成功率 SSR", 2)
    add_body(doc, "Wᵢ 表示模型不存在未绑定变量、fact/function 参数个数不一致、未知 builtin、unguarded lemma 等良构性问题。")
    add_formula(doc, "Wᵢ = 𝕀[无 well-formedness、arity、binding 或 guardedness 错误]")
    add_formula(doc, "WFR = (1/N) · Σᵢ₌₁ᴺ Wᵢ")
    add_formula(doc, "SSR = (1/N) · Σᵢ₌₁ᴺ (Pᵢ · Wᵢ)", "Syntax Success Rate")
    add_callout(doc, "判定建议", "论文中将 PR 和 WFR 分开报告，同时用 SSR 表示真正能进入证明阶段的模型比例。解析失败时 Wᵢ 记为 0。")

    add_heading(doc, "3.4 协议可执行性 ER", 2)
    add_body(doc, "“可执行”是指在 Tamarin 的符号语义下存在至少一条完整且一致的协议轨迹，不是指真实网络程序已经实现。每个案例应由 benchmark 提供隐藏的 exists-trace 测试。")
    add_code(doc, "lemma Bench_Executable:\n  exists-trace\n  \"Ex I R sid k #i #j #l.\n       Start(I,R,sid)@i\n     & IComplete(I,R,sid,k)@j\n     & RComplete(R,I,sid,k)@l\n     & i < j & i < l\"")
    add_body(doc, "若案例 i 有 qᵢ 个必要 witness，例如完整轨迹、双方完成事件、Secret/Commit 前提事件可达，则：")
    add_formula(doc, "Xᵢₖ = 𝕀[第 k 个 exists-trace witness 被证明]")
    add_formula(doc, "Eᵢ = ∏ₖ₌₁^{qᵢ} Xᵢₖ", "严格单案例可执行性")
    add_formula(doc, "ER = (1/N) · Σᵢ₌₁ᴺ Eᵢ", "严格可执行率")
    add_formula(doc, "Reachabilityᵢ = (1/qᵢ) · Σₖ₌₁^{qᵢ} Xᵢₖ", "部分可达率")
    add_body(doc, "严格 Eᵢ 用于最终判定；Reachabilityᵢ 用于诊断模型走到了协议的哪一步。timeout、unknown 或 witness falsified 均记为 0。")

    add_heading(doc, "3.5 安全性质结果正确率 VRA", 2)
    add_body(doc, "参考结果 yᵢⱼ 与实际结果 ŷᵢⱼ 取值包括 verified 和 falsified；parse_error、timeout、unknown 均视为不匹配。")
    add_formula(doc, "Vᵢⱼ = 𝕀[ŷᵢⱼ = yᵢⱼ]")
    add_formula(doc, "Vᵢ = (1/mᵢ) · Σⱼ₌₁^{mᵢ} Vᵢⱼ")
    add_formula(doc, "VRA = (1/N) · Σᵢ₌₁ᴺ Vᵢ")

    add_heading(doc, "3.6 正向证明率 PSR 与攻击发现率 ADR", 2)
    add_formula(doc, "PSR = 正确得到 verified 的正向性质数 / 正向性质总数")
    add_formula(doc, "ADR = 正确得到 falsified 的负向性质数 / 负向性质总数")
    add_formula(doc, "BalancedVerdict = (PSR + ADR) / 2")
    add_body(doc, "PSR 检查“该安全时能否证明”，ADR 检查“该有漏洞时能否发现攻击”。安全研究中不能只报告 PSR，否则模型可能因弱化攻击者而得到虚假高分。")

    add_heading(doc, "3.7 协议语义保真度 SC", 2)
    add_body(doc, "每个案例由人工建立 semantic contract，包括角色状态、密钥生命周期、fresh 值、消息绑定、攻击者能力和 action event。Cᵢₖ 表示第 k 个约束是否满足，wᵢₖ 是事先固定的权重。")
    add_formula(doc, "Cᵢₖ = 𝕀[候选模型满足语义约束 cᵢₖ]")
    add_formula(doc, "SCᵢ = (Σₖ wᵢₖCᵢₖ) / (Σₖ wᵢₖ)")
    add_formula(doc, "SC = (1/N) · Σᵢ₌₁ᴺ SCᵢ")
    add_table(doc, ["语义维度", "建议权重", "典型检查"], [
        ("消息与绑定", "0.30", "身份、nonce、session key、tag 是否进入正确消息"),
        ("角色状态机", "0.25", "规则顺序、state fact、角色完成事件"),
        ("密钥与新鲜值", "0.20", "Fr、长期密钥、PKI、泄露条件"),
        ("攻击者模型", "0.15", "公开信道、reveal、可信信道假设"),
        ("事件与性质映射", "0.10", "Running、Commit、Secret 等事件参数"),
    ], [2400, 1440, 5520])
    add_callout(doc, "审稿风险", "加权 SC 可用于诊断，但权重具有设计性。必须在实验前固定并公布；完全正确率仍要求所有 mandatory contract 均满足。")

    add_heading(doc, "3.8 完全正确率 FCR - 主指标", 2)
    add_body(doc, "FCR 使用逻辑合取：只有语法、良构、可执行性、全部性质结果和强制语义契约同时通过，案例才计为 1。")
    add_formula(doc, "Fᵢ = Pᵢ · Wᵢ · Eᵢ · (∏ⱼ₌₁^{mᵢ} Vᵢⱼ) · 𝕀[SCᵢ = 1]")
    add_formula(doc, "FCR = (1/N) · Σᵢ₌₁ᴺ Fᵢ")
    add_callout(doc, "为什么使用乘积", "形式化模型中关键条件不可互相补偿。语法很好不能抵消错误的安全结论；大部分语义正确也不能抵消遗漏身份绑定。", "caution")

    add_heading(doc, "3.9 连续辅助分数 TamiScore", 2)
    add_formula(doc, "TamiScoreᵢ = 100 · PᵢWᵢ · (0.15Eᵢ + 0.45Vᵢ + 0.40SCᵢ)")
    add_formula(doc, "TamiScore = (1/N) · Σᵢ₌₁ᴺ TamiScoreᵢ")
    add_body(doc, "TamiScore 便于观察渐进改善，但不应作为顶会论文主指标，因为 0.15、0.45、0.40 需要额外论证。建议正文以 FCR 为主，TamiScore 放入附录或误差分析。")

    add_heading(doc, "4 扩展指标：修复、CoT、RAG 与泛化", 1)
    add_heading(doc, "4.1 修复成功率与修复轮数", 2)
    add_formula(doc, "R_b = 𝕀[错误案例 b 修复后达到完全正确]")
    add_formula(doc, "RSR = (1/B) · Σ_b₌₁ᴮ R_b", "Repair Success Rate")
    add_formula(doc, "ARR = (Σ_b R_b · r_b) / (Σ_b R_b)", "成功案例平均修复轮数")
    add_formula(doc, "MinPatch_b = exp(−|Δ_b| / |M_b|)", "可选：最小补丁程度")
    add_body(doc, "MinPatch 只能在修复成功后计算，且建议放在附录，因为行数可能受到格式化或变量重命名影响。")

    add_heading(doc, "4.2 结构化 CoT 的 PlanF1", 2)
    add_formula(doc, "Precision = TP / (TP + FP)")
    add_formula(doc, "Recall = TP / (TP + FN)")
    add_formula(doc, "F1 = 2 · Precision · Recall / (Precision + Recall)")
    add_formula(doc, "PlanF1ᵢ = Σ_h α_h · F1ᵢₕ，且 Σ_h α_h = 1")
    add_body(doc, "字段 h 可包括 roles、fresh values、long-term keys、messages、threat model 和 properties。该指标评估结构化建模计划，而不是主观评价自由文本思维链。")

    add_heading(doc, "4.3 RAG 检索证据覆盖与增益", 2)
    add_formula(doc, "EvidenceRecall@k = (1/N) · Σᵢ |Gᵢ ∩ Rᵢᵏ| / |Gᵢ|")
    add_formula(doc, "Δ_RAG = FCR_{LoRA+CoT+RAG} − FCR_{LoRA+CoT}")
    add_formula(doc, "Δ_LoRA = FCR_{LoRA+CoT} − FCR_{Base+CoT}")
    add_formula(doc, "Δ_CoT = FCR_{Base+CoT} − FCR_{Base}")
    add_formula(doc, "Δ_Repair = FCR_{Full+Repair} − FCR_{Full}")
    add_body(doc, "EvidenceRecall@k 回答“检索器是否找到正确证据”，FCR 增益回答“检索证据是否真的提高最终形式化模型正确率”。两者应分开报告。")

    add_heading(doc, "4.4 OOD 泛化、泄漏与多次采样", 2)
    add_formula(doc, "GR_OOD = FCR_OOD / FCR_ID", "泛化保持率")
    add_formula(doc, "Gap_OOD = FCR_ID − FCR_OOD", "泛化性能下降")
    add_formula(doc, "MacroFCR = (FCR_ID + FCR_CompOOD + FCR_FamilyOOD + FCR_Hard) / 4")
    add_formula(doc, "LeakRate = (1/N) · Σᵢ 𝕀[maxₓ sim(i,x) ≥ θ]")
    add_formula(doc, "Pass@K = (1/N) · Σᵢ 𝕀[∃ k ≤ K，使 Fᵢₖ = 1]")
    add_body(doc, "主结果优先报告 Pass@1；Pass@K 仅用于允许多次采样或 Agent 搜索的设置。LeakRate 的理想值为 0，同源协议、变体和重命名模型必须位于同一 split。")

    add_heading(doc, "5 评测器总体架构", 1)
    add_code(doc, "候选 candidate.spthy\n  ↓ 安全预检查与临时目录隔离\nTamarin Runner（固定版本、固定 timeout）\n  ↓ stdout / stderr / return code\nOutput Parser（统一状态）\n  ↓ verified / falsified / parse_error / timeout / unknown\nOracle Comparator + Hidden Lemmas + Semantic Contract\n  ↓\nScorer（PR、WFR、ER、VRA、SC、FCR、RSR）\n  ↓\nper_case.jsonl + summary.json + raw logs")

    add_heading(doc, "5.1 推荐代码结构", 2)
    add_code(doc, "evaluator/\n├── schemas.py          # Pydantic 数据结构\n├── runner.py           # 调用 Tamarin、超时和隔离\n├── parser.py           # 解析输出并归一化状态\n├── injector.py         # 注入 benchmark 隐藏 lemma\n├── contract.py         # 语义契约检查\n├── scorer.py           # 指标计算\n├── evaluate_case.py    # 单案例入口\n├── evaluate_all.py     # 批量入口\n└── tests/\n    ├── test_runner.py\n    ├── test_parser.py\n    ├── test_scorer.py\n    └── fixtures/")

    add_heading(doc, "5.2 组件职责", 2)
    add_table(doc, ["组件", "职责", "失败输出"], [
        ("Schema Validator", "检查案例、oracle、模型输出字段", "invalid_case_schema"),
        ("Candidate Sanitizer", "拒绝危险 include/oracle 配置，检查理论边界", "unsafe_candidate"),
        ("Lemma Injector", "注入保留名称的隐藏 witness 与性质", "injection_error"),
        ("Tamarin Runner", "隔离运行、timeout、保存日志", "timeout/crash"),
        ("Output Parser", "归一化 lemma 和错误状态", "unknown_output"),
        ("Contract Checker", "静态/AST/人工复核语义", "contract_violation"),
        ("Scorer", "逐案例和汇总指标", "metric_error"),
    ], [1800, 5040, 2520])

    add_heading(doc, "5.3 为什么需要隐藏 lemma", 2)
    add_body(doc, "若允许模型自行定义 executable、secrecy 或 authentication，它可以编写过弱的 lemma。建议在输入规范中规定 action interface，由评测器在候选理论的 end 前注入保留前缀 `Bench_` 的测试 lemma。")
    add_code(doc, "required_actions:\n  - Start/3\n  - IComplete/4\n  - RComplete/4\n  - Secret/1\n  - Running/3\n  - Commit/3")
    add_callout(doc, "接口原则", "模型负责规则和规定的 action facts；benchmark 负责测试 lemma。若缺失或错误使用规定事件，隐藏 lemma 将无法解析或无法达到预期结果。")

    add_heading(doc, "6 数据契约与案例组织", 1)
    add_heading(doc, "6.1 单案例目录", 2)
    add_code(doc, "case_id/\n├── spec.md                   # 自然语言输入\n├── protocol_plan.yaml        # 标准结构化理解\n├── action_interface.yaml     # 强制事件接口\n├── reference.spthy           # 参考模型\n├── oracle.yaml               # 预期 verdict\n├── semantic_contract.yaml    # 语义约束\n├── hidden_lemmas.spthy.inc   # 评测器持有\n├── buggy.spthy               # 修复任务可选\n├── failure.log               # 修复任务可选\n├── repair.patch              # 参考最小修复\n└── provenance.yaml           # 来源、许可、版本和标注者")

    add_heading(doc, "6.2 Oracle 示例", 2)
    add_code(doc, "case_id: toy_secrecy_auth\ntamarin_version: \"1.12\"\ntimeout_seconds: 120\nexecutable_lemmas:\n  - Bench_Executable\n  - Bench_SecretReachable\nlemmas:\n  Bench_Executable: verified\n  Bench_SecretReachable: verified\n  Bench_Secrecy: verified\n  Bench_Authentication: verified")

    add_heading(doc, "6.3 语义契约示例", 2)
    add_code(doc, "mandatory:\n  roles: [Client, Server]\n  fresh_values: [n]\n  required_actions: [Start/3, Complete/4, Secret/1]\nrequired_patterns:\n  - \"Fr(~n)\"\n  - \"Out(senc(~n,~k))\"\nforbidden_patterns:\n  - \"Out(~k)\"\nmanual_checks:\n  - \"双方必须使用同一个长期密钥\"\n  - \"完成事件必须绑定对端身份与会话数据\"")
    add_body(doc, "第一版可采用模式检查加人工复核；第二版再利用 Tamarin Tree-sitter grammar 构造 AST 检查。正则适合检查显式 token，不适合证明复杂跨规则语义。")

    add_heading(doc, "7 自动运行、解析与评分实现", 1)
    add_heading(doc, "7.1 Runner 关键逻辑", 2)
    add_code(doc, "def run_tamarin(candidate, timeout_s):\n    with TemporaryDirectory() as workdir:\n        prepared = inject_hidden_lemmas(candidate, workdir)\n        result = subprocess.run(\n            [\"tamarin-prover\", \"--prove\", str(prepared)],\n            cwd=workdir,\n            capture_output=True, text=True,\n            timeout=timeout_s,\n        )\n        return save_raw_result(result)")
    add_body(doc, "每次运行必须进入独立临时目录；保存命令、Tamarin 版本、stdout、stderr、return code、开始/结束时间和 timeout。不要仅凭 return code 判断 lemma，因为 parse、证明失败和工具崩溃需要不同解释。")

    add_heading(doc, "7.2 Parser 统一状态", 2)
    add_table(doc, ["状态", "含义", "指标处理"], [
        ("verified", "Tamarin 完成证明；对于 exists-trace 表示找到 witness", "与 oracle 比对"),
        ("falsified", "找到违反 all-traces 性质的攻击，或 exists-trace 不成立", "与 oracle 比对"),
        ("parse_error", "语法解析失败", "P=0，其余严格指标为 0"),
        ("wellformed_error", "变量、arity、guardedness 等错误", "W=0，后续严格指标为 0"),
        ("timeout", "在限定时间内未完成", "不等同 falsified；记错并单列超时率"),
        ("unknown", "输出格式无法识别", "记错并触发 parser 回归检查"),
    ], [1800, 4500, 3060])

    add_heading(doc, "7.3 评分顺序", 2)
    for text in [
        "检查 parser；失败则记录错误类别并停止证明层评分。",
        "检查 well-formedness；失败则 W=0。",
        "验证所有隐藏 exists-trace witness；任一失败则 E=0。",
        "比较每个安全 lemma 的实际与预期 verdict。",
        "执行语义契约检查，并记录自动与人工项目。",
        "计算 FCR、诊断指标、修复指标和 OOD 分组结果。",
        "保存原始候选、注入后的临时版本、日志与 JSON 报告。",
    ]:
        add_number(doc, text)

    add_heading(doc, "7.4 单案例输出", 2)
    add_code(doc, "{\n  \"case_id\": \"toy_secrecy_auth\",\n  \"candidate_id\": \"qwen_lora_rag_seed01\",\n  \"tamarin_version\": \"1.12\",\n  \"parse\": 1,\n  \"wellformed\": 1,\n  \"executable\": 1,\n  \"lemma_results\": {\"Bench_Secrecy\": \"verified\"},\n  \"verdict_accuracy\": 1.0,\n  \"semantic_contract\": 1.0,\n  \"fully_correct\": 1,\n  \"runtime_seconds\": 18.4,\n  \"raw_log\": \"results/.../tamarin.log\"\n}")

    add_heading(doc, "8 测试、复现与阶段计划", 1)
    add_heading(doc, "8.1 评测器自身测试", 2)
    add_table(doc, ["测试层", "最低覆盖内容"], [
        ("Parser fixtures", "verified、falsified、parse error、wellformed error、timeout、异常输出"),
        ("Scorer unit tests", "全通过、单 lemma 错、语义缺项、不可执行、空测试集"),
        ("Injection tests", "end 定位、保留前缀冲突、重复 lemma、缺失 action"),
        ("Golden integration", "至少 6 个参考模型在固定版本产生稳定 oracle 结果"),
        ("Batch regression", "重复运行汇总结果一致，失败案例不影响其他案例"),
    ], [2400, 6960])

    add_heading(doc, "8.2 实验报告建议", 2)
    add_body(doc, "正文建议只使用 FCR 作为主指标，并报告 PR、WFR、ER、VRA、SC 解释失败。安全性贡献报告 PSR/ADR，修复贡献报告 RSR/ARR，泛化贡献报告各 split 的 FCR 与 GR。PlanF1、EvidenceRecall@k、LeakRate、MinPatch 和 TamiScore 可进入附录。")
    add_table(doc, ["方法", "SSR", "ER", "VRA", "SC", "FCR", "RSR"], [
        ("Base", "", "", "", "", "", "-"),
        ("Base + Structured CoT", "", "", "", "", "", "-"),
        ("Base + CoT + RAG", "", "", "", "", "", "-"),
        ("LoRA + CoT", "", "", "", "", "", "-"),
        ("LoRA + CoT + RAG", "", "", "", "", "", "-"),
        ("Full + Repair", "", "", "", "", "", ""),
    ], [2400, 1080, 1080, 1200, 1080, 1200, 1320])
    add_body(doc, "二元指标建议报告 95% bootstrap 置信区间；同一批案例上的两种模型可使用 McNemar 检验或配对 bootstrap。运行时间和修复轮数通常偏态，建议报告中位数与四分位距。")

    add_heading(doc, "8.3 开发阶段与验收标准", 2)
    add_table(doc, ["阶段", "工作", "验收标准"], [
        ("M1", "环境与单案例 Runner", "参考模型可运行并保存完整日志"),
        ("M2", "Parser 与 Oracle", "六类状态均有 fixture；逐 lemma 比对正确"),
        ("M3", "隐藏 lemma 与可执行性", "完整轨迹、事件可达与空洞证明测试通过"),
        ("M4", "语义契约与 FCR", "自动检查和人工复核字段可追溯"),
        ("M5", "批量评测", "输出 per_case.jsonl、summary.json 和错误分类"),
        ("M6", "修复任务", "支持多轮修复、RSR、ARR 与最大轮次"),
        ("M7", "复现封装", "固定版本容器、README、一键 smoke/full 命令"),
    ], [1080, 3420, 4860])

    add_heading(doc, "9 结论", 1)
    add_body(doc, "本方案将 Tamarin 代码生成评测从“文本相似或能否解析”提升为验证驱动的多层判定。FCR 保证关键条件不可互相补偿，隐藏 witness 防止模型自行降低标准，PSR/ADR 保证安全正反例平衡，RSR/ARR 刻画验证反馈修复能力，OOD 与 LeakRate 则区分真实泛化和记忆检索。")
    add_callout(doc, "最终定义", "完全正确 = 语法解析成功 ∧ 良构 ∧ 所有必要轨迹可达 ∧ 全部性质 verdict 符合 oracle ∧ 所有强制语义契约满足。")

    doc.add_page_break()
    add_heading(doc, "附录 A：公式速查", 1)
    formulas = [
        ("PR", "(1/N)ΣPᵢ", "解析率"),
        ("WFR", "(1/N)ΣWᵢ", "良构率"),
        ("SSR", "(1/N)Σ(PᵢWᵢ)", "真正进入证明阶段的语法成功率"),
        ("ER", "(1/N)ΣEᵢ，Eᵢ=∏Xᵢₖ", "严格可执行率"),
        ("Reachabilityᵢ", "(1/qᵢ)ΣXᵢₖ", "单案例部分可达率"),
        ("VRA", "(1/N)Σ[(1/mᵢ)ΣVᵢⱼ]", "性质结果正确率"),
        ("PSR", "正确 verified / 正向性质总数", "证明成功率"),
        ("ADR", "正确 falsified / 负向性质总数", "攻击发现率"),
        ("SCᵢ", "ΣwᵢₖCᵢₖ / Σwᵢₖ", "语义保真度"),
        ("FCR", "(1/N)Σ[PᵢWᵢEᵢ(∏Vᵢⱼ)𝕀(SCᵢ=1)]", "完全正确率，主指标"),
        ("RSR", "(1/B)ΣR_b", "修复成功率"),
        ("ARR", "Σ(R_b r_b)/ΣR_b", "成功案例平均修复轮数"),
        ("PlanF1", "Σα_hF1_h", "结构化 CoT 正确性"),
        ("EvidenceRecall@k", "(1/N)Σ|Gᵢ∩Rᵢᵏ|/|Gᵢ|", "RAG 证据覆盖"),
        ("GR_OOD", "FCR_OOD/FCR_ID", "泛化保持率"),
        ("LeakRate", "(1/N)Σ𝕀[max sim≥θ]", "数据泄漏率"),
        ("Pass@K", "(1/N)Σ𝕀[∃k≤K:Fᵢₖ=1]", "K 次生成至少一次成功"),
    ]
    add_table(doc, ["指标", "公式", "用途"], formulas, [1800, 4140, 3420])

    add_heading(doc, "附录 B：推荐实验结果文件", 1)
    add_code(doc, "results/<experiment_id>/\n├── manifest.json          # 模型、prompt、RAG、Tamarin 与硬件版本\n├── per_case.jsonl         # 逐案例结构化结果\n├── summary.json           # 汇总指标与分组结果\n├── candidates/            # 原始模型输出\n├── prepared/              # 注入隐藏 lemma 后的评测版本\n└── logs/                  # Tamarin stdout/stderr")

    add_heading(doc, "参考资料", 1)
    refs = [
        "David Basin, Cas Cremers, Jannik Dreier, Ralf Sasse. Modeling and Analyzing Security Protocols with Tamarin: A Comprehensive Guide, Draft v0.9.5, 2025.",
        "Tamarin Prover Manual. https://tamarin-prover.com/manual/",
        "Tamarin Prover source code and example models. https://github.com/tamarin-prover/tamarin-prover",
        "Ziyu Mao et al. LLM-Aided Automatic Modeling for Security Protocol Verification. ICSE 2025.",
        "Yuzhou Nie et al. VulnLLM-R: Specialized Reasoning LLM with Agent Scaffold for Vulnerability Detection, 2025.",
    ]
    for ref in refs:
        add_bullet(doc, ref)

    OUT.parent.mkdir(parents=True, exist_ok=True)
    doc.save(OUT)
    print(OUT)


if __name__ == "__main__":
    build_document()

import fs from 'node:fs/promises';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { Workbook, SpreadsheetFile } from '@oai/artifact-tool';

const dir = path.dirname(fileURLToPath(import.meta.url));
const data = JSON.parse(await fs.readFile(path.join(dir, 'review-material.json'), 'utf8'));
const outputPath = path.join(dir, '六模块解译实际结果评审.xlsx');
await fs.access(outputPath).then(() => { throw new Error('The review workbook already exists; preserve it.'); }, () => {});
const wb = Workbook.create();
const palette = { header: '#263B53', input: '#FFF3CD', ink: '#243447', border: '#DCE3EA' };
const outcomes = ['正确', '部分正确', '漏提', '误提', '信息不足', '不适用'];
const problems = ['条件遗漏', '顺序错误', '强度改变', '作用范围错误', '对象引用错误', '无依据新增', '完整陈述漏提', '其他'];
const metrics = { sheets: {}, continuations: 0, human_judgments: 0 };
let tableSequence = 0;
const text = value => typeof value === 'string' && value.startsWith('=') ? "'" + value : value;
const json = value => JSON.stringify(value);

function chunks(value) {
  const result = [];
  let rest = String(value ?? '');
  while (rest.length) {
    let end = Math.min(rest.length, 1000);
    let count = 0;
    for (let i = 0; i < end; i++) {
      if (rest[i] === '\n' && ++count >= 17) { end = i + 1; break; }
    }
    result.push(rest.slice(0, end));
    rest = rest.slice(end);
  }
  return result.length ? result : [''];
}

function makeSheet(name, title, headers, widths, rows, { instructions = '', review = false } = {}) {
  const sheet = wb.worksheets.add(name);
  sheet.showGridLines = false;
  const columns = headers.length;
  const lastRow = 8 + rows.length;
  const range = sheet.getRangeByIndexes(0, 0, Math.max(lastRow, 8), columns);
  range.format.font = { name: 'Arial', size: 11, color: palette.ink };
  range.format.verticalAlignment = 'top';
  range.format.wrapText = true;
  sheet.getRange('A2').values = [[title]];
  sheet.getRange('A2').format.font = { name: 'Arial', size: 15, bold: true };
  sheet.getRange('A4').values = [['填写黄色区域']];
  sheet.getRange('C4').values = [[instructions]];
  sheet.getRange('A5').values = [['续行属于同一评审组']];
  sheet.getRange('C5').values = [['长文本完整拆成续行；同组一起判断，可只在第一行填判定。引用关联不证明含义保留。']];
  sheet.getRangeByIndexes(7, 0, 1, columns).values = [headers];
  const header = sheet.getRangeByIndexes(7, 0, 1, columns);
  header.format = { fill: palette.header, font: { name: 'Arial', size: 11, color: '#FFFFFF', bold: true }, wrapText: true, verticalAlignment: 'center', horizontalAlignment: 'center', rowHeight: 34 };
  if (rows.length) {
    sheet.getRangeByIndexes(8, 0, rows.length, columns).values = rows.map(row => row.map(text));
    sheet.tables.add(`A8:${colName(columns - 1)}${lastRow}`, true, 'ReviewTable' + (++tableSequence)).showFilterButton = true;
    if (review) {
      const edits = sheet.getRange(`E9:I${lastRow}`);
      edits.format.fill = palette.input;
      sheet.getRange(`E9:E${lastRow}`).dataValidation = { rule: { type: 'list', values: outcomes } };
      sheet.getRange(`F9:F${lastRow}`).dataValidation = { rule: { type: 'list', values: problems } };
      sheet.getRange(`E9:E${lastRow}`).conditionalFormats.add('containsText', { text: '误提', format: { fill: '#FDE8E7', font: { color: '#9F2727' } } });
      sheet.getRange(`E9:E${lastRow}`).conditionalFormats.add('containsText', { text: '漏提', format: { fill: '#FDE8E7', font: { color: '#9F2727' } } });
    }
    for (let index = 0; index < rows.length; index++) {
      let lines = 2;
      for (let col = 0; col < columns; col++) {
        const value = String(rows[index][col] ?? '');
        const width = Math.max(8, widths[col] - 2);
        const lineCount = value.split('\n').reduce((sum, line) => sum + Math.max(1, Math.ceil([...line].length / width)), 0);
        lines = Math.max(lines, lineCount);
      }
      sheet.getRangeByIndexes(8 + index, 0, 1, columns).format.rowHeight = Math.max(36, Math.min(395, lines * 16 + 10));
    }
  }
  for (let col = 0; col < columns; col++) sheet.getRangeByIndexes(0, col, lastRow, 1).format.columnWidth = widths[col];
  sheet.getRange('A4:A5').format.font = { name: 'Arial', size: 11, bold: true };
  sheet.getRange('A4:C5').format.rowHeight = 42;
  sheet.freezePanes.freezeRows(8);
  sheet.freezePanes.freezeColumns(2);
  metrics.sheets[name] = { rows: rows.length, columns, firstDataRow: 9 };
  return sheet;
}

function colName(index) {
  let result = '';
  do { result = String.fromCharCode(65 + index % 26) + result; index = Math.floor(index / 26) - 1; } while (index >= 0);
  return result;
}

const commonHeaders = ['评审组编号', '运行与候选版本', '英文原文', '实际提取结果', '你的判定', '问题类型', '理由及修改建议', '评审人', '评审日期', '对应实体编号', '关联说明'];
const widths = [17, 28, 60, 72, 18, 23, 43, 17, 16, 35, 27];
const sources = [], facts = [], components = [], sections = [], attempts = [];
let sequence = 0;

function reviewRows(target, group, version, original, actual, ids, basis) {
  const left = chunks(original), right = chunks(actual), idParts = chunks(ids), basisParts = chunks(basis);
  const count = Math.max(left.length, right.length, idParts.length, basisParts.length);
  for (let i = 0; i < count; i++) {
    target.push([group + (count > 1 ? ` (${i + 1}/${count})` : ''), version, left[i] ?? '', right[i] ?? '', null, null, null, null, null, idParts[i] ?? '', basisParts[i] ?? '']);
  }
  metrics.continuations += count - 1;
}

for (const run of data.runs) {
  for (const stage of run.stages) {
    const version = `${run.cohort}\n${run.run_id}\n${stage.label}`;
    for (const row of stage.view.source_rows) {
      sequence++;
      const linked = row.link_state === 'declared_link';
      const actual = row.module_output || (row.fact_ids.length ? '本段只有结构事实引用。请在“六模块事实”核对列出的事实。' : '六模块概述没有引用本段。请判断它是否需要提取，并检查完整候选。');
      reviewRows(sources, 'S' + String(sequence).padStart(5, '0'), version + '\n' + row.segment_id,
        row.source_text, actual, [...row.fact_ids, ...row.component_ids].join('\n'),
        linked ? '存在模型声明的引用；仍需检查条件、强度和范围。' : '未发现声明的引用；尚不能直接判为漏提。');
    }
    for (const row of stage.view.fact_rows) {
      const raw = JSON.parse(row.raw_json);
      const fields = raw && typeof raw === 'object' ? json(raw.fields ?? raw) : json(raw);
      const actual = `模块：${row.module}\n事实类型：${row.kind}\n字段：${fields}\n\n候选对象表的名称说明：\n${row.object_refs.join('\n') || '无可展开的已声明对象引用'}\n\n完整事实：${json(raw)}`;
      reviewRows(facts, 'F' + String(facts.length + 1).padStart(5, '0'), version,
        row.source_text, actual, row.fact_id + '\n' + row.path,
        '候选引用：' + (row.citation_ids.join(', ') || '无') + (row.invalid_citation_ids.length ? '\n无效引用：' + row.invalid_citation_ids.join(', ') : ''));
    }
    for (const row of stage.view.component_rows) {
      reviewRows(components, 'C' + String(components.length + 1).padStart(5, '0'), version,
        row.source_text, `内容类型：${row.entity_kind}\n实际字段位置：${row.path}\n${json(JSON.parse(row.raw_json))}`, row.entity_id,
        '候选引用：' + (row.citation_ids.join(', ') || '无') + (row.invalid_citation_ids.length ? '\n无效引用：' + row.invalid_citation_ids.join(', ') : ''));
    }
    for (const row of stage.view.section_rows) {
      reviewRows(sections, 'M' + String(sections.length + 1).padStart(5, '0'), version + '\n' + row.module,
        row.source_text, row.text, row.path,
        '本模块声明的引用：' + (row.citation_ids.join(', ') || '无'));
    }
  }
  for (const attempt of run.attempts) {
    attempts.push([run.cohort, run.run_id, run.case_id, run.mode, attempt.round_index,
      attempt.role === 'first_pass' ? '模型首次输出' : '自动局部修正', attempt.decision ?? '无补丁决策',
      attempt.schema_passed === null || attempt.schema_passed === undefined ? '未记录' : attempt.schema_passed ? '通过' : '未通过',
      attempt.structural_conflicts ?? '未记录', attempt.draft_created ? '已形成未审核草稿' : '未形成草稿',
      attempt.candidate_sha256, run.source_sha256, attempt.attempt_sha256, run.finished_at,
      run.note || String(run.diagnostic ?? ''), attempt.attempt_file]);
  }
}

const intro = wb.worksheets.add('开始评审');
intro.showGridLines = false;
intro.getRange('A1:F25').format.font = { name: 'Arial', size: 11, color: palette.ink };
intro.getRange('A2').values = [['六模块解译实际结果评审']];
intro.getRange('A2').format.font = { name: 'Arial', size: 15, bold: true };
intro.getRange('A2:B2').format.rowHeight = 30;
intro.getRange('A4:B6').values = [['评审人', null], ['评审日期', null], ['评审副本编号', null]];
intro.getRange('B4:B6').format.fill = palette.input;
intro.getRange('A8:B12').values = [['包含内容', '数量'], ['协议', data.counts.protocols], ['冻结输入', data.counts.cases], ['真实运行', data.counts.runs], ['不同候选版本', data.counts.candidate_versions]];
intro.getRange('A8:B8').format = { fill: palette.header, font: { name: 'Arial', size: 11, bold: true, color: '#FFFFFF' } };
intro.getRange('A14:B22').values = [
  ['从哪里开始', '先筛选“近期试点”的 recent-scram_01-off，再选自动修正第1轮候选。'],
  ['逐句对照', '比较英文原文与模型六模块概述，检查漏提、条件、顺序、强度和范围。'],
  ['六模块事实', '核对实际结构字段与对象引用。概述正确不代表这些字段正确。'],
  ['对象与关系', '核对对象类型、状态、信任以及关系；检查原文不支持的新增内容。'],
  ['六模块全文', '通读每个模块的完整原始概述，补查引用没有关联到的内容。'],
  ['运行与修正', '区分首次输出、自动修正及失败。历史基线不代表当前版本的总体准确率。'],
  ['怎样填写', '在黄色栏选择判定并写理由。续行属于同一评审组，可只在组首行填写。'],
  ['保留记录', '另存为带评审人姓名的副本。结构通过与来源引用吻合均不等于语义正确。'],
  ['本次范围', '八个协议32次历史运行，加近期SCRAM与Device六组运行。NTS/Noise尚无系统输出，不在本表。'],
];
intro.getRange('A1:A25').format.columnWidth = 25;
intro.getRange('B1:B25').format.columnWidth = 98;
intro.getRange('A14:B22').format.wrapText = true;
intro.getRange('A14:B22').format.rowHeight = 48;
intro.getRange('A4:B12').format.rowHeight = 25;
intro.getRange('A1:F25').format.verticalAlignment = 'center';
intro.tabColor = palette.header;

makeSheet('逐句对照', '英文原文与六模块实际提取', commonHeaders, widths, sources,
  { review: true, instructions: '按声明的引用呈现概述；一段概述可能引用多段原文。判定请考虑相邻上下文。' });
makeSheet('六模块事实', '结构事实与原文核对', commonHeaders, widths, facts,
  { review: true, instructions: '字段和值来自实际候选；对象名称来自同一候选对象表。无引用事实也保留。' });
makeSheet('对象与关系', '对象、陈述、关系和逻辑组核对', commonHeaders, widths, components,
  { review: true, instructions: '核对原文是否支持声明和连接关系；错误字段位置按实际返回位置展示。' });
makeSheet('六模块全文', '六个模块的完整原始概述', commonHeaders, widths, sections,
  { review: true, instructions: '本模块全部引用与概述完整呈现，便于核对未在逐句关联中发现的内容。' });
makeSheet('运行与修正', '真实运行与候选版本记录',
  ['批次', '运行编号', '输入案例', '运行模式', '轮次', '输出来源', '修正决策', '格式合同检查', '结构冲突数', '草稿状态', '候选哈希', '原文哈希', '轮次记录哈希', '运行结束时间', '诊断或说明', '原始记录位置'],
  [23, 35, 16, 15, 10, 20, 22, 17, 14, 22, 65, 65, 65, 27, 85, 85], attempts,
  { instructions: '每一轮单独记录。未改变候选的修正响应也保留；未生成新版本不计修正成功。' });

wb.recalculate();
const errorScan = await wb.inspect({ kind: 'match', searchTerm: '#REF!|#DIV/0!|#VALUE!|#NAME\\?|#NUM!|#SPILL!|#CALC!', options: { useRegex: true, maxResults: 30 }, maxChars: 3000 });
await fs.writeFile(path.join(dir, 'formula-error-scan.jsonl'), errorScan.ndjson);
const inspection = await wb.inspect({ kind: 'table', range: '逐句对照!A8:K11', include: 'values,formulas', tableMaxRows: 4, tableMaxCols: 11, tableMaxCellChars: 90, maxChars: 3000 });
await fs.writeFile(path.join(dir, 'sample-inspection.jsonl'), inspection.ndjson);
for (const name of ['开始评审', '逐句对照', '六模块事实', '对象与关系', '六模块全文', '运行与修正']) {
  const preview = await wb.render({ sheetName: name, range: name === '开始评审' ? 'A1:B22' : 'A8:F10', scale: 1, format: 'png' });
  await fs.writeFile(path.join(dir, 'preview-' + name + '.png'), new Uint8Array(await preview.arrayBuffer()));
}
const output = await SpreadsheetFile.exportXlsx(wb);
await output.save(outputPath);
await fs.writeFile(path.join(dir, 'workbook-layout.json'), JSON.stringify(metrics, null, 2));
console.log(JSON.stringify({ workbook: outputPath, sheets: metrics.sheets, continuations: metrics.continuations, humanJudgmentsAdded: 0 }));

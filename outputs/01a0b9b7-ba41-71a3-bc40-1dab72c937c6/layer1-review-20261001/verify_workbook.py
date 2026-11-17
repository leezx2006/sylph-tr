"""Check the exported review workbook against immutable source records."""
import hashlib
import json
from pathlib import Path
import re
import sys
import xml.etree.ElementTree as ET
import zipfile

ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(ROOT / 'src'))
from sylph_tr.hashing import canonical_sha256

HERE = Path(__file__).resolve().parent
NS = {'m': 'http://schemas.openxmlformats.org/spreadsheetml/2006/main'}


def main():
    evidence = json.loads((HERE / 'review-material.json').read_text(encoding='utf-8'))
    assert evidence['material_sha256'] == canonical_sha256({k: v for k, v in evidence.items() if k != 'material_sha256'})
    for name, digest in evidence['input_file_sha256'].items():
        assert hashlib.sha256((ROOT / name).read_bytes()).hexdigest() == digest, name
    path = HERE / '六模块解译实际结果评审.xlsx'
    with zipfile.ZipFile(path) as archive:
        strings = []
        if 'xl/sharedStrings.xml' in archive.namelist():
            strings = [''.join(item.itertext()) for item in ET.fromstring(archive.read('xl/sharedStrings.xml'))]
        sheets = []
        for index in range(1, 7):
            tree = ET.fromstring(archive.read(f'xl/worksheets/sheet{index}.xml'))
            rows = {}
            for row in tree.findall('.//m:sheetData/m:row', NS):
                cells = {}
                for cell in row.findall('m:c', NS):
                    column = re.match(r'[A-Z]+', cell.attrib['r']).group()
                    kind = cell.attrib.get('t')
                    value = cell.find('m:v', NS)
                    value = value.text if value is not None else ''
                    if kind == 's':
                        value = strings[int(value)]
                    elif kind == 'inlineStr':
                        node = cell.find('m:is', NS)
                        value = ''.join(node.itertext()) if node is not None else ''
                    assert kind != 'e', (index, cell.attrib['r'], value)
                    cells[column] = value or ''
                rows[int(row.attrib['r'])] = cells
            sheets.append((tree, rows))
        for _, rows in sheets[1:5]:
            for number, cells in rows.items():
                if number >= 9:
                    assert all(cells.get(col, '') == '' for col in ('E', 'F', 'G', 'H', 'I')), (number, cells)
        def groups(sheet_index):
            grouped = {}
            for number, cells in sheets[sheet_index][1].items():
                if number < 9:
                    continue
                group = cells['A'].split(' ', 1)[0]
                entry = grouped.setdefault(group, {'source': '', 'output': '', 'ids': ''})
                entry['source'] += cells.get('C', '')
                entry['output'] += cells.get('D', '')
                entry['ids'] += cells.get('J', '')
            return grouped
        grouped = groups(1)
        expected = [row for run in evidence['runs'] for stage in run['stages'] for row in stage['view']['source_rows']]
        assert len(grouped) == len(expected) == 1423
        for index, row in enumerate(expected, 1):
            cell = grouped[f'S{index:05}']
            # XML readers normalize CRLF in source text; compare that documented
            # presentation change only. Frozen source bytes were checked above.
            assert cell['source'] == row['source_text'].replace('\r\n', '\n'), (index, repr(cell['source']), repr(row['source_text']))
            if row['module_output']:
                assert cell['output'] == row['module_output'].replace('\r\n', '\n'), index
            assert cell['ids'] == '\n'.join(row['fact_ids'] + row['component_ids']), index
        all_stages = [stage for run in evidence['runs'] for stage in run['stages']]
        facts = [row for stage in all_stages for row in stage['view']['fact_rows']]
        components = [row for stage in all_stages for row in stage['view']['component_rows']]
        sections = [row for stage in all_stages for row in stage['view']['section_rows']]
        for sheet_index, expected_rows in ((2, facts), (3, components), (4, sections)):
            actual_rows = list(groups(sheet_index).values())
            assert len(actual_rows) == len(expected_rows)
            for actual, expected_row in zip(actual_rows, expected_rows):
                assert actual['source'] == expected_row['source_text'].replace('\r\n', '\n')
                if sheet_index == 4:
                    assert actual['output'] == expected_row['text'].replace('\r\n', '\n')
                    assert actual['ids'] == expected_row['path']
                else:
                    original = json.loads(expected_row['raw_json'])
                    compact = json.dumps(original, ensure_ascii=False, separators=(',', ':'))
                    # The entire stored fact/component, not a summary, survives
                    # the exported continuation rows.
                    assert compact in actual['output']
        for tree, _ in sheets[1:5]:
            validation = tree.findall('.//m:dataValidation', NS)
            assert len(validation) >= 2
            pane = tree.find('.//m:pane', NS)
            assert pane is not None and pane.attrib.get('ySplit') == '8' and pane.attrib.get('xSplit') == '2'
        assert evidence['counts']['runs'] == 38 and evidence['counts']['candidate_versions'] == 42
    report = {'status': 'verified', 'input_records_unchanged': True, 'source_groups_exact': 1423,
              'complete_fact_records': len(facts), 'complete_component_records': len(components),
              'complete_module_sections': len(sections),
              'presentation_transform': 'XML CRLF normalization only; original frozen bytes and hashes remain unchanged.',
              'human_judgments_added': 0, 'review_dropdowns_and_panes_preserved': True,
              'workbook_sha256': hashlib.sha256(path.read_bytes()).hexdigest()}
    (HERE / 'workbook-verification.json').write_text(json.dumps(report, indent=2) + '\n', encoding='utf-8')
    print(json.dumps(report))


if __name__ == '__main__':
    main()

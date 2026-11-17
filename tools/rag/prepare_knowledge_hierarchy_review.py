#!/usr/bin/env python3
"""Export source-pinned pending classification and blank independent review decisions."""
from __future__ import annotations

import argparse
import json
import sys

from knowledge_hierarchy_review_arguments import (
    add_development_arguments, json_text, load_development, publish_bundle,
)
from sylph_tr.rag.independent_review_packet import _fenced, render_source_review_markdown
from sylph_tr.rag.knowledge_hierarchy_review import (
    build_knowledge_hierarchy_review_packet, hierarchy_review_decisions_template,
)


def render_entry(row, passages, hierarchy=None):
    entry = row['proposed_entry']
    lines = [f"# {row['document_id']}", '', '状态：待真实独立分类审核。', '',
        f"- 主层：{entry['primary_layer']}", f"- 分类作者：见 review-packet.json 的 hierarchy.author_id",
        f"- 六模块：{', '.join(entry['module_ids'])}", f"- 分类理由：{entry['classification_reason']}",
        f"- 当前提案完整摘要：`{row['proposal_entry_sha256']}`",
        f"- 本次审核对象摘要：`{row['review_subject_sha256']}`", '',
        '## 当前分类提案', '', _fenced(json_text(entry)), '',
        '## 完整当前卡片', '', _fenced(json_text(row['card'])), '',
        '## 明确的预期审核对象', '',
        '以下对象用于绑定裁决。content_sha256 仅预计算现有卡片组装器将 interpretation_status '
        '改为 independently_reviewed 后的完整卡摘要；classification_authority 和关联 review_status '
        '是裁决接受后的预期值。本页没有完成内容审核、分类审核或人员身份认证。'
        '任何其他卡片字段、映射、层级或关联改变都需要新审阅包及新裁决。', '',
        _fenced(json_text(row['review_subject'])), '', '## 固定来源片段', '']
    for identity in entry['source_passage_ids']:
        source = passages[identity]
        lines.extend([f'### {identity}', '',
            f"来源：{source['source_url']}（{source['source_revision']}）；{source['locator']}",
            f"许可：{source['source_license']}；再分发：{source['source_redistribution']}",
            f"原文片段摘要：`{source['text_sha256']}`", '', _fenced(source['text']), ''])
    lines.extend(['## 裁决检查', '',
        '独立人员须判断层级是否准确、六模块字段是否对应宿主、全部关联是否必要且有出处、'
        '来源是否足以支撑分类，以及允许用途是否保持权限边界。'
        '请在 review-decisions-blank.json 的对应行填写五项判断、disposition、reviewer_id 与 review_notes。'
        '需要修改时应拒绝当前对象，再以新提案导出审阅包，不能直接改已固定的审核对象。', ''])
    if hierarchy is not None and hierarchy.get('layer1_structure_version'):
        lines[4:4] = [f"- 分类字段合同：`{hierarchy['schema_version']}` / `{hierarchy['layer1_structure_version']}`",
            '- 审核摘要同时覆盖上述字段合同和完整审核对象；旧版本裁决不可复用。']
    return '\n'.join(lines)


def render_readme(packet):
    count = packet['counts']
    field_contract = ''
    if packet['hierarchy'].get('layer1_structure_version'):
        field_contract = (f"\n本包采用 `{packet['hierarchy']['schema_version']}`，字段范围固定为 "
            f"`{packet['hierarchy']['layer1_structure_version']}`。逐卡审核摘要覆盖字段合同与审核对象，"
            '旧版本裁决不可复用。迁移不代表新字段已有来源支持；仍须逐项核对。\n')
    return f"""# Sylph-TR 分层分类独立审阅包

状态：**待真实独立审核**。{count['cards']} 张卡、{count['sources']} 个来源、{count['passages']} 个片段、{count['relations']} 条关联。
K1/K2/K3/K4 为 {count['layers']['K1']}/{count['layers']['K2']}/{count['layers']['K3']}/{count['layers']['K4']}。

K0 保存固定出处与证据；K1 为基础概念，K2 为协议机制，K3 为建模与六模块解译，K4 为验证与修复案例。
层级、六模块、审核状态和执行权限分别管理；一张卡可对应多个模块。
{field_contract}

## 审阅顺序与文件

1. 阅读 source-passages.md，并对照登记的原始来源校对条件、否定词、代码和出处。
2. 按 entries/review-0001.md 等逐卡阅读完整卡片、主层、module_field_refs、分类理由与全部关联。
3. 将 review-decisions-blank.json 复制为新的裁决文件，由真实独立人员填写。
4. 当前卡片主张与内容审核仍使用既有 independent-review-packet、card-review-decisions 和 reviewed_release_assembly 流程。
5. 内容审核得到不可变 release v2 后，用 assemble_reviewed_knowledge_hierarchy.py 校验本包及裁决、当前提案、来源、release 与撤回表，生成对应版本的分类文件。
6. 分类组装成功后仍须构建绑定该发布/分类/路由的正式索引，并完成独立 gold、真实模型/目标协议评测及宿主发布验收。

| 裁决字段 | 审核范围 |
|---|---|
| layer_fidelity | 主层与实际知识用途是否一致 |
| module_field_fidelity | 模块及字段映射是否属于现有六模块合同 |
| relation_fidelity | 所有关联是否正确、必要、有证据，且不能成为可执行依赖 |
| source_traceability | 分类与卡片是否可以回到准确的固定片段 |
| permission_boundary | allowed_uses、算子、来源限制是否保持现有权限 |

所有释放卡的五项必须 accepted，disposition 必须 accepted，reviewer_id 和 review_notes 必须真实完整。
reviewer_id 必须与 hierarchy.author_id 不同；不同字符串本身不证明人员身份。机器、另一模型和子代理不能代替真实独立人员。
unassessed 行的身份和理由保持空白；rejected 行至少一项为 rejected，并记录真实人员及原因。裁决绑定完整 review_subject_sha256。
允许内容发布排除卡片；若保留卡仍关联被排除卡，组装会拒绝，必须重新审阅修订后的关系，不能悄悄删除。

## 预期审核对象与版本变化

review-packet.json 同时保留当前 proposed_entry、完整待审 card 和明确的 review_subject。
review_subject 预计算现有内容组装器唯一的 interpretation_status 转换及分类接受后的状态字段，未生成审核记录。
最终 release 卡必须逐字段等于这一明确预期卡；正文、来源、前提、用途或任何其他字段变化都会使裁决失效。
实际 review_subject 完整摘要包含最终 content_sha256、层级、字段、用途、分类理由及全部关联状态。

## 摘要与权限

catalog/source-ledger/hierarchy 的命令参数为 canonical JSON SHA-256；release 为既有 release-body SHA-256。
packet/decisions/revocations 的命令参数为文件字节 SHA-256。manifest.json 保存所有输入的字节及 canonical 摘要，并固定逐文件摘要。
命令拒绝已存在的输出，重核对当前来源和输入后才提升整套新目录。失败时暂存副本可能保留，不能把它当正式审阅包。
本包不产生 card review、gold、模型或证明结果，不认证真实人员，不改正式运行配置，不赋予执行或证明权限。
"""


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    add_development_arguments(parser)
    args = parser.parse_args(argv)
    try:
        if args.output_dir.exists():
            raise ValueError('review output directory already exists')
        inputs = {}
        snapshot, hierarchy = load_development(args, inputs)
        def material():
            current, classification = load_development(args, {})
            return build_knowledge_hierarchy_review_packet(snapshot=current, hierarchy=classification,
                source_ledger=args.source_ledger, repository_root=args.repository_root,
                expected_hierarchy_sha256=args.expected_hierarchy_sha256,
                forbidden_source_ids=args.forbidden_source_id,
                revoked_hierarchy_sha256=args.revoked_hierarchy_sha256)
        packet = build_knowledge_hierarchy_review_packet(snapshot=snapshot, hierarchy=hierarchy,
            source_ledger=args.source_ledger, repository_root=args.repository_root,
            expected_hierarchy_sha256=args.expected_hierarchy_sha256,
            forbidden_source_ids=args.forbidden_source_id, revoked_hierarchy_sha256=args.revoked_hierarchy_sha256)
        blank = hierarchy_review_decisions_template(packet)
        files = {'review-packet.json': json_text(packet), 'review-decisions-blank.json': json_text(blank),
            'README.md': render_readme(packet), 'source-passages.md': render_source_review_markdown(packet)}
        passages = {row['passage_id']: row for row in packet['passages']}
        for number, row in enumerate(packet['entries'], 1):
            files[f'entries/review-{number:04d}.md'] = render_entry(row, passages, hierarchy)
        def revalidate():
            if material() != packet:
                raise ValueError('review packet changed before publication')
        digest = publish_bundle(args.output_dir, files, inputs, revalidate)
        print(json.dumps({'output_dir': str(args.output_dir), 'counts': packet['counts'],
            'manifest_sha256': digest, 'human_identity_authenticated': False, 'runtime_activated': False}, ensure_ascii=False))
        return 0
    except (OSError, ValueError, KeyError, TypeError, RuntimeError, UnicodeError) as exc:
        print(f'hierarchy review preparation rejected: {exc}', file=sys.stderr)
        return 2


if __name__ == '__main__':
    raise SystemExit(main())

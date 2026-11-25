"""Check public card provenance and prepare unassessed claim review sheets.

This command does not publish cards, modify the active retrieval release, or
decide that any source entails the card's modeling interpretation.
"""
import argparse
import json
from pathlib import Path

from sylph_tr.rag.source_ledger import verify_source_ledger, validate_card_source_bindings
from sylph_tr.rag.knowledge_claim_review import claim_review_template


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--cards',type=Path,required=True,help='JSON array of public cards')
    parser.add_argument('--ledger',type=Path,required=True)
    parser.add_argument('--root',type=Path,required=True,help='Root of pinned source files')
    parser.add_argument('--output',type=Path,required=True,help='New output directory')
    args=parser.parse_args()
    cards=json.loads(args.cards.read_text(encoding='utf-8-sig'))
    ledger=json.loads(args.ledger.read_text(encoding='utf-8-sig'))
    report={'source_files':verify_source_ledger(args.ledger,root=args.root),
        'card_bindings':validate_card_source_bindings(cards,ledger),
        'semantic_fidelity_passed':False,'release_activated':False}
    args.output.mkdir(parents=True,exist_ok=False)
    (args.output/'source-audit.json').write_text(json.dumps(report,ensure_ascii=False,indent=2),encoding='utf-8')
    (args.output/'claim-reviews.json').write_text(json.dumps([claim_review_template(c) for c in cards],
        ensure_ascii=False,indent=2),encoding='utf-8')
    print(json.dumps({'source_files_ok':report['source_files']['ok'],
        'card_bindings_ok':report['card_bindings']['ok'],'release_activated':False}))
    return 0 if report['source_files']['ok'] and report['card_bindings']['ok'] else 1


if __name__=='__main__':
    raise SystemExit(main())

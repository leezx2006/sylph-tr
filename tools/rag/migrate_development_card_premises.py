#!/usr/bin/env python3
"""Create fresh pending card/classification versions from a pinned source recipe."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import sys

ROOT=Path(__file__).resolve().parents[2]
sys.path.insert(0,str(ROOT/'src'))

from sylph_tr.rag.development_premise_migration import migrate_pending_card_premises
from sylph_tr.rag.knowledge_hierarchy import read_hierarchy_json


def digest(path):
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


def main(argv=None):
    parser=argparse.ArgumentParser(description=__doc__)
    for name in ('base-catalog','base-hierarchy','base-claim-proposals','source-ledger','recipe',
            'output-catalog','output-hierarchy','condition-inventory','machine-claim-proposals','report'):
        parser.add_argument('--'+name,type=Path,required=True)
    parser.add_argument('--expected-recipe-sha256',required=True)
    parser.add_argument('--repository-root',type=Path,default=ROOT)
    args=parser.parse_args(argv)
    try:
        outputs={'catalog':args.output_catalog.resolve(),'hierarchy':args.output_hierarchy.resolve(),
            'condition_inventory':args.condition_inventory.resolve(),
            'machine_claim_proposals':args.machine_claim_proposals.resolve(),'migration_report':args.report.resolve()}
        if len(set(outputs.values()))!=len(outputs):
            raise ValueError('migration output paths must be distinct')
        if any(path.exists() for path in outputs.values()):
            raise ValueError('migration output already exists; immutable evidence cannot be overwritten')
        paths={'catalog':args.base_catalog,'hierarchy':args.base_hierarchy,
            'base_claim_proposals':args.base_claim_proposals,'recipe':args.recipe}
        input_hashes={str(path.resolve()):digest(path) for path in (*paths.values(),args.source_ledger)}
        values={name:read_hierarchy_json(path) for name,path in paths.items()}
        result=migrate_pending_card_premises(**values,source_ledger_path=args.source_ledger,
            repository_root=args.repository_root,expected_recipe_sha256=args.expected_recipe_sha256)
        for name,expected in input_hashes.items():
            if digest(name)!=expected:
                raise ValueError('migration input changed before output publication')
        result['migration_report']['input_files_sha256']=input_hashes
        result['migration_report']['artifacts']={}
        for name,path in outputs.items():
            path.parent.mkdir(parents=True,exist_ok=True)
            payload=json.dumps(result[name],ensure_ascii=False,indent=2,allow_nan=False)+'\n'
            with path.open('x',encoding='utf-8',newline='\n') as stream:
                stream.write(payload)
                stream.flush()
                os.fsync(stream.fileno())
            if name!='migration_report':
                result['migration_report']['artifacts'][name]={'path':str(path),'sha256':digest(path)}
        report=result['migration_report']
        print(json.dumps({'report':str(args.report),'cards':report['card_count'],
            'typed_cards':report['typed_card_count'],'source_conditions':report['source_condition_count'],
            'catalog_sha256':report['catalog_sha256'],'hierarchy_sha256':report['hierarchy_sha256'],
            'formal_release_activated':False},ensure_ascii=False))
        return 0
    except (OSError,ValueError,TypeError,KeyError,UnicodeError) as exc:
        print('pending card premise migration rejected: '+str(exc),file=sys.stderr)
        return 2


if __name__=='__main__':
    raise SystemExit(main())

"""Offline labelled diagnostic controls. No model, proof or entailment score."""
from pathlib import Path
import argparse
import hashlib
import json
from sylph_tr.requirements.review_source_evidence import relation_evidence_review, EVIDENCE_POLICY_VERSION


def evaluate(corpus):
    results=[]
    for case in corpus['cases']:
        text=case['text']
        actual=relation_evidence_review(case['target'],case['row'],[dict(start=0,end=len(text),quote=text)],source_text=text)
        results.append(dict(id=case['id'],pair=case['pair'],expected=case['expected_status'],
            actual=actual['status'],matched=actual['status']==case['expected_status'],
            field_locations=actual['clarifications'],observed_missing_concepts=actual['observed_missing_concepts'],
            source_entailment_proved=actual['source_entailment_proved']))
    return dict(passed=all(r['matched'] for r in results),case_count=len(results),
        case_agreement=sum(r['matched'] for r in results),results=results,
        evidence_policy_version=EVIDENCE_POLICY_VERSION,model_calls=0,proof_calls=0,
        scope='hand-labelled finite diagnostic controls; not model extraction, generalisation or NL entailment accuracy')


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--corpus',type=Path,default=Path('examples/requirements-contract-v3/diagnostic-pairs.json'))
    parser.add_argument('--output',type=Path,required=True)
    args=parser.parse_args();raw=args.corpus.read_bytes();report=evaluate(json.loads(raw))
    report['input_sha256']=hashlib.sha256(raw).hexdigest()
    with args.output.open('x',encoding='utf-8')as f:json.dump(report,f,ensure_ascii=False,indent=2)
    print(json.dumps({k:v for k,v in report.items()if k!='results'}))
    return 0 if report['passed']else 1


if __name__=='__main__':raise SystemExit(main())

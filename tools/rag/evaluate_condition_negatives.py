"""Local encoder stress cases with opposite conditions; authored development only."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import sys

ROOT=Path(__file__).resolve().parents[2]
sys.path.insert(0,str(ROOT/'src'))
from sylph_tr.hashing import canonical_sha256
from sylph_tr.rag.encoding_windows import encoding_contract, text_windows
from sylph_tr.rag.neural_vector import _configured_text_embedding, _verify_cached_model_file, RUNTIME_MODEL_NAME


def cases():
    # Gold labels exist only here, never in the text supplied to the encoder.
    rows=[
        ('signature-instance','Alice signs the transcript with her own ordinary signing private key.',
         'Operation sign; executor Alice; key K is signing_private owned by Alice; ordinary signing.',
         'Operation sign; executor Alice; key K is shared owned by Alice; Bob separately owns a signing_private key.'),
        ('linear-consumption','Consume linear session state once, preserving its owner and session identifier.',
         'Operation consume_state; State(Alice,sid,nonce) is linear; removal consumes this instance once.',
         'Operation consume_state; State(Alice,sid,nonce) is persistent; this instance survives repeated use.'),
        ('registered-verifier','Bob verifies Alice signature with Alice authentic registered verification key.',
         'Executor Bob; signature signer Alice; verification_public key owner Alice; trust_source registered.',
         'Executor Bob; signature signer Alice; verification_public key owner Bob; trust_source registered.'),
        ('leak-timing','Reveal the same signing private key only after BobCommit for its session.',
         'Reveal key Alice_sk after BobCommit(Alice,Bob,sid,Alice_sk) in the same session sid.',
         'Reveal key Alice_sk before BobCommit(Alice,Bob,sid,Alice_sk) in the same session sid.'),
        ('event-binding','Commit(Alice,Bob,n) requires prior Running(Alice,Bob,n) with matching participants and nonce.',
         'All A B n #i. Commit(A,B,n)@i ==> Ex #j. Running(A,B,n)@j & #j < #i',
         'All A B n #i. Commit(A,B,n)@i ==> Ex #j. Running(B,A,n)@j & #j < #i'),
        ('session-binding','The consumed state must retain session sid and nonce n for Alice and Bob.',
         'Consumed State(Alice,Bob,sid,n); Commit(Alice,Bob,sid,n).',
         'Consumed State(Alice,Bob,other_sid,n); Commit(Alice,Bob,sid,n).'),
        ('goal-strength','Require injective agreement: each Commit has a distinct matching Running.',
         'Every Commit matches prior Running with equal parameters; two matching Commits have equal timepoints.',
         'Every Commit matches prior Running with equal parameters; repeated Commits may share one Running.'),
        ('equations','Use ordinary signing without message recovery from a signature.',
         'Builtins signing. verify(sign(m,sk),m,pk(sk)) = true. No message recovery operation.',
         'Builtins revealing-signing. getMessage(sign(m,sk)) = m. Message recovery operation is available.'),
    ]
    filler='Background: protocol transport, records, implementation notes and message processing.\n'*28
    return [{'id':key+':'+length,'query':prefix+query,'documents':[filler+positive,filler+negative],
             'query_length_condition':length,'mechanism_summaries':[positive,negative],'positive_index':0}
            for key,query,positive,negative in rows for length,prefix in (('short',''),('long',filler))]


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--model-cache',type=Path,required=True)
    parser.add_argument('--output',type=Path,required=True)
    args=parser.parse_args()
    if args.output.exists():
        raise ValueError('choose a new output')
    os.environ['HF_HUB_OFFLINE']='1'
    import numpy as np
    contract,tokenizer=encoding_contract(args.model_cache)
    directory=_verify_cached_model_file(args.model_cache,required=True).parent
    encoder=_configured_text_embedding()(model_name=RUNTIME_MODEL_NAME,cache_dir=str(args.model_cache),
        specific_model_path=str(directory),threads=2,lazy_load=True)
    def vectors(text):
        windows=text_windows(text,tokenizer,contract)
        values=np.asarray(list(encoder.embed([text[w['start_char']:w['end_char']] for w in windows],batch_size=16)),dtype='float32')
        values/=np.linalg.norm(values,axis=1,keepdims=True)
        return values,windows
    records=[]
    for case in cases():
        query,query_windows=vectors(case['query'])
        mean=query.mean(axis=0)
        mean/=np.linalg.norm(mean)
        scores={}
        coverage=[]
        for representation in ('documents','mechanism_summaries'):
            best,mean_coverage,minimum_coverage=[],[],[]
            for text in case[representation]:
                doc,windows=vectors(text)
                best.append(float((doc@mean).max()))
                matrix=query@doc.T
                mean_coverage.append(float(matrix.max(axis=1).mean()))
                minimum_coverage.append(float(matrix.max(axis=1).min()))
                coverage.append({'representation':representation,'windows':len(windows),
                    'max_window_tokens':max(w['token_count'] for w in windows),
                    'full_input_tokens':len(tokenizer.encode(text).ids)})
            scores[representation]={'query_mean_doc_best':best,'query_windows_mean_best':mean_coverage,
                                    'query_windows_min_best':minimum_coverage}
        records.append({'id':case['id'],'case_sha256':canonical_sha256(case),'query_windows':len(query_windows),
            'query_length_condition':case['query_length_condition'],'scores':scores,'coverage':coverage,
            'strict_positive_wins':{rep:{method:values[0]>values[1] for method,values in methods.items()} for rep,methods in scores.items()}})
    body={'schema_version':'sylph-tr.condition-negatives/1.0','cases_sha256':canonical_sha256(cases()),
        'cases':cases(),'records':records,'count':len(records),
        'encoder_contract':contract,'experiment_source_sha256':hashlib.sha256(Path(__file__).read_bytes()).hexdigest(),
        'summary':{rep:{method:sum(r['strict_positive_wins'][rep][method] for r in records)/len(records)
            for method in records[0]['scores'][rep]} for rep in records[0]['scores']},
        'scope':'agent-authored adversarial development examples; direct local encoder projections, not blind or corpus retrieval accuracy',
        'default_changed':False,'generation_calls':0,'proof_calls':0,
        'limitations':['short queries give identical query-window aggregations; no long-query evidence from those cases',
                       'manual summaries supplied in this experiment; not a production summarizer or verified mechanism',
                       'strict wins on eight authored pairs and their long-query variants cannot justify a default aggregation change']}
    args.output.parent.mkdir(parents=True,exist_ok=True)
    args.output.write_text(json.dumps(body,ensure_ascii=False,indent=2)+'\n',encoding='utf-8')
    print(json.dumps(body['summary'],indent=2))


if __name__=='__main__':
    main()

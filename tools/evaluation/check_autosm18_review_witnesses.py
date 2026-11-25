"""Recheck concrete candidate fields cited by the AI review; no semantic proof."""
import json
from pathlib import Path

ROOT=Path(__file__).resolve().parents[2]
OUT=ROOT/'artifacts/autosm18-deepseek-review-20261020'
E=json.loads((OUT/'review-evidence.json').read_text(encoding='utf-8'))
checks=[]
def plans(cid):return sorted((e for e in E if e['case_id']==cid),key=lambda e:e['repeat'])
def check(name,cid,fn,repeats=(1,2,3)):
    selected=[e for e in plans(cid) if e['repeat'] in repeats]
    passed=all(fn(e['plan'],e) for e in selected)
    checks.append(dict(check=name,trials=[e['trial_id'] for e in selected],passed=passed,
                       authority='candidate-field observation, not source-entailment or execution proof'))
    assert passed,name

check('Example sends k without an encryption relation','example',lambda p,e:p['messages'][0]['fields']==['k'] and not p.get('encryptions'))
check('Example reply variants are empty, k, HashOfK','example',lambda p,e:p['messages'][1]['fields']=={1:[],2:['k'],3:['HashOfK']}[e['repeat']])
check('Toy DONE state lifecycle differs','toy',lambda p,e:all(s['lifecycle']==('linear' if e['repeat']==3 else 'persistent') for s in p['states']))
check('Toy repeat 2 ACK fields are empty','toy',lambda p,e:p['messages'][2]['fields']==[],(2,))
check('NSPK has no asymmetric encryption relation','nspk',lambda p,e:not p.get('encryptions'))
check('NSPK repeats 1 and 3 compare same references','nspk',lambda p,e:all(b['left_ref']==b['right_ref'] for b in p['behavior_constraints'] if b.get('kind')=='compare'),(1,3))
check('NSSK no execution groups and Kab is unresolved derived key','nssk',lambda p,e:not p['atomic_groups'] and any(k['key_id']=='Kab' and k['kind']=='derived' and k['derivation_ref'] is None for k in p['shared_keys']))
check('Denning-Sacco MAC declarations in repeats 1 and 3','denning_sacco',lambda p,e:len(p['authentications'])>0 and all(a['kind']=='mac' for a in p['authentications']),(1,3))
check('Denning-Sacco repeat 3 timestamp is fresh nonce','denning_sacco',lambda p,e:any(v['value_id']=='T' and v['kind']=='nonce' and v['source']=='fresh' for v in p['base_values']),(3,))
check('Yahalom B to S refers to A Kab transcript in repeats 1 and 2','yahalom',lambda p,e:any(t['transcript_id'] in p['messages'][1]['fields'] and t['components']==['A','Kab'] for t in p['transcripts']),(1,2))
check('Yahalom repeats 2 and 3 introduce MAC operations','yahalom',lambda p,e:any(o['kind']=='compute_mac' for g in p['atomic_groups'] for o in g['operations']),(2,3))
check('Otway-Rees all proposals flag receiver conflict','otway_rees',lambda p,e:any('Message 3' in i.get('question','') and 'S --> A' in i.get('question','') for i in e['proposal'].get('issues',[])))
check('Kao-Chow comparison counts are 1,0,0','kao_chow',lambda p,e:sum(b.get('kind')=='compare' for b in p['behavior_constraints'])=={1:1,2:0,3:0}[e['repeat']])
check('Sigfox repeat 1 signs plaintext mess transcript','sigfox',lambda p,e:any(t['transcript_id']=='mess' and t['components']==['pkA','na'] for t in p['transcripts']) and p['authentications'][0]['message_ref']=='mess' and not p.get('encryptions'),(1,))
check('LAK06 hash input refs are all null','lake',lambda p,e:len(p['hash_bindings'])==2 and all(h['input_ref'] is None for h in p['hash_bindings']))
check('Naxos repeats 1 and 2 transmit hash output directly','naxos',lambda p,e:p['messages'][0]['fields']==['h1_eskI_lkI'] and p['messages'][1]['fields']==['h1_eskR_lkR'],(1,2))
check('Naxos repeat 3 uses expression strings as IDs','naxos',lambda p,e:any('^h1(' in ref for m in p['messages'] for ref in m['fields']),(3,))
check('Woo-Lam auth strength differs across repeats','woo_lam',lambda p,e:p['security_intents'][0]['kind']==('noninjective_agreement' if e['repeat']==1 else 'injective_agreement'))
check('Stubblebine repeat 1 A produces a Kbs MAC despite owners B S','stubblebine',lambda p,e:any(a['authentication_id']=='AliceToBobTicketMac' and a['producer_role']=='A' and a['shared_key_id']=='Kbs' for a in p['authentications']) and any(k['key_id']=='Kbs' and k['owners']==['B','S'] for k in p['shared_keys']),(1,))
check('Stubblebine has seven messages and no states','stubblebine',lambda p,e:len(p['messages'])==7 and p['states']==[])
check('SPLICE server response declared signature','splice_as',lambda p,e:any(a['producer_role']=='S' and a['verifier_role']=='C' and a['kind']=='signature' for a in p['authentications']) and not p.get('encryptions'))
check('SPLICE repeats 1 and 2 id check uses same ref','splice_as',lambda p,e:any(b.get('kind')=='compare' and b['left_ref'].lower()=='id' and b['right_ref']==b['left_ref'] for b in p['behavior_constraints']),(1,2))
check('X509 signed transcript includes plaintext encData','x509_1',lambda p,e:any(t['transcript_id']=='SignedPayload' and t['components'][-1]=='encData' for t in p['transcripts']))
check('SSH repeat 2 hashes H into H','ssh',lambda p,e:any(h['input_ref']=='H' and h['output_ref']=='H' for h in p['hash_bindings']),(2,))
check('SSH only has one hash binding','ssh',lambda p,e:len(p['hash_bindings'])==1)
check('KEMTLS repeat 1 uses two DH declarations and exists trace goal','kemtls',lambda p,e:len(p['dh_exchanges'])==2 and p['security_intents'][0]['kind']=='exists_trace',(1,))
check('EDHOC all candidates only declare signatures','edhoc',lambda p,e:len(p['authentications'])==2 and all(a['kind']=='signature' for a in p['authentications']))
check('EDHOC repeats 1 and 3 hash input equals output','edhoc',lambda p,e:all(h['input_ref']==h['output_ref'] for h in p['hash_bindings']),(1,3))
for e in E:
    response=ROOT/e['response_path'];source=ROOT/e['source_path']
    import hashlib
    assert hashlib.sha256(response.read_bytes()).hexdigest()==e['response_sha256']
    assert hashlib.sha256(source.read_bytes()).hexdigest()==e['source_sha256']
(OUT/'witness-checks.json').write_text(json.dumps(dict(checks=checks,passed=len(checks),total=len(checks),
    all_54_original_source_and_response_hashes_unchanged=True),ensure_ascii=False,indent=2),encoding='utf-8')
print(json.dumps({'candidate_field_checks_passed':len(checks),'original_sources_and_responses_unchanged':True}))

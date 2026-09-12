"""Scoped 5G-AKA SN-name-binding model with two benchmark mutations."""
from __future__ import annotations
import hashlib, json, sys
from pathlib import Path
from typing import Any
ROOT=Path(__file__).resolve().parents[2]; sys.path.insert(0,str(ROOT/"src"))
from sylph_tr.verification.repair_patch import PATCH_SCHEMA,replay_exact_replacements,text_sha256  # noqa:E402
FID="5g-aka"; FAMILY=ROOT/"knowledge_base"/"verified_sketches-v2"/"families"/FID
CORRECT=r'''theory FiveG_AKA_SN_Binding_Scoped
begin
functions: mac/2 [private], kdf/1

restriction Equality:
  "All x y #i. Eq(x,y) @i ==> x = y"

rule Provision_Subscriber:
  [ Fr(~k), Fr(~sqn) ]
  --> [ UEState($UE, $HN, ~k, ~sqn), HNState($UE, $HN, ~k, ~sqn),
        !ServingRelation($HN, $SN) ]

rule Home_Network_Authentication_Vector:
  let autn = mac(<'5g-autn', UE, SN, ~rand, sqn>, k)
      anchor = kdf(<'kseaf', k, ~rand, SN>)
      response = mac(<'5g-res', UE, SN, ~rand>, k)
  in
  [ In(<UE, SN>), HNState(UE, HN, k, sqn), !ServingRelation(HN, SN), Fr(~rand) ]
  --[ RunningHN(HN, UE, SN, ~rand, sqn, anchor) ]->
  [ HNState(UE, HN, k, kdf(sqn)), SNVector(SN, UE, HN, ~rand, anchor, response),
    Out(<UE, SN, ~rand, sqn, autn>) ]

rule UE_Verify_And_Respond:
  let expected = mac(<'5g-autn', UE, SN, rand, sqn>, k)
      anchor = kdf(<'kseaf', k, rand, SN>)
      response = mac(<'5g-res', UE, SN, rand>, k)
  in
  [ UEState(UE, HN, k, sqn), In(<UE, SN, rand, sqn, autn>) ]
  --[ Eq(autn, expected), RunningUE(UE, HN, SN, rand, sqn, anchor), Secret(anchor) ]->
  [ UEState(UE, HN, k, kdf(sqn)), Out(<UE, SN, rand, response>) ]

rule Serving_Network_Accept:
  [ SNVector(SN, UE, HN, rand, anchor, expected),
    In(<UE, SN, rand, response>) ]
  --[ Eq(response, expected), CommitSN(SN, UE, HN, rand, anchor) ]-> [ ]

lemma executability:
  exists-trace "Ex SN UE HN rand key #i. CommitSN(SN, UE, HN, rand, key) @i"

lemma serving_network_binding:
  "All UE HN SN rand sqn key #i. RunningUE(UE,HN,SN,rand,sqn,key) @i
   ==> (Ex #j. RunningHN(HN,UE,SN,rand,sqn,key) @j & #j < #i)"

lemma injective_ue_freshness:
  "All UE HN SN rand sqn key #i. RunningUE(UE,HN,SN,rand,sqn,key) @i
   ==> (Ex #j. RunningHN(HN,UE,SN,rand,sqn,key) @j & #j < #i
        & (All #i2. RunningUE(UE,HN,SN,rand,sqn,key) @i2 ==> #i2 = #i))"

lemma anchor_key_secrecy:
  "All key #i. Secret(key) @i ==> not (Ex #j. K(key) @j)"
end
'''

def w(p:Path,v:Any)->None:
 p.parent.mkdir(parents=True,exist_ok=True); p.write_text(v if isinstance(v,str) else json.dumps(v,ensure_ascii=False,indent=2,sort_keys=True)+"\n",encoding="utf-8",newline="\n")
def variant(p:Path,m:str,v:str,mid:str|None)->None:
 w(p/"model.spthy",m); w(p/"protocol-ir.json",{"schema_version":"sylph-tr.protocol-semantic-contract/1.0","family_id":FID,"variant":v,"mutation_id":mid,"roles":["UE","serving-network","home-network"],"state_lifecycle":["subscriber-sequence-state","authentication-vector","UE-sequence-advance","serving-network-accept"],"cryptographic_abstraction":["symbolic MAC","serving-network-bound key derivation","linear sequence state"],"claim_boundary":"Scoped SN-name-binding abstraction derived from the published 5G-AKA formal-analysis fix; not a complete 3GPP model."})
def rep(mut:str,mid:str,path:list[Any],ops:list[dict])->tuple[dict,str,dict]:
 p={"schema_version":PATCH_SCHEMA,"patch_id":f"repair-{mid}","repairs_mutation_id":mid,"construction_source":"mutant/model.spthy","reference_correct_model_used_as_input":False,"mutant_model_sha256":text_sha256(mut),"repair_model_sha256":text_sha256(CORRECT),"typed_path":path,"operations":ops}; fixed,e=replay_exact_replacements(mut,p); return p,fixed,e
def main()->None:
 b1="  let autn = mac(<'5g-autn', UE, SN, ~rand, sqn>, k)"; a1="  let autn = mac(<'5g-autn', UE, ~rand, sqn>, k)"
 b2="  let expected = mac(<'5g-autn', UE, SN, rand, sqn>, k)"; a2="  let expected = mac(<'5g-autn', UE, rand, sqn>, k)"
 sn=CORRECT.replace(b1,a1).replace(b2,a2)
 p1,r1,e1=rep(sn,"autn-serving-network-unbound",["messages","AUTN","mac_payload","serving_network"],[{"operation":"replace_exact","before":a1,"after":b1,"expected_occurrences":1},{"operation":"replace_exact","before":a2,"after":b2,"expected_occurrences":1}])
 b4="  [ UEState(UE, HN, k, kdf(sqn)), Out(<UE, SN, rand, response>) ]"
 a4="  [ UEState(UE, HN, k, kdf(sqn)), ReplayCache(UE, HN, k, sqn, SN, rand, autn),\n    Out(<UE, SN, rand, response>) ]"
 marker="\nrule Serving_Network_Accept:"
 replay_rule=r'''
rule UE_Replay_Cached_Challenge:
  let expected = mac(<'5g-autn', UE, SN, rand, sqn>, k)
      anchor = kdf(<'kseaf', k, rand, SN>)
      response = mac(<'5g-res', UE, SN, rand>, k)
  in
  [ ReplayCache(UE, HN, k, sqn, SN, rand, autn),
    In(<UE, SN, rand, sqn, autn>) ]
  --[ Eq(autn, expected), RunningUE(UE, HN, SN, rand, sqn, anchor), Secret(anchor) ]->
  [ Out(<UE, SN, rand, response>) ]
'''
 replay=CORRECT.replace(b4,a4).replace(marker,replay_rule+marker)
 p2,r2,e2=rep(replay,"ue-sequence-state-reusable",["rules","UE_Verify_And_Respond","conclusions","ReplayCache"],[{"operation":"replace_exact","before":a4,"after":b4,"expected_occurrences":1},{"operation":"replace_exact","before":replay_rule+marker,"after":marker,"expected_occurrences":1}])
 variant(FAMILY/"correct",CORRECT,"correct",None); variant(FAMILY/"mutant",sn,"mutant","autn-serving-network-unbound"); variant(FAMILY/"repair",r1,"repair","autn-serving-network-unbound"); variant(FAMILY/"mutants"/"ue-sequence-state-reusable",replay,"mutant","ue-sequence-state-reusable"); variant(FAMILY/"repairs"/"ue-sequence-state-reusable",r2,"repair","ue-sequence-state-reusable")
 m1={"schema_version":"sylph-tr.typed-mutation/3.0","mutation_id":"autn-serving-network-unbound","classification":"literature_motivated_mutation","fault_class":"serving_network_identity_binding_missing","single_semantic_fault":True,"typed_path":p1["typed_path"],"target_lemmas":["serving_network_binding","injective_ue_freshness"],"expected_properties":{"executability":"verified","serving_network_binding":"falsified","injective_ue_freshness":"falsified","anchor_key_secrecy":"verified"}}
 m2={"schema_version":"sylph-tr.typed-mutation/3.0","mutation_id":"ue-sequence-state-reusable","classification":"injected_benchmark_fault","fault_class":"sequence_state_replay","single_semantic_fault":True,"typed_path":p2["typed_path"],"target_lemmas":["injective_ue_freshness"],"expected_properties":{"executability":"verified","serving_network_binding":"verified","injective_ue_freshness":"falsified","anchor_key_secrecy":"verified"}}
 for d,m,p,e in [(FAMILY/"mutant",m1,p1,e1),(FAMILY/"mutants"/"ue-sequence-state-reusable",m2,p2,e2)]: w(d/"mutation.json",m)
 for d,p,e in [(FAMILY/"repair",p1,e1),(FAMILY/"repairs"/"ue-sequence-state-reusable",p2,e2)]: w(d/"patch.json",p);w(d/"repair-replay-evidence.json",e)
 w(FAMILY/"mutation-suite.json",{"schema_version":"sylph-tr.mutation-suite/1.0","family_id":FID,"minimum_distinct_fault_classes":2,"mutations":[{"mutation_id":"autn-serving-network-unbound","mutant_path":"mutant","repair_path":"repair","fault_class":"serving_network_identity_binding_missing"},{"mutation_id":"ue-sequence-state-reusable","mutant_path":"mutants/ue-sequence-state-reusable","repair_path":"repairs/ue-sequence-state-reusable","fault_class":"sequence_state_replay"}]})
 w(FAMILY/"requirement-ast.json",{"schema_version":"sylph-tr.requirement-ast/3.0","family_id":FID,"requirements":[{"requirement_id":"5g-exec","kind":"message_flow","statement":"HN vector generation, UE verification, sequence update, and SN acceptance are executable.","sources":["ccs18-5g"]},{"requirement_id":"5g-snid","kind":"context_binding","statement":"AUTN and the anchor key bind the serving-network identity.","sources":["ccs18-5g-fix"]},{"requirement_id":"5g-fresh","kind":"freshness","statement":"A UE sequence state cannot accept the same authentication vector twice.","sources":["3gpp-ts-33.501","ccs18-5g"]},{"requirement_id":"5g-key","kind":"secrecy","statement":"The accepted symbolic anchor key remains secret in the uncompromised core.","sources":["ccs18-5g"]}]})
 w(FAMILY/"threat-model.json",{"schema_version":"sylph-tr.threat-model/3.0","family_id":FID,"network":"Dolev-Yao","compromise":["No subscriber long-term-key compromise in the certified core."],"public_values":["UE and serving-network identifiers","RAND","SQN","AUTN","response"],"excluded":["SUPI privacy","resynchronization","binding-channel variants","key compromise matrix","full 3GPP signaling","implementation side channels"]})
 w(FAMILY/"property-ast.json",{"schema_version":"sylph-tr.property-ast/3.0","family_id":FID,"compiler_mode":"link_to_explicit_reviewed_lemmas_no_formula_synthesis","properties":[{"property_id":"5g-exec","kind":"exists_trace","tamarin_lemma":"executability","expected_correct":"verified","expected_mutant":"verified","expected_repair":"verified"},{"property_id":"5g-snid-binding","kind":"authentication","tamarin_lemma":"serving_network_binding","target":True,"expected_correct":"verified","expected_mutant":"falsified","expected_repair":"verified"},{"property_id":"5g-injective-freshness","kind":"injective_authentication","tamarin_lemma":"injective_ue_freshness","expected_correct":"verified","expected_mutant":"falsified","expected_repair":"verified"},{"property_id":"5g-anchor-secrecy","kind":"secrecy","tamarin_lemma":"anchor_key_secrecy","expected_correct":"verified","expected_mutant":"verified","expected_repair":"verified"}]})
 w(FAMILY/"literature-mapping.json",{"family_id":FID,"normative_sources":[{"source_id":"3gpp-ts-33.501","title":"3GPP TS 33.501 Security architecture and procedures for 5G System","url":"https://www.3gpp.org/dynareport/33501.htm","exact_sections":["6.1.3"],"evidence_status":"primary_normative_source_identified_mapping_requires_independent_review"}],"formal_analysis_sources":[{"source_id":"ccs18-5g","title":"A Formal Analysis of 5G Authentication","url":"https://arxiv.org/abs/1806.10360","exact_sections":["5G-AKA model","SN-name binding fix"],"evidence_status":"published_formal_analysis_and_pinned_tamarin_artifact"}],"artifact_sources":[{"source_id":"tamarin-ccs18-5g","path":"examples/ccs18-5G/5G-AKA-nonBindingChannel/5G_AKA_fix.spthy","revision":"82780bbaf3328a45f624ddb41e51bf75425f851c","license":"GPL-3.0-or-later","usage":"semantic reference only; no model code copied"}],"claim_mapping":[{"requirement_id":"5g-snid","events":["RunningHN","RunningUE"],"property_id":"5g-snid-binding","tamarin_lemma":"serving_network_binding"},{"requirement_id":"5g-fresh","ir_facts":["UEState"],"property_id":"5g-injective-freshness","tamarin_lemma":"injective_ue_freshness"},{"requirement_id":"5g-key","events":["Secret"],"property_id":"5g-anchor-secrecy","tamarin_lemma":"anchor_key_secrecy"}],"modeling_abstractions":["three-role core","MAC and KDF as perfect constructors","linear SQN abstraction","secure HN-to-SN vector fact"],"unsupported_claims":["complete TS 33.501 fidelity","SUPI privacy","all compromise assumptions","computational or implementation security"],"independent_expert_review":False})
 w(FAMILY/"provenance.json",{"family_id":FID,"model_origin":"project-authored scoped abstraction informed by CCS 2018 5G-AKA models","upstream_model_reused":False,"materializer_path":"tools/generation/materialize_5g_aka_v3.py","materializer_sha256":hashlib.sha256(Path(__file__).read_bytes()).hexdigest(),"claim_boundary":"Proofs bind this scoped model only; no equivalence to the full upstream or 3GPP model is claimed."}); w(FAMILY/"UPSTREAM_LICENSE.txt","No upstream model code is copied. The pinned GPL Tamarin model is used as a semantic reference.\n")
 print(json.dumps({"family_id":FID,"repair_replay_passed":r1==CORRECT and r2==CORRECT},sort_keys=True))
if __name__=="__main__":main()

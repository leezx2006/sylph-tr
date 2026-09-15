"""Materialize a scoped WPA3-SAE confirmation model and two typed mutations."""
from __future__ import annotations
import hashlib, json, sys
from pathlib import Path
from typing import Any
ROOT=Path(__file__).resolve().parents[2]; sys.path.insert(0,str(ROOT/"src"))
from sylph_tr.verification.repair_patch import PATCH_SCHEMA,replay_exact_replacements,text_sha256  # noqa:E402
FID="wpa3-sae"; FAMILY=ROOT/"knowledge_base"/"verified_sketches-v2"/"families"/FID
CORRECT=r'''theory WPA3_SAE_Confirm_Scoped
begin
builtins: diffie-hellman
functions: mac/2 [private], kdf/1

restriction Equality:
  "All x y #i. Eq(x,y) @i ==> x = y"

rule Register_Peers:
  [ Fr(~password) ] --> [ !Password($A, $B, ~password) ]

rule Initiator_Commit:
  [ !Password(A, B, password), Fr(~xi) ]
  --[ StartI(A, B, 'g'^~xi) ]->
  [ IState(A, B, password, ~xi, 'g'^~xi), Out(<A, B, 'g'^~xi>) ]

rule Responder_Commit_And_Confirm:
  let gy = 'g'^~yr
      transcript = <A, B, gx, gy>
      key = kdf(<'sae-key', password, gx^~yr, transcript>)
      confirm = mac(<'sae-confirm-r', transcript>, key)
  in
  [ !Password(A, B, password), In(<A, B, gx>), Fr(~yr) ]
  --[ RunningR(B, A, transcript, key), Secret(key) ]->
  [ RState(B, A, transcript, key), Out(<B, A, gy, confirm>) ]

rule Initiator_Verify_And_Confirm:
  let transcript = <A, B, gx, gy>
      key = kdf(<'sae-key', password, gy^xi, transcript>)
      expected = mac(<'sae-confirm-r', transcript>, key)
      confirmI = mac(<'sae-confirm-i', transcript>, key)
  in
  [ IState(A, B, password, xi, gx), In(<B, A, gy, confirm>) ]
  --[ Eq(confirm, expected), CommitI(A, B, transcript, key), Secret(key) ]->
  [ Out(<A, B, confirmI>) ]

rule Responder_Verify:
  [ RState(B, A, transcript, key), In(<A, B, confirmI>) ]
  --[ Eq(confirmI, mac(<'sae-confirm-i', transcript>, key)),
      CommitR(B, A, transcript, key) ]-> [ ]

lemma executability:
  exists-trace "Ex A B transcript key #i. CommitR(B,A,transcript,key) @i"

lemma initiator_agreement:
  "All A B transcript key #i. CommitI(A,B,transcript,key) @i
   ==> (Ex #j. RunningR(B,A,transcript,key) @j & #j < #i)"

lemma responder_agreement:
  "All A B transcript key #i. CommitR(B,A,transcript,key) @i
   ==> (Ex #j. CommitI(A,B,transcript,key) @j & #j < #i)"

lemma sae_key_secrecy:
  "All key #i. Secret(key) @i ==> not (Ex #j. K(key) @j)"
end
'''
def w(p:Path,v:Any)->None:
 p.parent.mkdir(parents=True,exist_ok=True);p.write_text(v if isinstance(v,str) else json.dumps(v,ensure_ascii=False,indent=2,sort_keys=True)+"\n",encoding="utf-8",newline="\n")
def variant(p:Path,m:str,v:str,mid:str|None)->None:
 w(p/"model.spthy",m);w(p/"protocol-ir.json",{"schema_version":"sylph-tr.protocol-semantic-contract/1.0","family_id":FID,"variant":v,"mutation_id":mid,"roles":["SAE initiator","SAE responder"],"state_lifecycle":["password provisioning","initiator commit state","responder confirm state","mutual confirmation"],"cryptographic_abstraction":["symbolic DH","password-bound KDF","private symbolic MAC"],"claim_boundary":"Scoped SAE commit/confirm core; excludes hunting-and-pecking, anti-clogging, 802.11 framing, Dragonfly side channels, and implementation security."})
def rep(mut:str,mid:str,path:list[Any],ops:list[dict])->tuple[dict,str,dict]:
 p={"schema_version":PATCH_SCHEMA,"patch_id":f"repair-{mid}","repairs_mutation_id":mid,"construction_source":"mutant/model.spthy","reference_correct_model_used_as_input":False,"mutant_model_sha256":text_sha256(mut),"repair_model_sha256":text_sha256(CORRECT),"typed_path":path,"operations":ops};fixed,e=replay_exact_replacements(mut,p);return p,fixed,e
def main()->None:
 b1="  --[ Eq(confirm, expected), CommitI(A, B, transcript, key), Secret(key) ]->";a1="  --[ Eq(confirm, confirm), CommitI(A, B, transcript, key), Secret(key) ]->"
 bypass=CORRECT.replace(b1,a1);p1,r1,e1=rep(bypass,"initiator-confirm-bypass",["rules","Initiator_Verify_And_Confirm","guards","Eq"],[{"operation":"replace_exact","before":a1,"after":b1,"expected_occurrences":1}])
 b2="  [ RState(B, A, transcript, key), Out(<B, A, gy, confirm>) ]";a2="  [ RState(B, A, transcript, key), Out(<B, A, gy, confirm>), Out(key) ]"
 leak=CORRECT.replace(b2,a2);p2,r2,e2=rep(leak,"sae-session-key-leak",["rules","Responder_Commit_And_Confirm","conclusions","Out","key"],[{"operation":"replace_exact","before":a2,"after":b2,"expected_occurrences":1}])
 variant(FAMILY/"correct",CORRECT,"correct",None);variant(FAMILY/"mutant",bypass,"mutant","initiator-confirm-bypass");variant(FAMILY/"repair",r1,"repair","initiator-confirm-bypass");variant(FAMILY/"mutants"/"sae-session-key-leak",leak,"mutant","sae-session-key-leak");variant(FAMILY/"repairs"/"sae-session-key-leak",r2,"repair","sae-session-key-leak")
 m1={"schema_version":"sylph-tr.typed-mutation/3.0","mutation_id":"initiator-confirm-bypass","classification":"injected_benchmark_fault","fault_class":"key_confirmation_bypass","single_semantic_fault":True,"typed_path":p1["typed_path"],"target_lemmas":["initiator_agreement"],"expected_properties":{"executability":"verified","initiator_agreement":"falsified","responder_agreement":"verified","sae_key_secrecy":"verified"}}
 m2={"schema_version":"sylph-tr.typed-mutation/3.0","mutation_id":"sae-session-key-leak","classification":"injected_benchmark_fault","fault_class":"session_key_disclosure","single_semantic_fault":True,"typed_path":p2["typed_path"],"target_lemmas":["sae_key_secrecy"],"expected_properties":{"executability":"verified","initiator_agreement":"verified","responder_agreement":"verified","sae_key_secrecy":"falsified"}}
 for d,m,p,e in [(FAMILY/"mutant",m1,p1,e1),(FAMILY/"mutants"/"sae-session-key-leak",m2,p2,e2)]:w(d/"mutation.json",m)
 for d,p,e in [(FAMILY/"repair",p1,e1),(FAMILY/"repairs"/"sae-session-key-leak",p2,e2)]:w(d/"patch.json",p);w(d/"repair-replay-evidence.json",e)
 w(FAMILY/"mutation-suite.json",{"schema_version":"sylph-tr.mutation-suite/1.0","family_id":FID,"minimum_distinct_fault_classes":2,"mutations":[{"mutation_id":"initiator-confirm-bypass","mutant_path":"mutant","repair_path":"repair","fault_class":"key_confirmation_bypass"},{"mutation_id":"sae-session-key-leak","mutant_path":"mutants/sae-session-key-leak","repair_path":"repairs/sae-session-key-leak","fault_class":"session_key_disclosure"}]})
 w(FAMILY/"requirement-ast.json",{"schema_version":"sylph-tr.requirement-ast/3.0","family_id":FID,"requirements":[{"requirement_id":"sae-exec","kind":"message_flow","statement":"Commit exchange and bidirectional key confirmation are executable.","sources":["ieee-802.11-sae"]},{"requirement_id":"sae-auth-i","kind":"authentication","statement":"An initiator confirmation is preceded by a matching responder run.","sources":["ieee-802.11-sae"]},{"requirement_id":"sae-auth-r","kind":"authentication","statement":"A responder acceptance is preceded by the matching initiator confirmation.","sources":["ieee-802.11-sae"]},{"requirement_id":"sae-key","kind":"secrecy","statement":"The derived SAE key is secret absent password or endpoint compromise.","sources":["ieee-802.11-sae","dragonblood"]}]})
 w(FAMILY/"threat-model.json",{"schema_version":"sylph-tr.threat-model/3.0","family_id":FID,"network":"Dolev-Yao","compromise":["No password or endpoint compromise in certified core."],"public_values":["identities","DH public values","confirm values"],"excluded":["offline dictionary resistance quantification","side channels","group validation","anti-clogging","implementation behavior"]})
 w(FAMILY/"property-ast.json",{"schema_version":"sylph-tr.property-ast/3.0","family_id":FID,"compiler_mode":"link_to_explicit_reviewed_lemmas_no_formula_synthesis","properties":[{"property_id":"sae-exec","kind":"exists_trace","tamarin_lemma":"executability","expected_correct":"verified","expected_mutant":"verified","expected_repair":"verified"},{"property_id":"sae-initiator-agreement","kind":"authentication","tamarin_lemma":"initiator_agreement","target":True,"expected_correct":"verified","expected_mutant":"falsified","expected_repair":"verified"},{"property_id":"sae-responder-agreement","kind":"authentication","tamarin_lemma":"responder_agreement","expected_correct":"verified","expected_mutant":"verified","expected_repair":"verified"},{"property_id":"sae-key-secrecy","kind":"secrecy","tamarin_lemma":"sae_key_secrecy","expected_correct":"verified","expected_mutant":"verified","expected_repair":"verified"}]})
 w(FAMILY/"family.json",{"schema_version":"sylph-tr.verified-sketch-family/3.0","family_id":FID,"title":"WPA3-SAE confirmation core (scoped)","display_name":"WPA3-SAE confirmation core (scoped)","category":"wireless-device","status":"candidate","protocol_class":"password_authenticated_key_exchange","structure_tags":["two-party","password","diffie-hellman","mutual-key-confirmation"],"structure_vector":{"role_and_trust_topology":"two peers sharing a provisioned low-entropy secret","message_flow_graph":"commit exchange followed by bidirectional key confirmation","cryptography_and_equational_theory":["Diffie-Hellman","password-bound KDF","MAC"],"state_lifecycle":"linear initiator and responder confirmation states","compromise_model":"active network attacker without password or endpoint compromise","security_property_vector":["mutual agreement","session-key secrecy"]},"certification_pipeline":"verified-sketches-v3"})
 w(FAMILY/"literature-mapping.json",{"schema_version":"sylph-tr.literature-mapping/3.0","family_id":FID,"sources":[{"id":"ieee-802.11-sae","title":"IEEE Std 802.11 SAE authentication","url":"https://standards.ieee.org/ieee/802.11/7028/","kind":"standard","license_note":"Bibliographic reference only; no standard text redistributed."},{"id":"dragonblood","title":"Dragonblood: Analyzing the Dragonfly Handshake of WPA3 and EAP-pwd","url":"https://wpa3.mathyvanhoef.com/","kind":"published-analysis","license_note":"Bibliographic reference and modeling motivation only."}],"claim_mappings":[{"claim":"Scoped commit/confirm flow and key confirmation","source_ids":["ieee-802.11-sae"],"model_elements":["Responder_Commit_And_Confirm","Initiator_Verify_And_Confirm","Responder_Verify"]},{"claim":"Explicit exclusion of implementation and side-channel security","source_ids":["dragonblood"],"model_elements":["threat-model.json"]}],"fidelity_status":"scoped_abstraction","unproved_equivalence":["No equivalence to the full IEEE 802.11 SAE state machine is claimed."]})
 up=ROOT/"knowledge_base"/"protocol_census"/"sources"/"anr-bpr-pake"/"formal-models"/"WPA3_SAE"/"WPA3_SAE.spthy";prov={"schema_version":"sylph-tr.provenance/3.0","family_id":FID,"materializer":"tools/generation/materialize_wpa3_sae_v3.py","upstream_reference":str(up.relative_to(ROOT)).replace("\\","/") if up.exists() else None,"upstream_sha256":hashlib.sha256(up.read_bytes()).hexdigest() if up.exists() else None,"normalization":"New bounded abstraction; upstream source is retained as literature/formal-model guidance, not claimed equivalent."};w(FAMILY/"provenance.json",prov)
 print(json.dumps({"family_id":FID,"repair_replay_passed":e1["passed"] and e2["passed"]},sort_keys=True))
if __name__=="__main__":main()

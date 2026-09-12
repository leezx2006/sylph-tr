"""Materialize a scoped Bluetooth Secure Connections Passkey model."""
from __future__ import annotations
import hashlib,json,sys
from pathlib import Path
from typing import Any
ROOT=Path(__file__).resolve().parents[2];sys.path.insert(0,str(ROOT/"src"))
from sylph_tr.verification.repair_patch import PATCH_SCHEMA,replay_exact_replacements,text_sha256  # noqa:E402
FID="bluetooth-secure-connections-passkey";FAMILY=ROOT/"knowledge_base"/"verified_sketches-v2"/"families"/FID
CORRECT=r'''theory Bluetooth_SC_Passkey_Scoped
begin
builtins: diffie-hellman
functions: mac/2 [private], kdf/1

restriction Equality:
  "All x y #i. Eq(x,y) @i ==> x = y"

rule Register_Pair:
  [ Fr(~passkey) ] --> [ !Passkey($A, $B, ~passkey) ]

rule Initiator_Public_Key:
  [ !Passkey(A, B, passkey), Fr(~xi) ]
  --> [ IKeyState(A, B, passkey, ~xi, 'g'^~xi), Out(<A, B, 'g'^~xi>) ]

rule Responder_Commitment:
  let gy = 'g'^~yr
      transcript = <A, B, gx, gy>
      commitment = mac(<'bt-f4', transcript, ~nonceB>, passkey)
      linkkey = kdf(<'bt-f5', passkey, gx^~yr, transcript, ~nonceB>)
  in
  [ !Passkey(A, B, passkey), In(<A, B, gx>), Fr(~yr), Fr(~nonceB) ]
  --[ RunningR(B, A, transcript, ~nonceB, linkkey) ]->
  [ RRevealState(B, A, transcript, ~nonceB, linkkey),
    Out(<B, A, gy, commitment>) ]

rule Initiator_Request_Reveal:
  [ IKeyState(A, B, passkey, xi, gx), In(<B, A, gy, commitment>) ]
  --> [ IRevealState(A, B, passkey, xi, gx, gy, commitment),
        Out(<A, B, 'reveal'>) ]

rule Responder_Reveal:
  [ RRevealState(B, A, transcript, nonceB, linkkey), In(<A, B, 'reveal'>) ]
  --> [ RCheckState(B, A, transcript, nonceB, linkkey), Out(<B, A, nonceB>) ]

rule Initiator_Verify_And_Check:
  let transcript = <A, B, gx, gy>
      expected = mac(<'bt-f4', transcript, nonceB>, passkey)
      linkkey = kdf(<'bt-f5', passkey, gy^xi, transcript, nonceB>)
      checkI = mac(<'bt-f6-i', transcript, nonceB>, linkkey)
  in
  [ IRevealState(A, B, passkey, xi, gx, gy, commitment),
    In(<B, A, nonceB>) ]
  --[ Eq(commitment, expected), CommitI(A, B, transcript, nonceB, linkkey),
      Secret(linkkey) ]->
  [ Out(<A, B, checkI>) ]

rule Responder_Verify_Check:
  [ RCheckState(B, A, transcript, nonceB, linkkey), In(<A, B, checkI>) ]
  --[ Eq(checkI, mac(<'bt-f6-i', transcript, nonceB>, linkkey)),
      CommitR(B, A, transcript, nonceB, linkkey), Secret(linkkey) ]-> [ ]

lemma executability:
  exists-trace "Ex A B transcript nonce key #i. CommitR(B,A,transcript,nonce,key) @i"

lemma passkey_commitment_agreement:
  "All A B transcript nonce key #i. CommitI(A,B,transcript,nonce,key) @i
   ==> (Ex #j. RunningR(B,A,transcript,nonce,key) @j & #j < #i)"

lemma responder_key_confirmation:
  "All A B transcript nonce key #i. CommitR(B,A,transcript,nonce,key) @i
   ==> (Ex #j. CommitI(A,B,transcript,nonce,key) @j & #j < #i)"

lemma link_key_secrecy:
  "All key #i. Secret(key) @i ==> not (Ex #j. K(key) @j)"
end
'''
def w(p:Path,v:Any)->None:
 p.parent.mkdir(parents=True,exist_ok=True);p.write_text(v if isinstance(v,str) else json.dumps(v,ensure_ascii=False,indent=2,sort_keys=True)+"\n",encoding="utf-8",newline="\n")
def variant(p:Path,m:str,v:str,mid:str|None)->None:
 w(p/"model.spthy",m);w(p/"protocol-ir.json",{"schema_version":"sylph-tr.protocol-semantic-contract/1.0","family_id":FID,"variant":v,"mutation_id":mid,"roles":["initiating device","responding device","human passkey channel"],"state_lifecycle":["public-key exchange","passkey commitment","nonce reveal","DHKey confirmation"],"cryptographic_abstraction":["symbolic DH","passkey-keyed commitment","f5-like KDF","f6-like confirmation MAC"],"claim_boundary":"Bounded single-commitment abstraction of Bluetooth LE Secure Connections Passkey Entry; not the full 20-round bit protocol or Bluetooth stack."})
def rep(mut:str,mid:str,path:list[Any],ops:list[dict])->tuple[dict,str,dict]:
 p={"schema_version":PATCH_SCHEMA,"patch_id":f"repair-{mid}","repairs_mutation_id":mid,"construction_source":"mutant/model.spthy","reference_correct_model_used_as_input":False,"mutant_model_sha256":text_sha256(mut),"repair_model_sha256":text_sha256(CORRECT),"typed_path":path,"operations":ops};fixed,e=replay_exact_replacements(mut,p);return p,fixed,e
def main()->None:
 b1="  --[ Eq(commitment, expected), CommitI(A, B, transcript, nonceB, linkkey),";a1="  --[ Eq(commitment, commitment), CommitI(A, B, transcript, nonceB, linkkey),"
 bypass=CORRECT.replace(b1,a1);p1,r1,e1=rep(bypass,"passkey-commitment-bypass",["rules","Initiator_Verify_And_Check","guards","Eq"],[{"operation":"replace_exact","before":a1,"after":b1,"expected_occurrences":1}])
 b2="  [ RRevealState(B, A, transcript, ~nonceB, linkkey),\n    Out(<B, A, gy, commitment>) ]";a2="  [ RRevealState(B, A, transcript, ~nonceB, linkkey),\n    Out(<B, A, gy, commitment>), Out(linkkey) ]"
 leak=CORRECT.replace(b2,a2);p2,r2,e2=rep(leak,"bluetooth-link-key-leak",["rules","Responder_Commitment","conclusions","Out","linkkey"],[{"operation":"replace_exact","before":a2,"after":b2,"expected_occurrences":1}])
 variant(FAMILY/"correct",CORRECT,"correct",None);variant(FAMILY/"mutant",bypass,"mutant","passkey-commitment-bypass");variant(FAMILY/"repair",r1,"repair","passkey-commitment-bypass");variant(FAMILY/"mutants"/"bluetooth-link-key-leak",leak,"mutant","bluetooth-link-key-leak");variant(FAMILY/"repairs"/"bluetooth-link-key-leak",r2,"repair","bluetooth-link-key-leak")
 m1={"schema_version":"sylph-tr.typed-mutation/3.0","mutation_id":"passkey-commitment-bypass","classification":"injected_benchmark_fault","fault_class":"passkey_commitment_verification_bypass","single_semantic_fault":True,"typed_path":p1["typed_path"],"target_lemmas":["passkey_commitment_agreement"],"expected_properties":{"executability":"verified","passkey_commitment_agreement":"falsified","responder_key_confirmation":"verified","link_key_secrecy":"verified"}}
 m2={"schema_version":"sylph-tr.typed-mutation/3.0","mutation_id":"bluetooth-link-key-leak","classification":"injected_benchmark_fault","fault_class":"link_key_disclosure","single_semantic_fault":True,"typed_path":p2["typed_path"],"target_lemmas":["link_key_secrecy"],"expected_properties":{"executability":"verified","passkey_commitment_agreement":"verified","responder_key_confirmation":"verified","link_key_secrecy":"falsified"}}
 for d,m,p,e in [(FAMILY/"mutant",m1,p1,e1),(FAMILY/"mutants"/"bluetooth-link-key-leak",m2,p2,e2)]:w(d/"mutation.json",m)
 for d,p,e in [(FAMILY/"repair",p1,e1),(FAMILY/"repairs"/"bluetooth-link-key-leak",p2,e2)]:w(d/"patch.json",p);w(d/"repair-replay-evidence.json",e)
 w(FAMILY/"mutation-suite.json",{"schema_version":"sylph-tr.mutation-suite/1.0","family_id":FID,"minimum_distinct_fault_classes":2,"mutations":[{"mutation_id":"passkey-commitment-bypass","mutant_path":"mutant","repair_path":"repair","fault_class":"passkey_commitment_verification_bypass"},{"mutation_id":"bluetooth-link-key-leak","mutant_path":"mutants/bluetooth-link-key-leak","repair_path":"repairs/bluetooth-link-key-leak","fault_class":"link_key_disclosure"}]})
 w(FAMILY/"requirement-ast.json",{"schema_version":"sylph-tr.requirement-ast/3.0","family_id":FID,"requirements":[{"requirement_id":"bt-exec","kind":"message_flow","statement":"Public-key exchange, commitment/reveal, and DHKey confirmation are executable.","sources":["bluetooth-core-6.2"]},{"requirement_id":"bt-passkey","kind":"authentication","statement":"Initiator acceptance authenticates a matching responder commitment bound to passkey and transcript.","sources":["bluetooth-core-6.2"]},{"requirement_id":"bt-confirm","kind":"key_confirmation","statement":"Responder acceptance follows matching initiator DHKey confirmation.","sources":["bluetooth-core-6.2"]},{"requirement_id":"bt-key","kind":"secrecy","statement":"The symbolic link key remains secret without passkey or device compromise.","sources":["bluetooth-core-6.2"]}]})
 w(FAMILY/"threat-model.json",{"schema_version":"sylph-tr.threat-model/3.0","family_id":FID,"network":"Dolev-Yao active radio attacker","compromise":["No passkey, DH exponent, or endpoint compromise in certified core."],"public_values":["device identities","DH public values","commitment","revealed nonce","DHKey check"],"excluded":["20 per-bit rounds","numeric-comparison and OOB modes","method negotiation","Bluetooth transport/state machine","side channels","implementation security"]})
 w(FAMILY/"property-ast.json",{"schema_version":"sylph-tr.property-ast/3.0","family_id":FID,"compiler_mode":"link_to_explicit_reviewed_lemmas_no_formula_synthesis","properties":[{"property_id":"bt-exec","kind":"exists_trace","tamarin_lemma":"executability","expected_correct":"verified","expected_mutant":"verified","expected_repair":"verified"},{"property_id":"bt-passkey-agreement","kind":"authentication","tamarin_lemma":"passkey_commitment_agreement","target":True,"expected_correct":"verified","expected_mutant":"falsified","expected_repair":"verified"},{"property_id":"bt-responder-confirm","kind":"authentication","tamarin_lemma":"responder_key_confirmation","expected_correct":"verified","expected_mutant":"verified","expected_repair":"verified"},{"property_id":"bt-link-key-secrecy","kind":"secrecy","tamarin_lemma":"link_key_secrecy","expected_correct":"verified","expected_mutant":"verified","expected_repair":"verified"}]})
 structure={"role_and_trust_topology":"two nearby devices plus a human passkey channel","message_flow_graph":"public-key exchange, commitment/reveal, then DHKey check","cryptography_and_equational_theory":["Diffie-Hellman","passkey-keyed commitment","KDF","MAC"],"state_lifecycle":"linear pairing and confirmation states","compromise_model":"active radio attacker without passkey or endpoint compromise","security_property_vector":["passkey agreement","key confirmation","link-key secrecy"]}
 w(FAMILY/"family.json",{"schema_version":"sylph-tr.verified-sketch-family/3.0","family_id":FID,"title":"Bluetooth Secure Connections Passkey Entry (scoped)","category":"wireless-device","status":"candidate","protocol_class":"user_assisted_pairing","structure_vector":structure,"structure_tags":["two-party","human-passkey","diffie-hellman","commitment-reveal","key-confirmation"],"certification_pipeline":"verified-sketches-v3","unsupported_claims":["No equivalence to the full Bluetooth Core state machine or upstream model is proved."],"known_limitations":["Single symbolic commitment abstracts the 20 passkey-bit rounds."]})
 w(FAMILY/"literature-mapping.json",{"schema_version":"sylph-tr.literature-mapping/3.0","family_id":FID,"sources":[{"id":"bluetooth-core-6.2","title":"Bluetooth Core Specification 6.2, LE Secure Connections pairing","url":"https://www.bluetooth.com/specifications/specs/core-specification/","kind":"official-standard","license_note":"Bibliographic reference only; no specification text redistributed."},{"id":"upstream-bluetooth-tamarin","title":"Bluetooth pairing Tamarin artifact retained in upstream-normalized/","kind":"upstream-formal-model","license_note":"MIT license text retained in UPSTREAM_LICENSE.txt."}],"claim_mappings":[{"claim":"Scoped public-key, passkey commitment/reveal, f5/f6-like confirmation flow","source_ids":["bluetooth-core-6.2"],"model_elements":["Responder_Commitment","Initiator_Verify_And_Check","Responder_Verify_Check"]}],"fidelity_status":"scoped_abstraction","unproved_equivalence":["No trace equivalence to the archived full upstream-normalized model is claimed."]})
 up=FAMILY/"upstream-normalized"/"correct-upstream-normalized.spthy";w(FAMILY/"provenance.json",{"schema_version":"sylph-tr.provenance/3.0","family_id":FID,"materializer":"tools/generation/materialize_bluetooth_sc_passkey_v3.py","archived_upstream_model":"upstream-normalized/correct-upstream-normalized.spthy","archived_upstream_sha256":hashlib.sha256(up.read_bytes()).hexdigest() if up.exists() else None,"normalization":"New bounded abstraction; archived upstream model is retained and not claimed trace-equivalent."})
 print(json.dumps({"family_id":FID,"repair_replay_passed":e1["passed"] and e2["passed"]},sort_keys=True))
if __name__=="__main__":main()

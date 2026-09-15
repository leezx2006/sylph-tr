"""Materialize a scoped MLS remove-and-rekey model with two local mutations."""
from __future__ import annotations
import hashlib, json, sys
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "src"))
from sylph_tr.verification.repair_patch import PATCH_SCHEMA, replay_exact_replacements, text_sha256  # noqa: E402

FID = "mls-group-rekey"
FAMILY = ROOT / "knowledge_base" / "verified_sketches-v2" / "families" / FID
CORRECT = r'''theory MLS_Remove_And_Rekey_Scoped
begin
builtins: signing, asymmetric-encryption

restriction Equality:
  "All x y #i. Eq(x,y) @i ==> x = y"

restriction DistinctMembers:
  "All x #i. Neq(x,x) @i ==> F"

rule Create_Group_Epoch_Zero:
  [ Fr(~skAdmin), Fr(~skA), Fr(~skB), Fr(~epoch0key) ]
  --[ Neq($A, $B) ]->
      [ !AdminKey($Admin, ~skAdmin), !AdminPublic($Admin, pk(~skAdmin)),
        !MemberKey($A, ~skA), !MemberKey($B, ~skB),
        GroupEpoch($G, 'epoch0', ~epoch0key, $A, ~skA, $B, ~skB, $Admin, ~skAdmin),
        Out(<pk(~skAdmin), pk(~skA), pk(~skB)>) ]

rule Commit_Remove_And_Rekey:
  let context = <'mls-context', G, 'epoch1', A, B>
      updateA = aenc(<'path-secret', ~epoch1key, context>, pk(skA))
      commit = sign(<'mls-commit', context, updateA>, skAdmin)
  in
  [ GroupEpoch(G, 'epoch0', epoch0key, A, skA, B, skB, Admin, skAdmin),
    Fr(~epoch1key) ]
  --[ AdminRekey(Admin, G, 'epoch1', A, B, ~epoch1key), Secret(~epoch1key) ]->
  [ GroupEpoch(G, 'epoch1', ~epoch1key, A, skA, 'removed', 'none', Admin, skAdmin),
    RemovedMember(G, 'epoch1', B, skB),
    Out(<G, 'epoch1', A, B, updateA, commit>) ]

rule Remaining_Member_Apply_Commit:
  let context = <'mls-context', G, 'epoch1', A, B>
      updateA = aenc(<'path-secret', epoch1key, context>, pk(skA))
      signed = <'mls-commit', context, updateA>
  in
  [ In(<G, 'epoch1', A, B, updateA, commit>),
    !MemberKey(A, skA), !AdminPublic(Admin, pkAdmin) ]
  --[ Eq(verify(commit, signed, pkAdmin), true),
      MemberApplied(A, G, 'epoch1', epoch1key), CommitMember(A, Admin, G, 'epoch1', epoch1key) ]->
  [ MemberEpoch(A, G, 'epoch1', epoch1key) ]

rule Compromise_Removed_Member_After_Rekey:
  [ RemovedMember(G, 'epoch1', B, skB) ]
  --[ RemovedMemberCompromised(B, G, 'epoch1') ]-> [ Out(skB) ]

lemma executability:
  exists-trace "Ex A Admin G key #i. CommitMember(A, Admin, G, 'epoch1', key) @i"

lemma authenticated_commit:
  "All A Admin G key #i. CommitMember(A, Admin, G, 'epoch1', key) @i
   ==> (Ex B #j. AdminRekey(Admin, G, 'epoch1', A, B, key) @j & #j < #i)"

lemma removed_member_exclusion:
  "All key #i. Secret(key) @i ==> not (Ex #j. K(key) @j)"
end
'''

def write(path: Path, value: Any) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    data = value if isinstance(value, str) else json.dumps(value, ensure_ascii=False, indent=2, sort_keys=True)+"\n"
    path.write_text(data, encoding="utf-8", newline="\n")

def variant(path: Path, model: str, kind: str, mid: str | None) -> None:
    write(path/"model.spthy", model)
    write(path/"protocol-ir.json", {"schema_version":"sylph-tr.protocol-semantic-contract/1.0","family_id":FID,"variant":kind,"mutation_id":mid,"roles":["group-admin","remaining-member","removed-member"],"state_lifecycle":["epoch0","remove-commit","epoch1","post-removal-compromise"],"cryptographic_abstraction":["symbolic signatures","public-key encrypted path secret","linear epoch state"],"claim_boundary":"A two-member remove-and-rekey abstraction of MLS epoch transition, not a full TreeKEM or RFC implementation model."})

def repair(mutant: str, mid: str, path: list[Any], before: str, after: str) -> tuple[dict,str,dict]:
    patch={"schema_version":PATCH_SCHEMA,"patch_id":f"repair-{mid}","repairs_mutation_id":mid,"construction_source":"mutant/model.spthy","reference_correct_model_used_as_input":False,"mutant_model_sha256":text_sha256(mutant),"repair_model_sha256":text_sha256(CORRECT),"typed_path":path,"operations":[{"operation":"replace_exact","before":after,"after":before,"expected_occurrences":1}]}
    fixed,evidence=replay_exact_replacements(mutant,patch); return patch,fixed,evidence

def main() -> None:
    before="    Out(<G, 'epoch1', A, B, updateA, commit>) ]"
    after="    Out(<G, 'epoch1', A, B, updateA, commit>),\n    Out(aenc(<'path-secret', ~epoch1key, context>, pk(skB))) ] // MUTATION: removed member receives epoch1 secret"
    removal=CORRECT.replace(before,after)
    p1,r1,e1=repair(removal,"removed-member-receives-update",["rules","Commit_Remove_And_Rekey","update_path","removed_member"],before,after)
    leak_after="    Out(<G, 'epoch1', A, B, updateA, commit>), Out(~epoch1key) ] // MUTATION: epoch key exposed"
    leak=CORRECT.replace(before,leak_after)
    p2,r2,e2=repair(leak,"epoch-key-exposure",["rules","Commit_Remove_And_Rekey","conclusions","epoch1key"],before,leak_after)
    if removal==CORRECT or leak==CORRECT: raise ValueError("mutation site missing")
    variant(FAMILY/"correct",CORRECT,"correct",None); variant(FAMILY/"mutant",removal,"mutant","removed-member-receives-update"); variant(FAMILY/"repair",r1,"repair","removed-member-receives-update")
    variant(FAMILY/"mutants"/"epoch-key-exposure",leak,"mutant","epoch-key-exposure"); variant(FAMILY/"repairs"/"epoch-key-exposure",r2,"repair","epoch-key-exposure")
    m1={"schema_version":"sylph-tr.typed-mutation/3.0","mutation_id":"removed-member-receives-update","classification":"injected_benchmark_fault","fault_class":"group_membership_exclusion_failure","single_semantic_fault":True,"typed_path":p1["typed_path"],"target_lemmas":["removed_member_exclusion"],"expected_properties":{"executability":"verified","authenticated_commit":"verified","removed_member_exclusion":"falsified"}}
    m2={"schema_version":"sylph-tr.typed-mutation/3.0","mutation_id":"epoch-key-exposure","classification":"injected_benchmark_fault","fault_class":"group_epoch_key_exposure","single_semantic_fault":True,"typed_path":p2["typed_path"],"target_lemmas":["removed_member_exclusion"],"expected_properties":{"executability":"verified","authenticated_commit":"verified","removed_member_exclusion":"falsified"}}
    for d,m,p,e in [(FAMILY/"mutant",m1,p1,e1),(FAMILY/"mutants"/"epoch-key-exposure",m2,p2,e2)]: write(d/"mutation.json",m)
    for d,p,e in [(FAMILY/"repair",p1,e1),(FAMILY/"repairs"/"epoch-key-exposure",p2,e2)]: write(d/"patch.json",p); write(d/"repair-replay-evidence.json",e)
    write(FAMILY/"mutation-suite.json",{"schema_version":"sylph-tr.mutation-suite/1.0","family_id":FID,"minimum_distinct_fault_classes":2,"mutations":[{"mutation_id":"removed-member-receives-update","mutant_path":"mutant","repair_path":"repair","fault_class":"group_membership_exclusion_failure"},{"mutation_id":"epoch-key-exposure","mutant_path":"mutants/epoch-key-exposure","repair_path":"repairs/epoch-key-exposure","fault_class":"group_epoch_key_exposure"}]})
    write(FAMILY/"requirement-ast.json",{"schema_version":"sylph-tr.requirement-ast/3.0","family_id":FID,"requirements":[{"requirement_id":"mls-epoch","kind":"state_transition","statement":"A signed Commit advances the group from epoch 0 to epoch 1.","sources":["rfc9420-12"]},{"requirement_id":"mls-auth","kind":"authentication","statement":"A remaining member applies only an administrator-signed Commit and matching encrypted path secret.","sources":["rfc9420-7.5","rfc9420-12.4"]},{"requirement_id":"mls-removal","kind":"secrecy","statement":"A removed member compromised after rekey cannot learn the new epoch secret.","sources":["rfc9420-7.5","rfc9420-12"]}]})
    write(FAMILY/"threat-model.json",{"schema_version":"sylph-tr.threat-model/3.0","family_id":FID,"network":"Dolev-Yao","compromise":["Removed-member credential compromise occurs after the epoch-1 Commit."],"public_values":["group id","epoch","member identities","signed Commit","encrypted path update"],"excluded":["full ratchet tree","concurrent proposals","external commits","delivery service behavior","application messages","implementation side channels"]})
    write(FAMILY/"property-ast.json",{"schema_version":"sylph-tr.property-ast/3.0","family_id":FID,"compiler_mode":"link_to_explicit_reviewed_lemmas_no_formula_synthesis","properties":[{"property_id":"mls-exec","kind":"exists_trace","tamarin_lemma":"executability","expected_correct":"verified","expected_mutant":"verified","expected_repair":"verified"},{"property_id":"mls-authenticated-commit","kind":"authentication","tamarin_lemma":"authenticated_commit","expected_correct":"verified","expected_mutant":"verified","expected_repair":"verified"},{"property_id":"mls-removed-member-exclusion","kind":"secrecy","tamarin_lemma":"removed_member_exclusion","target":True,"expected_correct":"verified","expected_mutant":"falsified","expected_repair":"verified"}]})
    write(FAMILY/"literature-mapping.json",{"family_id":FID,"normative_sources":[{"source_id":"rfc9420","title":"The Messaging Layer Security (MLS) Protocol","url":"https://www.rfc-editor.org/rfc/rfc9420","exact_sections":["7.5","7.6","8","12","12.4"],"evidence_status":"primary_normative_source_mapped"}],"formal_analysis_sources":[],"claim_mapping":[{"requirement_id":"mls-epoch","ir_rules":["Commit_Remove_And_Rekey"],"property_id":"mls-exec","tamarin_lemma":"executability"},{"requirement_id":"mls-auth","events":["AdminRekey","CommitMember"],"property_id":"mls-authenticated-commit","tamarin_lemma":"authenticated_commit"},{"requirement_id":"mls-removal","ir_facts":["RemovedMember","GroupEpoch"],"events":["Secret"],"property_id":"mls-removed-member-exclusion","tamarin_lemma":"removed_member_exclusion"}],"modeling_abstractions":["two-member group","single remove Commit","HPKE represented by perfect public-key encryption","ratchet tree compressed to one recipient update"],"unsupported_claims":["full RFC 9420 conformance","TreeKEM correctness","post-compromise security beyond this transition","implementation or computational security"],"independent_expert_review":False})
    write(FAMILY/"provenance.json",{"family_id":FID,"model_origin":"project-authored scoped abstraction from RFC 9420","upstream_model_reused":False,"source_code_license":"project repository license","materializer_path":"tools/generation/materialize_mls_rekey_v3.py","materializer_sha256":hashlib.sha256(Path(__file__).read_bytes()).hexdigest(),"claim_boundary":"Proofs bind this two-member single-transition model only."})
    write(FAMILY/"UPSTREAM_LICENSE.txt","No third-party model code is copied. RFC semantics and metadata are cited.\n")
    print(json.dumps({"family_id":FID,"repair_replay_passed":r1==CORRECT and r2==CORRECT},sort_keys=True))
if __name__=="__main__": main()

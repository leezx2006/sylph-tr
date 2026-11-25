import SylphTRFormal.CanonicalTraceV4

/- Fresh shared-key origin over the complete rule inventory. The ordered owner
vector is part of the fact, not an inferred or interchangeable identity. -/
namespace SylphTRFormal.SharedRegistrationV4
open CanonicalTraceV4 MessageTheoryV4 AdversaryV4

structure Registration where
  setupRule : Nat
  owners : List Nat
  binder : Nat
  signature : TamFactSig
  deriving DecidableEq, Repr

def keyFact (r : Registration) (material : MessageTheoryV4.Term) : Fact MessageTheoryV4.Term :=
  ⟨r.signature, r.owners.map MessageTheoryV4.Term.publicName ++ [material]⟩

def Valid (rules : List (CanonicalTraceV4.Rule MessageTheoryV4.Term)) (r : Registration) : Prop :=
  r.owners ≠ [] ∧ r.signature.arity = r.owners.length + 1 ∧
  r.signature.persistent = true ∧ r.signature.kind = .ordinary ∧
  (∃ rule ∈ rules, rule.ruleId = r.setupRule ∧
    keyFact r (.var r.binder .fresh) ∈ rule.persistentConclusions) ∧
  ∀ rule ∈ rules, ∀ fact ∈ rule.persistentConclusions, fact.signature = r.signature →
    rule.ruleId = r.setupRule ∧ r.binder ∈ rule.freshBinders ∧
    fact = keyFact r (.var r.binder .fresh)

def producerB (r : Registration) (rule : CanonicalTraceV4.Rule MessageTheoryV4.Term) (fact : Fact MessageTheoryV4.Term) : Bool :=
  if fact.signature = r.signature then decide (rule.ruleId = r.setupRule ∧
    r.binder ∈ rule.freshBinders ∧ fact = keyFact r (.var r.binder .fresh)) else true

def checkB (rules : List (CanonicalTraceV4.Rule MessageTheoryV4.Term)) (r : Registration) : Bool :=
  decide (r.owners ≠ [] ∧ r.signature.arity = r.owners.length + 1 ∧
    r.signature.persistent = true ∧ r.signature.kind = .ordinary) &&
  rules.any (fun rule => decide (rule.ruleId = r.setupRule ∧
    keyFact r (.var r.binder .fresh) ∈ rule.persistentConclusions)) &&
  rules.all (fun rule => rule.persistentConclusions.all (producerB r rule))

theorem checkB_sound (checked : checkB rules r = true) : Valid rules r := by
  simp only [checkB, Bool.and_eq_true, decide_eq_true_eq, List.any_eq_true, List.all_eq_true] at checked
  rcases checked with ⟨⟨⟨owners,arity,persistent,kind⟩,setup⟩,producers⟩
  refine ⟨owners,arity,persistent,kind,setup,?_⟩
  intro rule member fact present signature
  simpa only [producerB, signature, if_true, decide_eq_true_eq] using producers rule member fact present

def Origin (r : Registration) (state : State MessageTheoryV4.Term) (fact : Fact MessageTheoryV4.Term) : Prop :=
  ∃ name ∈ state.usedNames, fact = keyFact r (.freshName name)

theorem assigned_name (assignment : AssignsFresh valuation MessageTheoryV4.Term.freshName binders names)
    (member : binder ∈ binders) : ∃ name ∈ names, valuation binder = .freshName name := by
  induction assignment with
  | nil => simp at member
  | cons value _ ih =>
    rcases List.mem_cons.mp member with rfl | rest
    · exact ⟨_,by simp,value⟩
    · obtain ⟨name,present,same⟩ := ih rest
      exact ⟨name,List.mem_cons_of_mem _ present,same⟩

theorem instantiate_key (value : valuation r.binder = .freshName name) :
    instFact sourceAlgebra valuation (keyFact r (.var r.binder .fresh)) = keyFact r (.freshName name) := by
  simp [instFact,sourceAlgebra,keyFact,mapFact,substitute,normalize,value,List.map_map,Function.comp_def]

theorem step_origin (valid : Valid rules r)
    (step : Step sourceAlgebra rules before events after)
    (old : ∀ fact ∈ before.persistent, fact.signature = r.signature → Origin r before fact) :
    ∀ fact ∈ after.persistent, fact.signature = r.signature → Origin r after fact := by
  have producers := valid.2.2.2.2.2
  cases step with
  | fire rule valuation before remainder names member linear persistent guards inputs ground assignment distinct unused =>
    intro fact present signature
    rcases List.mem_append.mp present with added | earlier
    · obtain ⟨template,selected,instantiated⟩ := List.mem_map.mp added
      have templateSignature : template.signature = r.signature := by
        simpa [← instantiated,instFact,mapFact] using signature
      obtain ⟨_,fresh,shape⟩ := producers rule member template selected templateSignature
      obtain ⟨name,allocated,value⟩ := assigned_name assignment fresh
      exact ⟨name,List.mem_append_left _ allocated,by rw [← instantiated,shape,instantiate_key value]⟩
    · obtain ⟨name,allocated,shape⟩ := old fact earlier signature
      exact ⟨name,List.mem_append_right _ allocated,shape⟩
  | attackerFresh before name unused =>
    intro fact present signature
    obtain ⟨allocated,used,shape⟩ := old fact present signature
    exact ⟨allocated,List.mem_cons_of_mem _ used,shape⟩

theorem run_origin (valid : Valid rules r) (run : Run sourceAlgebra rules before trace after)
    (old : ∀ fact ∈ before.persistent, fact.signature = r.signature → Origin r before fact) :
    ∀ fact ∈ after.persistent, fact.signature = r.signature → Origin r after fact := by
  induction run with
  | nil => exact old
  | cons step _ ih => exact ih (step_origin valid step old)

theorem checked_initial_origin (checked : checkB rules r = true)
    (run : Run sourceAlgebra rules (initialState _) trace after)
    (present : fact ∈ after.persistent) (signature : fact.signature = r.signature) : Origin r after fact :=
  run_origin (checkB_sound checked) run (by simp [initialState]) fact present signature

end SylphTRFormal.SharedRegistrationV4

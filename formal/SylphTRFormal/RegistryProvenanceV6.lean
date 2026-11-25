import SylphTRFormal.WorldEquivalenceV6

/-! Fresh registration provenance in the normalized signing MSR core. Both
private and public producer schemas are checked over the entire inventory.
This is provenance, not key secrecy or an official Tamarin interpretation. -/
namespace SylphTRFormal.RegistryProvenanceV6
open CanonicalTraceV4 MessageTheoryV4 AdversaryV4

structure Registration where
  setupRule : Nat
  owner : Nat
  binder : Nat
  privateSig : TamFactSig
  publicSig : TamFactSig
  deriving DecidableEq, Repr

def privateFact (r : Registration) (material : MessageTheoryV4.Term) : Fact MessageTheoryV4.Term :=
  ⟨r.privateSig, [.publicName r.owner, material]⟩

def publicFact (r : Registration) (material : MessageTheoryV4.Term) : Fact MessageTheoryV4.Term :=
  ⟨r.publicSig, [.publicName r.owner, .pk material]⟩

def Relevant (r : Registration) (fact : Fact MessageTheoryV4.Term) : Prop :=
  fact.signature = r.privateSig ∨ fact.signature = r.publicSig

def Valid (rules : List (Rule MessageTheoryV4.Term)) (r : Registration) : Prop :=
  r.privateSig ≠ r.publicSig ∧
  r.privateSig.arity = 2 ∧ r.publicSig.arity = 2 ∧
  r.privateSig.persistent = true ∧ r.publicSig.persistent = true ∧
  r.privateSig.kind = .ordinary ∧ r.publicSig.kind = .ordinary ∧
  (∃ rule ∈ rules, rule.ruleId = r.setupRule ∧
    privateFact r (.var r.binder .fresh) ∈ rule.persistentConclusions ∧
    publicFact r (.var r.binder .fresh) ∈ rule.persistentConclusions) ∧
  ∀ rule ∈ rules, ∀ fact ∈ rule.persistentConclusions, Relevant r fact →
    rule.ruleId = r.setupRule ∧ r.binder ∈ rule.freshBinders ∧
    (fact = privateFact r (.var r.binder .fresh) ∨ fact = publicFact r (.var r.binder .fresh)) ∧
    privateFact r (.var r.binder .fresh) ∈ rule.persistentConclusions ∧
    publicFact r (.var r.binder .fresh) ∈ rule.persistentConclusions

instance (r fact) : Decidable (Relevant r fact) := by unfold Relevant; infer_instance
def producerB (r : Registration) (rule : Rule MessageTheoryV4.Term) (fact : Fact MessageTheoryV4.Term) : Bool :=
  if Relevant r fact then decide (
    rule.ruleId = r.setupRule ∧ r.binder ∈ rule.freshBinders ∧
    (fact = privateFact r (.var r.binder .fresh) ∨ fact = publicFact r (.var r.binder .fresh)) ∧
    privateFact r (.var r.binder .fresh) ∈ rule.persistentConclusions ∧
    publicFact r (.var r.binder .fresh) ∈ rule.persistentConclusions) else true

def checkB (rules : List (Rule MessageTheoryV4.Term)) (r : Registration) : Bool :=
  decide (r.privateSig ≠ r.publicSig ∧
    r.privateSig.arity = 2 ∧ r.publicSig.arity = 2 ∧
    r.privateSig.persistent = true ∧ r.publicSig.persistent = true ∧
    r.privateSig.kind = .ordinary ∧ r.publicSig.kind = .ordinary) &&
  rules.any (fun rule => decide (rule.ruleId = r.setupRule ∧
    privateFact r (.var r.binder .fresh) ∈ rule.persistentConclusions ∧
    publicFact r (.var r.binder .fresh) ∈ rule.persistentConclusions)) &&
  rules.all (fun rule => rule.persistentConclusions.all (producerB r rule))

theorem checkB_sound (checked : checkB rules r = true) : Valid rules r := by
  simp only [checkB, Bool.and_eq_true, decide_eq_true_eq, List.any_eq_true, List.all_eq_true] at checked
  rcases checked with ⟨⟨headers, setup⟩, producers⟩
  rcases headers with ⟨different, pa, qa, pp, qp, pkind, qkind⟩
  refine ⟨different, pa, qa, pp, qp, pkind, qkind, setup, ?_⟩
  intro rule member fact present relevant
  simpa only [producerB, relevant, if_true, decide_eq_true_eq] using producers rule member fact present

def Origin (r : Registration) (state : State MessageTheoryV4.Term) (fact : Fact MessageTheoryV4.Term) : Prop :=
  ∃ name ∈ state.usedNames,
    (fact = privateFact r (.freshName name) ∨ fact = publicFact r (.freshName name)) ∧
    privateFact r (.freshName name) ∈ state.persistent ∧
    publicFact r (.freshName name) ∈ state.persistent

theorem fresh_is_not_public (fresh publicName : Nat) :
    MessageTheoryV4.Term.freshName fresh ≠ .publicName publicName := by intro impossible; cases impossible

theorem assigned_name (assignment : AssignsFresh valuation MessageTheoryV4.Term.freshName binders names)
    (member : binder ∈ binders) : ∃ name ∈ names, valuation binder = .freshName name := by
  induction assignment with
  | nil => simp at member
  | cons value _ ih =>
    rcases List.mem_cons.mp member with rfl | rest
    · exact ⟨_, by simp, value⟩
    · obtain ⟨name, present, same⟩ := ih rest
      exact ⟨name, List.mem_cons_of_mem _ present, same⟩

theorem instantiate_private (value : valuation r.binder = .freshName name) :
    instFact sourceAlgebra valuation (privateFact r (.var r.binder .fresh)) = privateFact r (.freshName name) := by
  simp [instFact, sourceAlgebra, privateFact, mapFact, substitute, normalize, value]

theorem instantiate_public (value : valuation r.binder = .freshName name) :
    instFact sourceAlgebra valuation (publicFact r (.var r.binder .fresh)) = publicFact r (.freshName name) := by
  simp [instFact, sourceAlgebra, publicFact, mapFact, substitute, normalize, value]

theorem step_origin (valid : Valid rules r)
    (step : Step sourceAlgebra rules before events after)
    (old : ∀ fact ∈ before.persistent, Relevant r fact → Origin r before fact) :
    ∀ fact ∈ after.persistent, Relevant r fact → Origin r after fact := by
  have producers := valid.2.2.2.2.2.2.2.2
  cases step with
  | fire rule valuation before remainder names member linear persistent guards inputs ground assignment distinct unused =>
    intro fact present relevant
    rcases List.mem_append.mp present with added | earlier
    · obtain ⟨template, selected, instantiated⟩ := List.mem_map.mp added
      have templateRelevant : Relevant r template := by
        simpa [Relevant, ← instantiated, instFact, mapFact] using relevant
      obtain ⟨_, fresh, shape, privatePresent, publicPresent⟩ := producers rule member template selected templateRelevant
      obtain ⟨name, allocated, value⟩ := assigned_name assignment fresh
      refine ⟨name, List.mem_append_left _ allocated, ?_, ?_, ?_⟩
      · rcases shape with privateShape | publicShape
        · exact Or.inl (by rw [← instantiated, privateShape, instantiate_private value])
        · exact Or.inr (by rw [← instantiated, publicShape, instantiate_public value])
      · exact List.mem_append_left _ (by
          rw [← instantiate_private value]
          exact List.mem_map.mpr ⟨_, privatePresent, rfl⟩)
      · exact List.mem_append_left _ (by
          rw [← instantiate_public value]
          exact List.mem_map.mpr ⟨_, publicPresent, rfl⟩)
    · obtain ⟨name, allocated, shape, privatePresent, publicPresent⟩ := old fact earlier relevant
      exact ⟨name, List.mem_append_right _ allocated, shape,
        List.mem_append_right _ privatePresent, List.mem_append_right _ publicPresent⟩
  | attackerFresh before name unused =>
    intro fact present relevant
    obtain ⟨allocated, used, shape, privatePresent, publicPresent⟩ := old fact present relevant
    exact ⟨allocated, List.mem_cons_of_mem _ used, shape, privatePresent, publicPresent⟩

theorem run_origin (valid : Valid rules r) (run : Run sourceAlgebra rules before trace after)
    (old : ∀ fact ∈ before.persistent, Relevant r fact → Origin r before fact) :
    ∀ fact ∈ after.persistent, Relevant r fact → Origin r after fact := by
  induction run with
  | nil => exact old
  | cons step _ ih => exact ih (step_origin valid step old)

theorem checked_initial_origin (checked : checkB rules r = true)
    (run : Run sourceAlgebra rules (initialState _) trace after)
    (present : fact ∈ after.persistent) (relevant : Relevant r fact) : Origin r after fact :=
  run_origin (checkB_sound checked) run (by simp [initialState]) fact present relevant

theorem checked_target_origin
    (checked : checkB (candidate.map (mapRule decode)) r = true)
    (run : Run targetAlgebra candidate (initialState _) trace after)
    (present : fact ∈ after.persistent) (relevant : Relevant r (mapFact decode fact)) :
    Origin r (mapState decode after) (mapFact decode fact) := by
  apply checked_initial_origin checked (map_run decode_hom run)
  · exact List.mem_map.mpr ⟨fact, present, rfl⟩
  · exact relevant

theorem checked_private_material (checked : checkB rules r = true)
    (run : Run sourceAlgebra rules (initialState _) trace after)
    (present : privateFact r material ∈ after.persistent) :
    ∃ name ∈ after.usedNames, material = .freshName name ∧ publicFact r (.freshName name) ∈ after.persistent := by
  obtain ⟨name, used, shape, _, companion⟩ :=
    checked_initial_origin checked run present (Or.inl rfl)
  rcases shape with privateShape | publicShape
  · have arguments := congrArg Fact.arguments privateShape
    have same : material = .freshName name := by simpa [privateFact] using arguments
    exact ⟨name, used, same, companion⟩
  · have signatures := congrArg Fact.signature publicShape
    exact False.elim ((checkB_sound checked).1 signatures)

end SylphTRFormal.RegistryProvenanceV6

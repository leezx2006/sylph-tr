import SylphTRFormal.RegistryProvenanceV6
import SylphTRFormal.IntruderExposureV6

/-! A checked output profile and reachable-world invariant prove secrecy of
registered private fresh material against the existing active DY attacker.
The selected setup rule may output opaque/public payloads and already-deducible
input fields. Other rules may additionally output their own freshly allocated
values. Input retransmission is checked structurally and proved not to add a
newly exposed name; merely sharing a variable name is not sufficient. -/
namespace SylphTRFormal.KeySecrecyV6
open CanonicalTraceV4 MessageTheoryV4 AdversaryV4 RegistryProvenanceV6 IntruderExposureV6

def reusedInputB (rule : Rule MessageTheoryV4.Term) (term : MessageTheoryV4.Term) : Bool :=
  rule.inputs.any (pairInputContainsB term)

def outputB (registration : Registration) (rule : Rule MessageTheoryV4.Term) : MessageTheoryV4.Term → Bool
  | .publicName _ | .truth | .pk _ | .sign _ _ | .verify _ _ _ => true
  | .pair left right => outputB registration rule left && outputB registration rule right
  | .var binder .fresh => decide (rule.ruleId ≠ registration.setupRule ∧ binder ∈ rule.freshBinders) ||
      reusedInputB rule (.var binder .fresh)
  | term => reusedInputB rule term

def checkB (rules : List (Rule MessageTheoryV4.Term)) (registration : Registration) : Bool :=
  RegistryProvenanceV6.checkB rules registration &&
    rules.all (fun rule => rule.outputs.all (outputB registration rule))

theorem checkB_sound (checked : checkB rules registration = true) :
    Valid rules registration ∧ ∀ rule ∈ rules, ∀ term ∈ rule.outputs, outputB registration rule term = true := by
  simp only [checkB, Bool.and_eq_true, List.all_eq_true] at checked
  exact ⟨RegistryProvenanceV6.checkB_sound checked.1, checked.2⟩

theorem reused_input_exposure (reused : reusedInputB rule term = true)
    (inputs : ∀ input ∈ rule.inputs,
      DY sourceAlgebra known (sourceAlgebra.instantiate valuation input)) :
    ∀ name ∈ exposure (sourceAlgebra.instantiate valuation term),
      ∃ prior ∈ known, name ∈ exposure prior := by
  obtain ⟨input, member, contained⟩ := List.any_eq_true.mp reused
  exact deduction_exposure (fun name => ∃ prior ∈ known, name ∈ exposure prior)
    (fun prior member name visible => ⟨prior, member, visible⟩)
    (pair_input_projection contained (inputs input member))

theorem output_exposure (safe : outputB registration rule term = true)
    (assignment : AssignsFresh valuation MessageTheoryV4.Term.freshName rule.freshBinders names)
    (inputs : ∀ input ∈ rule.inputs,
      DY sourceAlgebra known (sourceAlgebra.instantiate valuation input)) :
    ∀ name ∈ exposure (sourceAlgebra.instantiate valuation term),
      (name ∈ names ∧ rule.ruleId ≠ registration.setupRule) ∨
      ∃ prior ∈ known, name ∈ exposure prior := by
  induction term with
  | var binder sort =>
    cases sort with
    | fresh =>
      simp only [outputB, Bool.or_eq_true, decide_eq_true_eq] at safe
      rcases safe with info | reused
      · obtain ⟨allocated, present, value⟩ := assigned_name assignment info.2
        intro name visible
        have identical : name = allocated := by
          simpa [sourceAlgebra, substitute, normalize, exposure, exposed, value] using visible
        exact Or.inl ⟨identical.symm ▸ present, info.1⟩
      · exact fun name visible => Or.inr (reused_input_exposure reused inputs name visible)
    | msg | pub | nat | time => exact fun name visible => Or.inr (reused_input_exposure safe inputs name visible)
  | publicName => simp [sourceAlgebra, substitute, normalize, exposure, exposed]
  | freshName => exact fun name visible => Or.inr (reused_input_exposure safe inputs name visible)
  | truth => simp [sourceAlgebra, substitute, normalize, exposure, exposed]
  | pair left right first second =>
    simp only [outputB, Bool.and_eq_true] at safe
    intro name visible
    rcases List.mem_append.mp visible with inLeft | inRight
    · exact first safe.1 name inLeft
    · exact second safe.2 name inRight
  | first => exact fun name visible => Or.inr (reused_input_exposure safe inputs name visible)
  | second => exact fun name visible => Or.inr (reused_input_exposure safe inputs name visible)
  | pk => simp [sourceAlgebra, substitute, normalize, exposure, exposed]
  | sign => simp [sourceAlgebra, substitute, normalize, exposure, exposed]
  | mac => exact fun name visible => Or.inr (reused_input_exposure safe inputs name visible)
  | verify => simp [sourceAlgebra, substitute, exposure_normalize, verify_exposure_empty]

theorem added_private_allocation (valid : Valid rules registration)
    (member : rule ∈ rules) (selected : template ∈ rule.persistentConclusions)
    (assignment : AssignsFresh valuation MessageTheoryV4.Term.freshName rule.freshBinders names)
    (actual : instFact sourceAlgebra valuation template = privateFact registration (.freshName name)) :
    name ∈ names ∧ rule.ruleId = registration.setupRule := by
  have signature : template.signature = registration.privateSig := by
    simpa [instFact, mapFact, privateFact] using congrArg Fact.signature actual
  obtain ⟨ruleId, fresh, shape, _, _⟩ := valid.2.2.2.2.2.2.2.2 rule member template selected (Or.inl signature)
  rcases shape with privateShape | publicShape
  · obtain ⟨allocated, present, value⟩ := assigned_name assignment fresh
    rw [privateShape, instantiate_private value] at actual
    have same : allocated = name := by simpa [privateFact] using congrArg Fact.arguments actual
    exact ⟨same ▸ present, ruleId⟩
  · have impossible := congrArg Fact.signature actual
    simp only [publicShape, instFact, mapFact, privateFact, publicFact] at impossible
    exact False.elim (valid.1 impossible.symm)

structure Invariant (registration : Registration) (state : State MessageTheoryV4.Term) : Prop where
  exposureUsed : ∀ term ∈ state.knowledge, ∀ name ∈ exposure term, name ∈ state.usedNames
  privateUsed : ∀ name, privateFact registration (.freshName name) ∈ state.persistent → name ∈ state.usedNames
  secret : ∀ name, privateFact registration (.freshName name) ∈ state.persistent →
    ∀ term ∈ state.knowledge, name ∉ exposure term

theorem initial_invariant (registration : Registration) : Invariant registration (initialState _) := by
  constructor <;> simp [initialState]

theorem step_invariant (valid : Valid rules registration)
    (outputs : ∀ rule ∈ rules, ∀ term ∈ rule.outputs, outputB registration rule term = true)
    (old : Invariant registration before) (step : Step sourceAlgebra rules before events after) :
    Invariant registration after := by
  cases step with
  | fire rule valuation before remainder names member linear persistent guards inputs ground assignment distinct unused =>
    refine ⟨?_, ?_, ?_⟩
    · intro term present name visible
      rcases List.mem_append.mp present with added | earlier
      · obtain ⟨template, selected, rfl⟩ := List.mem_map.mp added
        rcases output_exposure (outputs rule member template selected) assignment inputs name visible with allocated | reused
        · exact List.mem_append_left _ allocated.1
        · obtain ⟨prior, known, exposed⟩ := reused
          exact List.mem_append_right _ (old.exposureUsed prior known name exposed)
      · exact List.mem_append_right _ (old.exposureUsed term earlier name visible)
    · intro name present
      rcases List.mem_append.mp present with added | earlier
      · obtain ⟨template, selected, actual⟩ := List.mem_map.mp added
        exact List.mem_append_left _ (added_private_allocation valid member selected assignment actual).1
      · exact List.mem_append_right _ (old.privateUsed name earlier)
    · intro name present term known visible
      rcases List.mem_append.mp present with added | earlier
      · obtain ⟨template, selected, actual⟩ := List.mem_map.mp added
        obtain ⟨allocated, ruleId⟩ := added_private_allocation valid member selected assignment actual
        rcases List.mem_append.mp known with addedKnown | earlierKnown
        · obtain ⟨output, outputMember, rfl⟩ := List.mem_map.mp addedKnown
          rcases output_exposure (outputs rule member output outputMember) assignment inputs name visible with fresh | reused
          · exact fresh.2 ruleId
          · obtain ⟨prior, known, exposed⟩ := reused
            exact unused name allocated (old.exposureUsed prior known name exposed)
        · exact unused name allocated (old.exposureUsed term earlierKnown name visible)
      · rcases List.mem_append.mp known with addedKnown | earlierKnown
        · obtain ⟨output, outputMember, rfl⟩ := List.mem_map.mp addedKnown
          rcases output_exposure (outputs rule member output outputMember) assignment inputs name visible with allocated | reused
          · exact unused name allocated.1 (old.privateUsed name earlier)
          · obtain ⟨prior, known, exposed⟩ := reused
            exact old.secret name earlier prior known exposed
        · exact old.secret name earlier term earlierKnown visible
  | attackerFresh before name unused =>
    refine ⟨?_, ?_, ?_⟩
    · intro term present candidate visible
      rcases List.mem_cons.mp present with rfl | earlier
      · have same : candidate = name := by simpa [sourceAlgebra, exposure, normalize, exposed] using visible
        exact same.symm ▸ List.mem_cons_self
      · exact List.mem_cons_of_mem _ (old.exposureUsed term earlier candidate visible)
    · intro candidate present
      exact List.mem_cons_of_mem _ (old.privateUsed candidate present)
    · intro candidate present term known visible
      rcases List.mem_cons.mp known with rfl | earlier
      · have same : candidate = name := by simpa [sourceAlgebra, exposure, normalize, exposed] using visible
        exact unused (same ▸ old.privateUsed candidate present)
      · exact old.secret candidate present term earlier visible

theorem run_invariant (valid : Valid rules registration)
    (outputs : ∀ rule ∈ rules, ∀ term ∈ rule.outputs, outputB registration rule term = true)
    (run : Run sourceAlgebra rules before trace after) (old : Invariant registration before) :
    Invariant registration after := by
  induction run with
  | nil => exact old
  | cons step _ ih => exact ih (step_invariant valid outputs old step)

theorem checked_invariant (checked : checkB rules registration = true)
    (run : Run sourceAlgebra rules (initialState _) trace after) : Invariant registration after :=
  run_invariant (checkB_sound checked).1 (checkB_sound checked).2 run (initial_invariant _)

theorem registered_private_not_deducible (checked : checkB rules registration = true)
    (run : Run sourceAlgebra rules (initialState _) trace after)
    (present : privateFact registration (.freshName name) ∈ after.persistent) :
    ¬ DY sourceAlgebra after.knowledge (.freshName name) :=
  private_not_deducible ((checked_invariant checked run).secret name present)

theorem target_registered_private_not_deducible
    (checked : checkB (candidate.map (mapRule decode)) registration = true)
    (run : Run targetAlgebra candidate (initialState _) trace after)
    (present : privateFact registration (.freshName name) ∈ (mapState decode after).persistent) :
    ¬ DY targetAlgebra after.knowledge (.freshConst name) := by
  have invariant := checked_invariant checked (map_run decode_hom run)
  apply target_private_not_deducible
  intro term member
  exact invariant.secret name present (decode term) (List.mem_map.mpr ⟨term,member,rfl⟩)

end SylphTRFormal.KeySecrecyV6

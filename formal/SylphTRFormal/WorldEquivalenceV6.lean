import SylphTRFormal.SourceAtomicV5

/-! Rebase real MSR executions across multiset serializations. Permutations
retain multiplicity, ordered fact arguments and event batch boundaries. -/
namespace SylphTRFormal.WorldEquivalenceV6
open CanonicalTraceV4 AdversaryV4 MessageTheoryV4

structure Equivalent (left right : State α) : Prop where
  linear : left.linear.Perm right.linear
  persistent : left.persistent.Perm right.persistent
  knowledge : left.knowledge.Perm right.knowledge
  names : left.usedNames.Perm right.usedNames

theorem equivalent_refl (state : State α) : Equivalent state state :=
  ⟨.refl _, .refl _, .refl _, .refl _⟩

theorem equivalent_symm (same : Equivalent left right) : Equivalent right left :=
  ⟨same.linear.symm, same.persistent.symm, same.knowledge.symm, same.names.symm⟩

theorem equivalent_trans (first : Equivalent left middle) (second : Equivalent middle right) :
    Equivalent left right :=
  ⟨first.linear.trans second.linear, first.persistent.trans second.persistent,
    first.knowledge.trans second.knowledge, first.names.trans second.names⟩

theorem equivalent_map (f : α → β) (same : Equivalent left right) :
    Equivalent (mapState f left) (mapState f right) :=
  ⟨same.linear.map (mapFact f), same.persistent.map (mapFact f),
    same.knowledge.map f, same.names⟩

theorem of_atomic_world (same : SourceAtomicV5.SameWorld left right) : Equivalent left right := by
  rcases same with ⟨linear, persistent, names, knowledge⟩
  exact ⟨by rw [linear], by rw [persistent], knowledge, by rw [names]⟩

theorem deduction_mono (members : ∀ t ∈ left, t ∈ right) (derived : DY a left t) : DY a right t := by
  induction derived with
  | known member => exact .known (members _ member)
  | publicName n => exact .publicName n
  | truth => exact .truth
  | pair _ _ ix iy => exact .pair ix iy
  | left _ ih => exact .left ih
  | right _ ih => exact .right ih
  | first _ ih => exact .first ih
  | second _ ih => exact .second ih
  | pk _ ih => exact .pk ih
  | sign _ _ ix iy => exact .sign ix iy
  | mac _ _ ix iy => exact .mac ix iy
  | verify _ _ _ ix iy iz => exact .verify ix iy iz
  | equation _ equal ih => exact .equation ih equal

theorem fresh_assignment_permute (permutation : left.Perm right)
    (assignment : AssignsFresh valuation freshName left names) :
    ∃ alternate, AssignsFresh valuation freshName right alternate ∧ names.Perm alternate := by
  induction permutation generalizing names with
  | nil => cases assignment; exact ⟨[], .nil, .nil⟩
  | cons binder permutation ih =>
    cases assignment with
    | cons value rest =>
      obtain ⟨remaining, assigned, related⟩ := ih rest
      exact ⟨_ :: remaining, .cons value assigned, related.cons _⟩
  | swap first second rest =>
    cases assignment with
    | cons firstValue remaining =>
      cases remaining with
      | cons secondValue assigned =>
        exact ⟨_, .cons secondValue (.cons firstValue assigned), .swap _ _ _⟩
  | trans first second ih₁ ih₂ =>
    obtain ⟨middle, assigned, related⟩ := ih₁ assignment
    obtain ⟨last, final, permutation⟩ := ih₂ assigned
    exact ⟨last, final, related.trans permutation⟩

theorem step_rebase (same : Equivalent before alternate)
    (step : Step algebra rules before events after) :
    ∃ next, Step algebra rules alternate events next ∧ Equivalent after next := by
  cases step with
  | fire rule valuation before remainder names member linear persistent guards inputs ground assignment distinct unused =>
    refine ⟨_, .fire rule valuation alternate remainder names member
      (same.linear.symm.trans linear) ?_ guards ?_ ground assignment distinct ?_, ?_⟩
    · intro fact present
      exact same.persistent.mem_iff.mp (persistent fact present)
    · intro term present
      exact deduction_mono (fun _ mem => same.knowledge.mem_iff.mp mem) (inputs term present)
    · intro name present used
      exact unused name present (same.names.mem_iff.mpr used)
    · exact ⟨.refl _, same.persistent.append_left _, same.knowledge.append_left _, same.names.append_left _⟩
  | attackerFresh before name unused =>
    refine ⟨_, .attackerFresh alternate name ?_, ?_⟩
    · intro used
      exact unused (same.names.mem_iff.mpr used)
    · exact ⟨same.linear, same.persistent, same.knowledge.cons _, same.names.cons _⟩

inductive BatchEquivalent : List (List (Fact α)) → List (List (Fact α)) → Prop
  | nil : BatchEquivalent [] []
  | cons : left.Perm right → BatchEquivalent rest remaining →
      BatchEquivalent (left :: rest) (right :: remaining)

theorem batch_equivalent_refl (trace : List (List (Fact α))) : BatchEquivalent trace trace := by
  induction trace with
  | nil => exact .nil
  | cons batch rest ih => exact .cons (.refl _) ih

theorem batch_equivalent_trans (first : BatchEquivalent left middle)
    (second : BatchEquivalent middle right) : BatchEquivalent left right := by
  induction first generalizing right with
  | nil => cases second; exact .nil
  | cons head tail ih =>
    cases second with
    | cons next rest => exact .cons (head.trans next) (ih rest)

theorem run_rebase (same : Equivalent before alternate)
    (run : Run algebra rules before trace after) :
    ∃ next, Run algebra rules alternate trace next ∧ Equivalent after next := by
  induction run generalizing alternate with
  | nil state => exact ⟨alternate, .nil _, same⟩
  | cons step _ ih =>
    obtain ⟨middle, first, related⟩ := step_rebase same step
    obtain ⟨last, rest, final⟩ := ih related
    exact ⟨last, .cons first rest, final⟩

inductive AtomicStep (programs : List SourceAtomicV5.Program) :
    State MessageTheoryV4.Term → List (Fact MessageTheoryV4.Term) → State MessageTheoryV4.Term → Prop
  | block (program : SourceAtomicV5.Program) (member : program ∈ programs)
      (execution : SourceAtomicV5.Execution program valuation before events after) :
      AtomicStep programs before events after
  | attackerFresh (before : State MessageTheoryV4.Term) (name : Nat) (unused : name ∉ before.usedNames) :
      AtomicStep programs before []
        ⟨before.linear, before.persistent, .freshName name :: before.knowledge, name :: before.usedNames⟩

inductive AtomicRun (programs : List SourceAtomicV5.Program) :
    State MessageTheoryV4.Term → List (List (Fact MessageTheoryV4.Term)) → State MessageTheoryV4.Term → Prop
  | nil (state) : AtomicRun programs state [] state
  | cons : AtomicStep programs before events middle → AtomicRun programs middle trace after →
      AtomicRun programs before (events :: trace) after

def Checked (programs : List SourceAtomicV5.Program) (candidate : List (Rule TargetTerm)) : Prop :=
  ∀ program ∈ programs, ∃ rule ∈ candidate,
    SourceAtomicV5.checkB program (mapRule decode rule) = true

theorem atomic_step_simulates (checked : Checked programs candidate)
    (same : Equivalent (mapState encode before) alternate)
    (step : AtomicStep programs before events after) :
    ∃ batch next, Step targetAlgebra candidate alternate batch next ∧
      (events.map (mapFact encode)).Perm batch ∧ Equivalent (mapState encode after) next := by
  cases step with
  | block program member execution =>
    obtain ⟨rule, present, valid⟩ := checked program member
    obtain ⟨batch, next, fired, observations, world⟩ :=
      SourceAtomicV5.checked_execution_in_candidate valid present execution
    obtain ⟨rebased, actual, related⟩ := step_rebase same fired
    exact ⟨batch, rebased, actual, observations, equivalent_trans (of_atomic_world world) related⟩
  | attackerFresh before name unused =>
    have fired := Step.attackerFresh (a := targetAlgebra) (rules := candidate) (mapState encode before) name unused
    obtain ⟨next, actual, related⟩ := step_rebase same fired
    exact ⟨[], next, actual, .refl _, related⟩

theorem atomic_run_simulates (checked : Checked programs candidate)
    (same : Equivalent (mapState encode before) alternate)
    (run : AtomicRun programs before trace after) :
    ∃ targetTrace next, Run targetAlgebra candidate alternate targetTrace next ∧
      BatchEquivalent (mapTrace encode trace) targetTrace ∧ Equivalent (mapState encode after) next := by
  induction run generalizing alternate with
  | nil state => exact ⟨[], alternate, .nil _, .nil, same⟩
  | cons step _ ih =>
    obtain ⟨batch, middle, fired, observations, world⟩ := atomic_step_simulates checked same step
    obtain ⟨rest, next, remaining, trace, final⟩ := ih world
    exact ⟨batch :: rest, next, .cons fired remaining, .cons observations trace, final⟩

theorem atomic_safety_transfer
    (sourceProperty : List (List (Fact MessageTheoryV4.Term)) → Prop)
    (targetProperty : List (List (Fact TargetTerm)) → Prop)
    (checked : Checked programs candidate)
    (targetSafe : ∀ trace after, Run targetAlgebra candidate (initialState _) trace after → targetProperty trace)
    (propertyRespects : ∀ source target, BatchEquivalent (mapTrace encode source) target →
      targetProperty target → sourceProperty source)
    (run : AtomicRun programs (initialState _) trace after) : sourceProperty trace := by
  obtain ⟨targetTrace, next, actual, observations, _⟩ :=
    atomic_run_simulates checked (equivalent_refl _) run
  exact propertyRespects _ _ observations (targetSafe _ _ actual)

end SylphTRFormal.WorldEquivalenceV6

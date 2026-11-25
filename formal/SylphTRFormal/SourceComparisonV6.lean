import SylphTRFormal.SourceStatefulV6

/-! Local semantics of the restored comparison in the existing V6 interpreter.
It appends an equality event and guard over the current bindings, preserves
resources/knowledge/verification records, and does not claim authentication. -/
namespace SylphTRFormal.SourceComparisonV6
open MessageTheoryV4 SourceStatefulV6

def restored (p : Program) (s : Effect) (left right : MessageTheoryV4.Term) : Effect :=
  {s with core := {s.core with
    events := s.core.events ++ [⟨p.base.equality, [left, right]⟩]
    guards := s.core.guards ++ [(left, right)]}}

theorem evaluate_comparison (p : Program) (valuation : Nat → MessageTheoryV4.Term)
    (s : Effect) (leftRef rightRef : Nat) (left right : MessageTheoryV4.Term)
    (hl : SourceAtomicV5.lookup s.core.locals leftRef = some left)
    (hr : SourceAtomicV5.lookup s.core.locals rightRef = some right) :
    evalOp p valuation (.core (.compare leftRef rightRef)) s = some (restored p s left right) := by
  simp [evalOp, SourceAtomicV5.evalOp, hl, hr, restored]

theorem comparison_keeps_bindings_and_resources (p : Program) (s : Effect) (left right : MessageTheoryV4.Term) :
    (restored p s left right).core.locals = s.core.locals ∧
    (restored p s left right).core.verified = s.core.verified ∧
    (restored p s left right).core.inputs = s.core.inputs ∧
    (restored p s left right).core.outputs = s.core.outputs ∧
    (restored p s left right).core.required = s.core.required ∧
    (restored p s left right).linearPremises = s.linearPremises ∧
    (restored p s left right).linearConclusions = s.linearConclusions ∧
    (restored p s left right).persistentConclusions = s.persistentConclusions ∧
    (restored p s left right).freshBinders = s.freshBinders := by
  simp [restored]

theorem restored_guards_iff (p : Program) (s : Effect) (left right : MessageTheoryV4.Term) :
    (∀ pair ∈ (restored p s left right).core.guards, EqualModulo pair.1 pair.2) ↔
    (∀ pair ∈ s.core.guards, EqualModulo pair.1 pair.2) ∧ EqualModulo left right := by
  constructor
  · intro h
    constructor
    · intro pair hp
      exact h pair (by simp [restored, hp])
    · exact h (left, right) (by simp [restored])
  · rintro ⟨h, heq⟩ pair hp
    have member : pair ∈ s.core.guards ∨ pair = (left, right) := by
      simpa only [restored, List.mem_append, List.mem_singleton] using hp
    rcases member with old | same
    · exact h pair old
    · simpa [same] using heq

theorem unequal_current_bindings_block (p : Program) (s : Effect) (left right : MessageTheoryV4.Term)
    (hne : ¬ EqualModulo left right) :
    ¬ (∀ pair ∈ (restored p s left right).core.guards, EqualModulo pair.1 pair.2) := by
  intro h
  exact hne ((restored_guards_iff p s left right).mp h).2

end SylphTRFormal.SourceComparisonV6

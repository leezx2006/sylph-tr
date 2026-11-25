import SylphTRFormal.SourceStatefulV6

/-! A sufficient executable witness checker. Network inputs must already be
known; the general source semantics still admits all DY derivations. No finite
execution or known-input check is promoted to a universal safety result. -/
namespace SylphTRFormal.ConcreteExecutionV6
open CanonicalTraceV4 MessageTheoryV4 AdversaryV4 SourceStatefulV6

def valuation (bindings : List (Nat × MessageTheoryV4.Term)) (binder : Nat) : MessageTheoryV4.Term :=
  (SourceAtomicV5.lookup bindings binder).getD (.publicName 0)

def groundB (bindings : List (Nat × MessageTheoryV4.Term)) : Bool :=
  bindings.all (fun pair => decide (variables pair.2 = []))

theorem lookup_member (selected : SourceAtomicV5.lookup bindings binder = some value) :
    (binder, value) ∈ bindings := by
  induction bindings with
  | nil => simp [SourceAtomicV5.lookup] at selected
  | cons pair rest ih =>
    rcases pair with ⟨key, term⟩
    by_cases same : key = binder
    · simp [SourceAtomicV5.lookup, same] at selected
      subst key; cases selected; exact .head _
    · exact List.mem_cons_of_mem _ (ih (by simpa [SourceAtomicV5.lookup, same] using selected))

theorem valuation_ground (checked : groundB bindings = true) (binder : Nat) :
    variables (valuation bindings binder) = [] := by
  cases selected : SourceAtomicV5.lookup bindings binder with
  | none => simp [valuation, selected, variables]
  | some value =>
    have present := lookup_member selected
    have grounded := of_decide_eq_true ((List.all_eq_true.mp checked) _ present)
    simpa only [valuation, selected, Option.getD_some] using grounded

def assignmentB (bindings : List (Nat × MessageTheoryV4.Term)) : List Nat → List Nat → Bool
  | [], [] => true
  | binder :: rest, name :: remaining =>
      decide (valuation bindings binder = .freshName name) && assignmentB bindings rest remaining
  | _, _ => false

theorem assignment_sound (checked : assignmentB bindings binders names = true) :
    AssignsFresh (valuation bindings) MessageTheoryV4.Term.freshName binders names := by
  induction binders generalizing names with
  | nil => cases names <;> simp_all [assignmentB]; exact .nil
  | cons binder rest ih =>
    cases names with
    | nil => simp [assignmentB] at checked
    | cons name remaining =>
      simp only [assignmentB, Bool.and_eq_true, decide_eq_true_eq] at checked
      exact .cons checked.1 (ih checked.2)

def readyB (bindings : List (Nat × MessageTheoryV4.Term)) (before : State MessageTheoryV4.Term)
    (effect : Effect) (remainder : List (Fact MessageTheoryV4.Term)) (names : List Nat) : Bool :=
  groundB bindings &&
  (effect.core.required.all (fun fact => decide (SourceAtomicV5.normalizeFact fact ∈ before.persistent)) &&
  (effect.core.inputs.all (fun message => decide (normalize message ∈ before.knowledge)) &&
  (effect.core.guards.all (fun pair => decide (EqualModulo pair.1 pair.2)) &&
  (decide (before.linear.Perm (effect.linearPremises.map SourceAtomicV5.normalizeFact ++ remainder)) &&
  (assignmentB bindings effect.freshBinders names &&
  (decide names.Nodup && names.all (fun name => decide (name ∉ before.usedNames))))))))

theorem ready_sound (checked : readyB bindings before effect remainder names = true) :
    Admissible (valuation bindings) before effect remainder names := by
  simp only [readyB, Bool.and_eq_true, List.all_eq_true, decide_eq_true_eq] at checked
  rcases checked with ⟨ground, persistent, inputs, guards, linear, assignment, distinct, unused⟩
  exact ⟨⟨valuation_ground ground, persistent, fun message member => .known (inputs message member), guards⟩,
    linear, assignment_sound assignment, distinct, unused⟩

def executionB (p : Program) (bindings : List (Nat × MessageTheoryV4.Term))
    (before : State MessageTheoryV4.Term) (events : List (Fact MessageTheoryV4.Term))
    (after : State MessageTheoryV4.Term) (remainder : List (Fact MessageTheoryV4.Term)) (names : List Nat) : Bool :=
  match evaluate p (valuation bindings) with
  | none => false
  | some effect => readyB bindings before effect remainder names &&
      decide (events = effect.core.events.map SourceAtomicV5.normalizeFact ∧ after = resultState before effect remainder names)

theorem execution_sound (checked : executionB p bindings before events after remainder names = true) :
    Execution p (valuation bindings) before events after := by
  cases evaluated : evaluate p (valuation bindings) with
  | none => simp [executionB, evaluated] at checked
  | some effect =>
    simp only [executionB, evaluated, Bool.and_eq_true, decide_eq_true_eq] at checked
    exact ⟨effect, remainder, names, evaluated, ready_sound checked.1, checked.2.1, checked.2.2⟩

end SylphTRFormal.ConcreteExecutionV6

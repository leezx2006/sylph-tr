import SylphTRFormal.SourceComparisonV6

/-! Local obligation restoration in the existing V6 operation semantics.
The contract's ordered references and the current bindings are explicit.
These results do not equate an erroneous parent with its correction, prove
JSON extraction, or establish official Tamarin/security semantics. -/
namespace SylphTRFormal.SourceRepairV13
open MessageTheoryV4 SourceStatefulV6

def rebuilt (s : Effect) (output : Nat) (message : MessageTheoryV4.Term) : Effect :=
  {s with core := {s.core with
    locals := (output, message) :: s.core.locals
    verified := s.core.verified.filter (fun ref => ref != output)}}

def buildCheck (operation : Op) (output : Nat) (fields : List Nat) : Bool :=
  operation == .core (.build output fields)

theorem build_check_sound (operation : Op) (output : Nat) (fields : List Nat)
    (checked : buildCheck operation output fields = true)
    (p : Program) (valuation : Nat → MessageTheoryV4.Term) (s : Effect)
    (values : List MessageTheoryV4.Term) (message : MessageTheoryV4.Term)
    (available : SourceAtomicV5.readRefs s.core.locals fields = some values)
    (packed : SourceAtomicV5.pack values = some message) :
    evalOp p valuation operation s = some (rebuilt s output message) := by
  have same : operation = .core (.build output fields) := by
    simpa [buildCheck] using checked
  subst operation
  simp [evalOp, SourceAtomicV5.evalOp, available, packed, rebuilt]

theorem rebuilt_binding (s : Effect) (output : Nat) (message : MessageTheoryV4.Term) :
    SourceAtomicV5.lookup (rebuilt s output message).core.locals output = some message := by
  simp [rebuilt, SourceAtomicV5.lookup]

theorem rebuilt_other_binding (s : Effect) (output ref : Nat) (message : MessageTheoryV4.Term)
    (different : output ≠ ref) :
    SourceAtomicV5.lookup (rebuilt s output message).core.locals ref =
      SourceAtomicV5.lookup s.core.locals ref := by
  simp [rebuilt, SourceAtomicV5.lookup, different]

theorem rebuilt_invalidates_old_verification (s : Effect) (output : Nat)
    (message : MessageTheoryV4.Term) :
    output ∉ (rebuilt s output message).core.verified := by
  simp [rebuilt]

theorem rebuilt_keeps_observations_and_resources (s : Effect) (output : Nat)
    (message : MessageTheoryV4.Term) :
    (rebuilt s output message).core.required = s.core.required ∧
    (rebuilt s output message).core.inputs = s.core.inputs ∧
    (rebuilt s output message).core.outputs = s.core.outputs ∧
    (rebuilt s output message).core.events = s.core.events ∧
    (rebuilt s output message).core.guards = s.core.guards ∧
    (rebuilt s output message).linearPremises = s.linearPremises ∧
    (rebuilt s output message).linearConclusions = s.linearConclusions ∧
    (rebuilt s output message).persistentConclusions = s.persistentConclusions ∧
    (rebuilt s output message).freshBinders = s.freshBinders := by
  simp [rebuilt]

theorem build_then_compare (p : Program) (valuation : Nat → MessageTheoryV4.Term)
    (s : Effect) (output rightRef : Nat) (fields : List Nat)
    (values : List MessageTheoryV4.Term) (message right : MessageTheoryV4.Term)
    (available : SourceAtomicV5.readRefs s.core.locals fields = some values)
    (packed : SourceAtomicV5.pack values = some message)
    (different : output ≠ rightRef)
    (rightBound : SourceAtomicV5.lookup s.core.locals rightRef = some right) :
    evalOps p valuation [.core (.build output fields), .core (.compare output rightRef)] s =
      some (SourceComparisonV6.restored p (rebuilt s output message) message right) := by
  have build := build_check_sound (.core (.build output fields)) output fields (by simp [buildCheck])
    p valuation s values message available packed
  have compare := SourceComparisonV6.evaluate_comparison p valuation (rebuilt s output message)
    output rightRef message right (rebuilt_binding s output message)
    (by simpa [rebuilt_other_binding s output rightRef message different] using rightBound)
  simp [evalOps, build, compare]

theorem composed_guard_obligation (p : Program) (s : Effect) (output : Nat)
    (message right : MessageTheoryV4.Term) :
    (∀ pair ∈ (SourceComparisonV6.restored p (rebuilt s output message) message right).core.guards,
      EqualModulo pair.1 pair.2) ↔
    (∀ pair ∈ s.core.guards, EqualModulo pair.1 pair.2) ∧ EqualModulo message right := by
  simpa [rebuilt] using SourceComparisonV6.restored_guards_iff p (rebuilt s output message) message right

theorem failed_comparison_blocks (p : Program) (s : Effect) (output : Nat)
    (message right : MessageTheoryV4.Term) (mismatch : ¬ EqualModulo message right) :
    ¬ (∀ pair ∈ (SourceComparisonV6.restored p (rebuilt s output message) message right).core.guards,
      EqualModulo pair.1 pair.2) := by
  intro enabled
  exact mismatch ((composed_guard_obligation p s output message right).mp enabled).2

end SylphTRFormal.SourceRepairV13

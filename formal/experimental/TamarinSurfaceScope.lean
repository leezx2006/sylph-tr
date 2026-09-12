/-!
A finite, executable scope condition for dependencies extracted from generated
Tamarin rules. Variables are represented by stable natural-number slots.

This module proves the checker it defines; it does not prove that the Python
surface parser matches Tamarin's official parser or substitution semantics.
-/
set_option autoImplicit false
namespace SylphTRFormal.TamarinSurfaceScope

structure BindingScope where
  name : Nat
  dependencies : List Nat
  deriving DecidableEq, Repr

structure RuleScope where
  premiseBound : List Nat
  bindings : List BindingScope
  actionUses : List Nat
  conclusionUses : List Nat
  deriving DecidableEq, Repr

def containsAll (available required : List Nat) : Bool :=
  required.all available.contains

def extendBindings : List Nat → List BindingScope → Option (List Nat)
  | available, [] => some available
  | available, binding :: rest =>
      if containsAll available binding.dependencies then
        extendBindings (binding.name :: available) rest
      else none

def scopeCheck (rule : RuleScope) : Bool :=
  match extendBindings rule.premiseBound rule.bindings with
  | none => false
  | some available =>
      containsAll available (rule.actionUses ++ rule.conclusionUses)

theorem containsAll_eq_true_iff (available required : List Nat) :
    containsAll available required = true ↔
      ∀ v, v ∈ required → v ∈ available := by
  induction required with
  | nil => simp [containsAll]
  | cons first rest ih =>
      simp [containsAll]

theorem scope_check_sound (rule : RuleScope) (accepted : scopeCheck rule = true) :
    ∃ available,
      extendBindings rule.premiseBound rule.bindings = some available ∧
      containsAll available (rule.actionUses ++ rule.conclusionUses) = true := by
  unfold scopeCheck at accepted
  cases result : extendBindings rule.premiseBound rule.bindings with
  | none => simp [result] at accepted
  | some available =>
      simp [result] at accepted
      exact ⟨available, rfl, accepted⟩

end SylphTRFormal.TamarinSurfaceScope

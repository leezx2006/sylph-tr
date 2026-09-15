/-!
Finite substitution semantics for the constructor-term surface extracted from
generated Tamarin rules. This proves facts about this executable model only;
it does not identify it with Tamarin's official term algebra, unifier, equation
theories, premise matching, or multiset-rewrite semantics.
-/
set_option autoImplicit false
namespace SylphTRFormal.TamarinSurfaceSubstitution

inductive GroundTerm where
  | atom : Nat → GroundTerm
  | app0 : Nat → GroundTerm
  | app1 : Nat → GroundTerm → GroundTerm
  | app2 : Nat → GroundTerm → GroundTerm → GroundTerm
  | app3 : Nat → GroundTerm → GroundTerm → GroundTerm → GroundTerm
  deriving DecidableEq, Repr

inductive SurfaceTerm where
  | variable : Nat → SurfaceTerm
  | atom : Nat → SurfaceTerm
  | app0 : Nat → SurfaceTerm
  | app1 : Nat → SurfaceTerm → SurfaceTerm
  | app2 : Nat → SurfaceTerm → SurfaceTerm → SurfaceTerm
  | app3 : Nat → SurfaceTerm → SurfaceTerm → SurfaceTerm → SurfaceTerm
  deriving DecidableEq, Repr

abbrev Substitution := List (Nat × GroundTerm)

def lookup : Nat → Substitution → Option GroundTerm
  | _, [] => none
  | slot, (candidate, value) :: rest =>
      if slot = candidate then some value else lookup slot rest

def instantiateTerm (substitution : Substitution) (term : SurfaceTerm) : Option GroundTerm :=
  match term with
  | .variable slot => lookup slot substitution
  | .atom atom => some (.atom atom)
  | .app0 symbol => some (.app0 symbol)
  | .app1 symbol first => do
      let groundedFirst ← instantiateTerm substitution first
      pure (.app1 symbol groundedFirst)
  | .app2 symbol first second => do
      let groundedFirst ← instantiateTerm substitution first
      let groundedSecond ← instantiateTerm substitution second
      pure (.app2 symbol groundedFirst groundedSecond)
  | .app3 symbol first second third => do
      let groundedFirst ← instantiateTerm substitution first
      let groundedSecond ← instantiateTerm substitution second
      let groundedThird ← instantiateTerm substitution third
      pure (.app3 symbol groundedFirst groundedSecond groundedThird)

structure BindingTerm where
  name : Nat
  term : SurfaceTerm
  deriving DecidableEq, Repr

structure RuleTerms where
  bindings : List BindingTerm
  actionTerms : List SurfaceTerm
  conclusionTerms : List SurfaceTerm
  deriving DecidableEq, Repr

def applyBindings : Substitution → List BindingTerm → Option Substitution
  | substitution, [] => some substitution
  | substitution, binding :: rest => do
      let grounded ← instantiateTerm substitution binding.term
      applyBindings ((binding.name, grounded) :: substitution) rest

def instantiateRule (premise : Substitution) (rule : RuleTerms) :
    Option (List GroundTerm × List GroundTerm) := do
  let substitution ← applyBindings premise rule.bindings
  let actions ← rule.actionTerms.mapM (instantiateTerm substitution)
  let conclusions ← rule.conclusionTerms.mapM (instantiateTerm substitution)
  pure (actions, conclusions)

theorem instantiate_rule_sound (premise : Substitution) (rule : RuleTerms)
    (accepted : (instantiateRule premise rule).isSome = true) :
    ∃ actions conclusions,
      instantiateRule premise rule = some (actions, conclusions) := by
  cases result : instantiateRule premise rule with
  | none => simp [result] at accepted
  | some pair =>
      rcases pair with ⟨actions, conclusions⟩
      exact ⟨actions, conclusions, rfl⟩

end SylphTRFormal.TamarinSurfaceSubstitution

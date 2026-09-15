import TamarinSurfaceScope

set_option autoImplicit false
namespace SylphTRFormal.TamarinSurfaceScopeTests
open TamarinSurfaceScope

def validRule : RuleScope := {
  premiseBound := [0, 1]
  bindings := [⟨2, [0]⟩, ⟨3, [1, 2]⟩]
  actionUses := [0, 3]
  conclusionUses := [3]
}

example : scopeCheck validRule = true := by decide
example : ∃ available,
    extendBindings validRule.premiseBound validRule.bindings = some available ∧
      containsAll available (validRule.actionUses ++ validRule.conclusionUses) = true :=
  scope_check_sound validRule (by decide)

def forwardReference : RuleScope := {
  premiseBound := [0]
  bindings := [⟨1, [2]⟩, ⟨2, [0]⟩]
  actionUses := []
  conclusionUses := [1]
}

def unboundConclusion : RuleScope := {
  premiseBound := [0]
  bindings := []
  actionUses := []
  conclusionUses := [99]
}

example : scopeCheck forwardReference = false := by decide
example : scopeCheck unboundConclusion = false := by decide

#print axioms scope_check_sound
end SylphTRFormal.TamarinSurfaceScopeTests

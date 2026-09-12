import TamarinSurfaceSubstitution

set_option autoImplicit false
namespace SylphTRFormal.TamarinSurfaceSubstitutionTests
open TamarinSurfaceSubstitution

def premise : Substitution := [(0, .atom 10), (1, .atom 11)]

def validRule : RuleTerms := {
  bindings := [
    ⟨2, .app2 20 (.atom 30) (.variable 0)⟩,
    ⟨3, .app2 21 (.variable 2) (.variable 1)⟩
  ]
  actionTerms := [.variable 3]
  conclusionTerms := [.app1 22 (.variable 3)]
}

example : instantiateRule premise validRule = some (
    [.app2 21 (.app2 20 (.atom 30) (.atom 10)) (.atom 11)],
    [.app1 22 (.app2 21 (.app2 20 (.atom 30) (.atom 10)) (.atom 11))]
  ) := by decide

example : (instantiateRule [] validRule).isNone = true := by decide

example : ∃ actions conclusions,
    instantiateRule premise validRule = some (actions, conclusions) :=
  instantiate_rule_sound premise validRule (by decide)

#print axioms instantiate_rule_sound
end SylphTRFormal.TamarinSurfaceSubstitutionTests

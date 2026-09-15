import TamarinSurfaceRuleExecution

set_option autoImplicit false
namespace SylphTRFormal.TamarinSurfaceRuleExecutionTests
open TamarinSurfaceSubstitution
open TamarinSurfaceRuleExecution

def linearPattern : SurfaceFact :=
  ⟨false, 10, [.variable 0, .variable 0]⟩

def persistentPattern : SurfaceFact :=
  ⟨true, 11, [.variable 1]⟩

def matchingLinear : GroundFact :=
  ⟨false, 10, [.atom 20, .atom 20]⟩

def mismatchingRepeatedVariable : GroundFact :=
  ⟨false, 10, [.atom 20, .atom 21]⟩

def matchingPersistent : GroundFact :=
  ⟨true, 11, [.atom 30]⟩

def conclusionFact : SurfaceFact :=
  ⟨false, 12, [.app2 40 (.variable 0) (.variable 1)]⟩

def validRule : SurfaceRule := {
  premises := [linearPattern, persistentPattern]
  bindings := [⟨2, .app2 41 (.variable 0) (.variable 1)⟩]
  actions := [⟨false, 13, [.variable 2]⟩]
  conclusions := [conclusionFact]
}

def validPool : FactPool := [matchingLinear, matchingPersistent]

example : (matchFact [] linearPattern matchingLinear).isSome = true := by decide

example : (matchFact [] linearPattern mismatchingRepeatedVariable).isNone = true := by decide

example : (matchFact [] linearPattern
    ⟨true, 10, [.atom 20, .atom 20]⟩).isNone = true := by decide

example : (matchFact [] linearPattern
    ⟨false, 99, [.atom 20, .atom 20]⟩).isNone = true := by decide

example : (matchFact [] linearPattern
    ⟨false, 10, [.atom 20]⟩).isNone = true := by decide

example : (executeRule validPool validRule).isSome = true := by decide

example : executeRule validPool validRule = some {
    substitution := [
      (2, .app2 41 (.atom 20) (.atom 30)),
      (1, .atom 30),
      (0, .atom 20)
    ]
    actions := [⟨false, 13, [.app2 41 (.atom 20) (.atom 30)]⟩]
    produced := [⟨false, 12, [.app2 40 (.atom 20) (.atom 30)]⟩]
    nextPool := [matchingPersistent,
      ⟨false, 12, [.app2 40 (.atom 20) (.atom 30)]⟩]
  } := by decide

def repeatedLinearRule : SurfaceRule := {
  premises := [linearPattern, linearPattern]
  bindings := []
  actions := []
  conclusions := []
}

def repeatedPersistentRule : SurfaceRule := {
  premises := [persistentPattern, persistentPattern]
  bindings := []
  actions := []
  conclusions := []
}

example : (executeRule [matchingLinear] repeatedLinearRule).isNone = true := by decide

example : (executeRule [matchingPersistent] repeatedPersistentRule).isSome = true := by decide

example : (executeRule [matchingPersistent] validRule).isNone = true := by decide

example : ∃ result, executeRule validPool validRule = some result :=
  execute_rule_sound validPool validRule (by decide)

example : ∀ substitution remaining,
    selectPremise [] persistentPattern validPool = some (substitution, remaining) →
    remaining.length = validPool.length := by
  intro substitution remaining accepted
  exact select_premise_persistent_length [] substitution persistentPattern validPool
    remaining (by decide) accepted

example : ∀ substitution remaining,
    selectPremise [] linearPattern validPool = some (substitution, remaining) →
    remaining.length + 1 = validPool.length := by
  intro substitution remaining accepted
  exact select_premise_linear_length [] substitution linearPattern validPool
    remaining (by decide) accepted

#print axioms match_fact_header_sound
#print axioms select_premise_persistent_length
#print axioms select_premise_linear_length
#print axioms execute_rule_sound
end SylphTRFormal.TamarinSurfaceRuleExecutionTests

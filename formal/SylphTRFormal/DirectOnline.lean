import SylphTRFormal.Incremental
import SylphTRFormal.TamarinConstruction

namespace SylphTRFormal

/-!
  Concrete instantiation of the abstract incremental kernel at the proved
  direct-Tamarin hard boundary. Draft editing is intentionally outside this
  relation; each admitted step is one atomic checked rule commitment.
-/

inductive DirectBoundaryAction where
  | commit (fragment : RuleFragment)
  deriving DecidableEq, Repr

def directBoundaryStep
    (state : PartialTheory) : DirectBoundaryAction → Option PartialTheory
  | .commit fragment => commitRuleChecked state fragment

theorem directBoundaryStep_preserves
    (_invariant : PartialInvariant state)
    (stepped : directBoundaryStep state action = some next) :
    PartialInvariant next := by
  cases action with
  | commit fragment =>
      exact commitRuleChecked_preserves_invariant stepped

def emptyPartialTheory : PartialTheory where
  committedFacts := []
  binders := []
  sealedRules := []
  holes := 0
  openObligations := []

theorem empty_partial_theory_invariant :
    PartialInvariant emptyPartialTheory := by
  exact staticGoodB_sound (by decide)

def directIncrementalKernel :
    IncrementalKernel PartialTheory DirectBoundaryAction Theory where
  init := emptyPartialTheory
  step := directBoundaryStep
  invariant := PartialInvariant
  finish := finishChecked
  wellFormed := StaticGood
  initSafe := empty_partial_theory_invariant
  stepPreserves := directBoundaryStep_preserves
  finishSound := by
    intro state complete invariant finished
    exact finishChecked_sound finished

theorem direct_boundary_runs_preserve
    (initialInvariant : PartialInvariant initial)
    (run : Runs directBoundaryStep initial actions final) :
    PartialInvariant final := by
  exact runs_preserve_invariant directIncrementalKernel run initialInvariant

theorem direct_boundary_finish_sound
    (finished : finishChecked state = some theory) :
    StaticGood theory := by
  exact finishChecked_sound finished

theorem direct_generated_finish_sound
    (run : Runs directBoundaryStep emptyPartialTheory actions final)
    (finished : finishChecked final = some theory) :
    StaticGood theory := by
  exact constrained_generation_finish_sound
    directIncrementalKernel run finished

theorem direct_boundary_beam_inherits_safety
    (run : Runs directBoundaryStep emptyPartialTheory rankedActions final)
    (finished : finishChecked final = some theory) :
    StaticGood theory := by
  exact semantic_beam_inherits_safety
    directIncrementalKernel run finished

end SylphTRFormal

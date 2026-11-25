import SylphTRFormal.CanonicalTraceV4

/-! Rule inventory order is not an execution schedule. These results permit
permuting whole atomic rules only. They do not justify splitting a rule,
reordering operations inside a rule, or interpreting action-plan list order. -/
namespace SylphTRFormal.RuleSchedulingV4
open AdversaryV4 CanonicalTraceV4

theorem step_inventory_ext (same : ∀ r, r ∈ left ↔ r ∈ right)
    (step : Step a left before events after) : Step a right before events after := by
  cases step with
  | fire rule ρ before remainder names member linear persistent guards inputs ground assignment distinct unused =>
    exact .fire rule ρ before remainder names ((same _).mp member) linear persistent guards
      inputs ground assignment distinct unused
  | attackerFresh before name unused => exact .attackerFresh before name unused

theorem run_inventory_ext (same : ∀ r, r ∈ left ↔ r ∈ right)
    (run : Run a left before trace after) : Run a right before trace after := by
  induction run with
  | nil state => exact .nil _
  | cons step _ ih => exact .cons (step_inventory_ext same step) ih

theorem permutation_preserves_runs (permutation : left.Perm right) :
    Run a left before trace after ↔ Run a right before trace after :=
  ⟨run_inventory_ext (fun _ => permutation.mem_iff),
   run_inventory_ext (fun _ => permutation.mem_iff.symm)⟩

end SylphTRFormal.RuleSchedulingV4

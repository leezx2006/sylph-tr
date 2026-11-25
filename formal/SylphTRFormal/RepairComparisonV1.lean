import Std

/-! Exact insertion footprint over the actual encoded operation bytes. The
host must additionally bind the required bytes to a frozen comparison and run
the complete source/target checks. This is not equivalence with a faulty parent. -/
namespace SylphTRFormal.RepairComparisonV1

structure Step where
  header : List Nat
  operations : List (List Nat)
  deriving DecidableEq, Repr

def Corrected (before after : List Step) (index : Nat) (header required : List Nat)
    (front tail : List (List Nat)) : Prop :=
  before.take index = after.take index ∧
  before.drop (index + 1) = after.drop (index + 1) ∧
  before[index]? = some ⟨header, front ++ tail⟩ ∧
  after[index]? = some ⟨header, front ++ [required] ++ tail⟩ ∧
  required ≠ []

instance (before after index header required front tail) :
    Decidable (Corrected before after index header required front tail) :=
  inferInstanceAs (Decidable (_ ∧ _ ∧ _ ∧ _ ∧ _))

def check (before after : List Step) (index : Nat) (header required : List Nat)
    (front tail : List (List Nat)) : Bool :=
  decide (Corrected before after index header required front tail)

theorem check_reflects (before after index header required front tail) :
    check before after index header required front tail = true ↔
    Corrected before after index header required front tail := by
  simp [check]

theorem checked_keeps_other_steps (before after index header required front tail)
    (h : check before after index header required front tail = true) :
    before.take index = after.take index ∧ before.drop (index + 1) = after.drop (index + 1) := by
  have h := (check_reflects before after index header required front tail).mp h
  exact ⟨h.1, h.2.1⟩

theorem checked_restores_exact_operation (before after index header required front tail)
    (h : check before after index header required front tail = true) :
    before[index]? = some ⟨header, front ++ tail⟩ ∧
    after[index]? = some ⟨header, front ++ [required] ++ tail⟩ := by
  have h := (check_reflects before after index header required front tail).mp h
  exact ⟨h.2.2.1, h.2.2.2.1⟩

end SylphTRFormal.RepairComparisonV1

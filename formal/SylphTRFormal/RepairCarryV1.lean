import Std

namespace SylphTRFormal.RepairCarryV1

/-- Numeric encodings include the complete original operation bytes as payloads.
Only the two selected continuation operations have nonzero tags. -/
structure Step where
  identifier : Nat
  owner : Nat
  operations : List (List Nat)
  deriving DecidableEq, Repr

def selected (state : Nat) (op : List Nat) : Bool :=
  op.head? != some 0 && op[1]? == some state

def erase (state : Nat) (steps : List Step) : List Step :=
  steps.map fun step => { step with operations := step.operations.filter (fun op => !selected state op) }

def endpoints (state : Nat) (steps : List Step) : List (Nat × Nat × List Nat) :=
  steps.flatMap fun step =>
    (step.operations.filter (selected state)).map fun op => (step.identifier, step.owner, op)

abbrev Corrected (state owner producer consumer : Nat) (fields : List Nat)
    (before after : List Step) : Prop :=
  erase state after = before ∧
  endpoints state after =
    [(producer, owner, [1, state, owner] ++ fields),
     (consumer, owner, [2, state, owner] ++ fields)] ∧
  fields ≠ [] ∧ producer ≠ consumer

def check (state owner producer consumer : Nat) (fields : List Nat)
    (before after : List Step) : Bool :=
  decide (Corrected state owner producer consumer fields before after)

theorem check_reflects (state owner producer consumer : Nat) (fields : List Nat)
    (before after : List Step) :
    check state owner producer consumer fields before after = true ↔
      Corrected state owner producer consumer fields before after := by
  simp [check]

theorem checked_correction_preserves_original_operations
    (state owner producer consumer : Nat) (fields : List Nat) (before after : List Step)
    (h : check state owner producer consumer fields before after = true) :
    erase state after = before :=
  ((check_reflects state owner producer consumer fields before after).mp h).1

theorem checked_correction_carries_declared_ordered_payload
    (state owner producer consumer : Nat) (fields : List Nat) (before after : List Step)
    (h : check state owner producer consumer fields before after = true) :
    endpoints state after =
      [(producer, owner, [1, state, owner] ++ fields),
       (consumer, owner, [2, state, owner] ++ fields)] :=
  ((check_reflects state owner producer consumer fields before after).mp h).2.1

end SylphTRFormal.RepairCarryV1

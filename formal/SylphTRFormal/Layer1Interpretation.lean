import SylphTRFormal.Core

/-! A separate finite projection of first-layer interpretation. These results
do not establish source entailment or refinement of the Python implementation.
Identifiers and atomic locations are encoded as natural numbers. A production
JSON subtree write must first be expanded into its effective atomic locations.
-/
namespace SylphTRFormal.Layer1Interpretation

inductive Kind where
  | role | key | data | message | session | state | fact | statement | logicGroup | alternative
  deriving DecidableEq, Repr

abbrev Registry := Nat → Option Kind

structure Reference where
  target : Nat
  allowed : List Kind
  deriving DecidableEq, Repr

def Reference.WellFormed (registry : Registry) (ref : Reference) : Prop :=
  ∃ kind, registry ref.target = some kind ∧ kind ∈ ref.allowed

def checkReference (registry : Registry) (ref : Reference) : Bool :=
  match registry ref.target with
  | none => false
  | some kind => decide (kind ∈ ref.allowed)

theorem checkReference_iff (registry : Registry) (ref : Reference) :
    checkReference registry ref = true ↔ ref.WellFormed registry := by
  cases h : registry ref.target <;> simp [checkReference, Reference.WellFormed, h]

def WellFormedReferences (registry : Registry) (refs : List Reference) : Prop :=
  ∀ ref ∈ refs, ref.WellFormed registry

def checkReferences (registry : Registry) (refs : List Reference) : Bool :=
  refs.all (checkReference registry)

theorem checkReferences_iff (registry : Registry) (refs : List Reference) :
    checkReferences registry refs = true ↔ WellFormedReferences registry refs := by
  simp [checkReferences, List.all_eq_true, checkReference_iff, WellFormedReferences]

theorem accepted_references_exist_and_have_allowed_kind
    (accepted : checkReferences registry refs = true) (member : ref ∈ refs) :
    ∃ kind, registry ref.target = some kind ∧ kind ∈ ref.allowed := by
  exact (checkReferences_iff registry refs).mp accepted ref member

def renamedRegistry (rename : AlphaRenaming) (registry : Registry) : Registry :=
  fun identity => registry (rename.invFun identity)

def Reference.rename (rename : AlphaRenaming) (ref : Reference) : Reference :=
  { ref with target := rename.toFun ref.target }

theorem checkReference_rename (rename : AlphaRenaming) (registry : Registry) (ref : Reference) :
    checkReference (renamedRegistry rename registry) (ref.rename rename) =
      checkReference registry ref := by
  simp [checkReference, renamedRegistry, Reference.rename, rename.leftInv] <;> rfl

theorem checkReferences_rename (rename : AlphaRenaming) (registry : Registry)
    (refs : List Reference) :
    checkReferences (renamedRegistry rename registry) (refs.map (Reference.rename rename)) =
      checkReferences registry refs := by
  induction refs with
  | nil => rfl
  | cons ref rest ih =>
    simp_all [checkReferences, checkReference_rename]

theorem wellFormedReferences_rename (rename : AlphaRenaming) :
    WellFormedReferences registry refs ↔
      WellFormedReferences (renamedRegistry rename registry) (refs.map (Reference.rename rename)) := by
  rw [← checkReferences_iff, ← checkReferences_iff, checkReferences_rename]

/- Atomic-location patch model. JSON parsing, alias resolution, source evidence,
hashes, approvals and storage publication are outside this projection. -/
abbrev Store := Nat → Nat

structure Edit where
  location : Nat
  value : Nat
  deriving DecidableEq, Repr

def writeEdit (store : Store) (edit : Edit) : Store :=
  fun location => if location = edit.location then edit.value else store location

def applyEdits : List Edit → Store → Store
  | [], store => store
  | edit :: rest, store => applyEdits rest (writeEdit store edit)

def authorized (allowed : List Nat) (edits : List Edit) : Bool :=
  edits.all (fun edit => decide (edit.location ∈ allowed))

def admitPatch (allowed : List Nat) (edits : List Edit) (store : Store) : Option Store :=
  if authorized allowed edits then some (applyEdits edits store) else none

theorem applyEdits_frame (edits : List Edit) (store : Store) (location : Nat)
    (outside : ∀ edit ∈ edits, location ≠ edit.location) :
    applyEdits edits store location = store location := by
  induction edits generalizing store with
  | nil => rfl
  | cons edit rest ih =>
    have first := outside edit (by simp)
    have tail : ∀ next ∈ rest, location ≠ next.location := by
      intro next member
      exact outside next (by simp [member])
    simp only [applyEdits]
    rw [ih (writeEdit store edit) tail]
    simp [writeEdit, first]

theorem admitted_patch_changes_only_allowed_locations
    (accepted : admitPatch allowed edits store = some result)
    (outside : location ∉ allowed) : result location = store location := by
  unfold admitPatch at accepted
  split at accepted
  next approved =>
    have bounds : ∀ edit ∈ edits, edit.location ∈ allowed := by
      simpa [authorized, List.all_eq_true] using approved
    have same : applyEdits edits store = result := Option.some.inj accepted
    rw [← same]
    apply applyEdits_frame
    intro edit member equal
    exact outside (equal.symm ▸ bounds edit member)
  next denied => contradiction

-- Non-vacuous executable witnesses, including successful admissible inputs.
private def exampleRegistry : Registry
  | 1 => some .role
  | 2 => some .key
  | _ => none

example : checkReferences exampleRegistry [{ target := 2, allowed := [.key] }] = true := by decide
example : checkReferences exampleRegistry [{ target := 1, allowed := [.key] }] = false := by decide
example : checkReferences exampleRegistry [{ target := 3, allowed := [.key] }] = false := by decide
example : (admitPatch [1] [{ location := 1, value := 9 }] (fun _ => 0)).isSome = true := by decide
example : (admitPatch [1] [{ location := 2, value := 9 }] (fun _ => 0)).isNone = true := by decide
example : applyEdits [{ location := 1, value := 9 }] (fun _ => 0) 1 = 9 := by decide
example : applyEdits [{ location := 1, value := 9 }] (fun _ => 0) 2 = 0 := by decide

end SylphTRFormal.Layer1Interpretation

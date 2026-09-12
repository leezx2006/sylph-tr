import Std

/-!
Finite provenance policy for internal verification capabilities across rule
boundaries. `verify` denotes a genuinely successful primitive verification,
not network data or a compiler-provided claim. Saved frames initially do not
exist. This model proves the save/restore admission policy, NOT Python or full
Tamarin refinement, key authenticity, storage access control or linearity.
-/
set_option autoImplicit false
namespace SylphTRFormal.VerifiedStateFlow

structure State where
  verified : List Nat
  saved : Nat → Option (List Nat)
  origins : List Nat
  observed : List Nat

def empty : State := ⟨[], fun _ => none, [], []⟩

inductive Op where
  | verify : Nat → Op
  | receive : Nat → Op
  | save : Nat → List Nat → Op
  | restore : Nat → Op
  | enterRule : Op
  | emit : Nat → Op

def step (op : Op) (s : State) : Option State :=
  match op with
  | .verify n => some {s with verified := n :: s.verified, origins := n :: s.origins}
  | .receive _ => some s
  | .save slot caps =>
      if caps.all (fun n => decide (n ∈ s.verified)) then
        some {s with saved := fun i => if i = slot then some caps else s.saved i}
      else none
  | .restore slot => (s.saved slot).map (fun caps => {s with verified := caps ++ s.verified})
  | .enterRule => some {s with verified := []}
  | .emit n => if n ∈ s.verified then some {s with observed := n :: s.observed} else none

def run : List Op → State → Option State
  | [], s => some s
  | op :: rest, s => (step op s).bind (run rest)

def Valid (s : State) : Prop :=
  (∀ n, n ∈ s.verified → n ∈ s.origins) ∧
  (∀ slot caps, s.saved slot = some caps → ∀ n, n ∈ caps → n ∈ s.origins) ∧
  (∀ n, n ∈ s.observed → n ∈ s.origins)

theorem empty_valid : Valid empty := by simp [Valid, empty]

theorem step_preserves_provenance (op : Op) (s t : State)
    (valid : Valid s) (success : step op s = some t) : Valid t := by
  rcases valid with ⟨hv, hs, ho⟩
  cases op with
  | receive n => simp [step] at success; subst t; exact ⟨hv, hs, ho⟩
  | enterRule =>
      simp [step] at success
      subst t
      exact ⟨by simp, hs, ho⟩
  | verify n =>
      simp [step] at success
      subst t
      refine ⟨?_, ?_, ?_⟩
      · intro x hx
        simp only [List.mem_cons] at hx ⊢
        exact hx.elim Or.inl (fun h => Or.inr (hv x h))
      · intro slot caps h x hx
        exact List.mem_cons_of_mem n (hs slot caps h x hx)
      · intro x hx
        exact List.mem_cons_of_mem n (ho x hx)
  | emit n =>
      simp only [step] at success
      split at success
      next h =>
        cases success
        refine ⟨hv, hs, ?_⟩
        intro x hx
        simp only [List.mem_cons] at hx
        rcases hx with rfl | hx
        · exact hv x h
        · exact ho x hx
      next => cases success
  | restore slot =>
      cases h : s.saved slot with
      | none => simp [step, h] at success
      | some caps =>
          simp [step, h] at success
          subst t
          refine ⟨?_, hs, ho⟩
          intro x hx
          simp only [List.mem_append] at hx
          exact hx.elim (hs slot caps h x) (hv x)
  | save slot caps =>
      simp only [step] at success
      split at success
      next guard =>
        cases success
        refine ⟨hv, ?_, ho⟩
        intro i values stored x hx
        by_cases eq : i = slot
        · simp only [eq, if_true, Option.some.injEq] at stored
          subst values
          have members : ∀ n ∈ caps, n ∈ s.verified := by
            simpa only [List.all_eq_true, decide_eq_true_eq] using guard
          exact hv x (members x hx)
        · simp only [eq, if_false] at stored
          exact hs i values stored x hx
      next => cases success

theorem run_preserves_provenance (ops : List Op) (s t : State)
    (valid : Valid s) (success : run ops s = some t) : Valid t := by
  induction ops generalizing s with
  | nil => simp [run] at success; subst t; exact valid
  | cons op rest ih =>
      cases h : step op s with
      | none => simp [run, h] at success
      | some next =>
          simp [run, h] at success
          exact ih next (step_preserves_provenance op s next valid h) success

theorem observations_have_origin (ops : List Op) (final : State)
    (success : run ops empty = some final) :
    ∀ n, n ∈ final.observed → n ∈ final.origins :=
  (run_preserves_provenance ops empty final empty_valid success).2.2

end SylphTRFormal.VerifiedStateFlow

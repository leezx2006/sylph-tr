import Std

/-!
Finite registration-event projection only. A slot denotes a declared private
key and its fixed owner, not a key value, session, or arbitrary agent. Positions
are event occurrences. `once` is a frozen input assumption, not a proven
security property. Other protocol events and Tamarin fact consumption are not
modeled here; Python and the full Tamarin trace projection remain unproved.
-/
set_option autoImplicit false
namespace SylphTRFormal.KeyRegistration

def accepts (once : Nat → Bool) : List Nat → Bool
  | [] => true
  | key :: rest => (if once key then !rest.contains key else true) && accepts once rest

def registrationRestriction (once : Nat → Bool) (trace : List Nat) : Prop :=
  trace.Pairwise (fun first second => once first = true → first ≠ second)

theorem accepts_iff_restriction (once : Nat → Bool) (trace : List Nat) :
    accepts once trace = true ↔ registrationRestriction once trace := by
  induction trace with
  | nil => simp [accepts, registrationRestriction]
  | cons key rest ih =>
    cases policy : once key with
    | false => simpa [accepts, registrationRestriction, List.pairwise_cons, policy] using ih
    | true =>
      simp [accepts, registrationRestriction, List.pairwise_cons, policy]
      exact ⟨fun h => ⟨fun x hx => by intro eq; subst x; exact h.1 hx, ih.mp h.2⟩,
        fun h => ⟨fun hk => h.1 key hk rfl, ih.mpr h.2⟩⟩

theorem empty_registration_allowed (once : Nat → Bool) :
    accepts once [] = true := rfl

theorem repeated_singleton_rejected (once : Nat → Bool) (key : Nat)
    (policy : once key = true) : accepts once [key, key] = false := by
  simp [accepts, policy]

theorem repeatable_registration_allowed (key : Nat) :
    accepts (fun _ => false) [key, key] = true := by
  simp [accepts]

theorem occurrence_unique (once : Nat → Bool) (trace : List Nat)
    (accepted : accepts once trace = true) (i j : Nat)
    (hi : i < trace.length) (hj : j < trace.length)
    (policy : once trace[i] = true) (same : trace[i] = trace[j]) : i = j := by
  have pairwise := (accepts_iff_restriction once trace).mp accepted
  have ordered := List.pairwise_iff_getElem.mp pairwise
  rcases Nat.lt_trichotomy i j with less | equal | greater
  · exact False.elim (ordered i j hi hj less policy same)
  · exact equal
  · have other : once trace[j] = true := by simpa [same] using policy
    exact False.elim (ordered j i hj hi greater other same.symm)

theorem accepts_iff_occurrence_uniqueness (once : Nat → Bool) (trace : List Nat) :
    accepts once trace = true ↔
      ∀ (i j : Nat) (hi : i < trace.length) (hj : j < trace.length),
        once trace[i] = true → trace[i] = trace[j] → i = j := by
  constructor
  · exact fun accepted => occurrence_unique once trace accepted
  · intro unique
    apply (accepts_iff_restriction once trace).mpr
    apply List.pairwise_iff_getElem.mpr
    intro i j hi hj less policy same
    exact (Nat.ne_of_lt less) (unique i j hi hj policy same)

end SylphTRFormal.KeyRegistration

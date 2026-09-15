import KeyRegistration
open SylphTRFormal.KeyRegistration

example : accepts (fun _ => true) [1, 2] = true := by decide
example : accepts (fun _ => true) [1, 1] = false := by decide
example : accepts (fun _ => false) [1, 1] = true := by decide
example : accepts (fun k => k == 1) [2, 1, 2] = true := by decide
example : accepts (fun _ => true) [] = true := rfl

example (once : Nat → Bool) (trace : List Nat) :
    accepts once trace = true ↔ registrationRestriction once trace :=
  accepts_iff_restriction once trace

#print axioms SylphTRFormal.KeyRegistration.accepts_iff_restriction
#print axioms SylphTRFormal.KeyRegistration.empty_registration_allowed
#print axioms SylphTRFormal.KeyRegistration.repeated_singleton_rejected
#print axioms SylphTRFormal.KeyRegistration.repeatable_registration_allowed

example (once : Nat → Bool) (trace : List Nat) (accepted : accepts once trace = true)
    (i j : Nat) (hi : i < trace.length) (hj : j < trace.length)
    (policy : once trace[i] = true) (same : trace[i] = trace[j]) : i = j :=
  occurrence_unique once trace accepted i j hi hj policy same

#print axioms SylphTRFormal.KeyRegistration.occurrence_unique

example (once : Nat → Bool) (trace : List Nat) :
    accepts once trace = true ↔
      ∀ (i j : Nat) (hi : i < trace.length) (hj : j < trace.length),
        once trace[i] = true → trace[i] = trace[j] → i = j :=
  accepts_iff_occurrence_uniqueness once trace

#print axioms SylphTRFormal.KeyRegistration.accepts_iff_occurrence_uniqueness

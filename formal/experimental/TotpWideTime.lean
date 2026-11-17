import Std

/-!
Arithmetic projection of the RFC 6238 time-step equation. Natural numbers
avoid an implicit 32-bit counter wrap. This file does not prove the Python
adapter, HOTP, verifier state, or a full protocol trace refines this model.
-/
set_option autoImplicit false

namespace SylphTRFormal.TotpWideTime

def timeStep (unixSeconds t0 stepSeconds : Nat) : Nat :=
  (unixSeconds - t0) / stepSeconds

theorem aligned_step (counter t0 stepSeconds : Nat) (positive : 0 < stepSeconds) :
    timeStep (t0 + stepSeconds * counter) t0 stepSeconds = counter := by
  simp [timeStep, Nat.add_sub_cancel_left, positive]

theorem after_2038_unix_time :
    timeStep (2 ^ 31) 0 30 = 71582788 := by
  decide

theorem aligned_step_preserves_wide_counter :
    timeStep (30 * (2 ^ 32 + 1)) 0 30 = 2 ^ 32 + 1 := by
  simpa using aligned_step (2 ^ 32 + 1) 0 30 (by decide)

theorem wide_counter_not_equal_wrapped (counter : Nat) (wide : 2 ^ 32 ≤ counter) :
    counter ≠ counter % (2 ^ 32) := by
  have wrapped_small : counter % (2 ^ 32) < 2 ^ 32 :=
    Nat.mod_lt _ (by decide)
  omega

theorem wide_example_not_wrapped :
    timeStep (30 * (2 ^ 32 + 1)) 0 30 ≠
      timeStep (30 * (2 ^ 32 + 1)) 0 30 % (2 ^ 32) := by
  rw [aligned_step_preserves_wide_counter]
  exact wide_counter_not_equal_wrapped (2 ^ 32 + 1) (by omega)

theorem counter_below_64_bits_not_truncated (counter : Nat)
    (fits : counter < 2 ^ 64) : counter % (2 ^ 64) = counter := by
  exact Nat.mod_eq_of_lt fits

theorem wide_counter_fits_hotp_encoding :
    2 ^ 32 + 1 < 2 ^ 64 := by
  decide

end SylphTRFormal.TotpWideTime

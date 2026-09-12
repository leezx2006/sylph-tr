import VerifiedStateFlow
open SylphTRFormal.VerifiedStateFlow

example : (run [.receive 4, .save 0 [4], .enterRule, .restore 0, .emit 4] empty).isNone = true := by decide
example : (run [.restore 0, .emit 4] empty).isNone = true := by decide
example : (run [.verify 4, .save 0 [4], .enterRule, .restore 0, .emit 4] empty).map State.observed = some [4] := by decide
example : (run [.verify 4, .save 0 [4, 5]] empty).isNone = true := by decide
example : (run [.verify 4, .save 0 [4], .enterRule, .restore 1, .emit 4] empty).isNone = true := by decide
example : (run [.verify 4, .enterRule, .emit 4] empty).isNone = true := by decide
example : (run [.verify 4, .save 0 [4], .enterRule, .restore 0, .save 1 [4],
    .enterRule, .restore 1, .emit 4] empty).map State.observed = some [4] := by decide

#print axioms empty_valid
#print axioms step_preserves_provenance
#print axioms run_preserves_provenance
#print axioms observations_have_origin

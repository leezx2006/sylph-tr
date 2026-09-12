import SignatureStateFrames
open SylphTRFormal.SignatureCryptoTerms SylphTRFormal.SignatureBlock
open SylphTRFormal.SignatureStateFrames

-- Deliberately FALSE negative control. The runner must observe a kernel
-- rejection of this claim, not an import, syntax or tooling error.
def publicMarkerState : State Message := assign ⟨fun _ => none, [], fun _ => false⟩ 4 (.atom 77)
example : (capture [.verified 4] publicMarkerState).isSome = true := by decide

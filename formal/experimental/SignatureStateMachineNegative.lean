import SignatureStateMachine
open SylphTRFormal.SignatureCryptoTerms SylphTRFormal.SignatureBlock
open SylphTRFormal.SignatureStateFrames SylphTRFormal.SignatureStateMachine

-- EXPECTED FAILURE: no intervening save can replenish this one linear instance.
def oneLinearFrame : Machine Message :=
  ⟨⟨fun _ => none, [], fun _ => false⟩, [⟨⟨12, 3, false⟩, [], []⟩], 3⟩

example : (runSourceMachine (fun _ => [3]) (fun _ => ⟨[], []⟩)
    [.load 0 ⟨12, 3, false⟩ [], .load 0 ⟨12, 3, false⟩ []]
    oneLinearFrame).isSome = true := by decide

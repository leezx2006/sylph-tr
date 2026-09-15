import SignatureStateMatching
open SylphTRFormal.SignatureCryptoTerms SylphTRFormal.SignatureBlock
open SylphTRFormal.SignatureStateFrames SylphTRFormal.SignatureStateMatching

def emptyMatchingState : State Message := ⟨fun _ => none, [], fun _ => false⟩
def occupiedMatchingState : State Message := assign emptyMatchingState 0 (.atom 10)

example : (bindMessage emptyMatchingState 0 (.atom 10)).map (fun s => s.locals 0) = some (some (.atom 10)) := by decide
example : (bindMessage occupiedMatchingState 0 (.atom 10)).map (fun s => s.locals 0) = some (some (.atom 10)) := by decide
example : (bindMessage occupiedMatchingState 0 (.atom 20)).isNone = true := by decide
example : (bindMessage (markVerified emptyMatchingState 0) 0 (.atom 10)).isNone = true := by decide
example : (bindCell (.verified 0) .verified occupiedMatchingState).isNone = true := by decide
example : (bindCell (.verified 0) .verified emptyMatchingState).map (fun s => s.verified 0) = some true := by decide
example : (matchRestore [.message 0, .message 0] [.message (.atom 10), .message (.atom 20)] emptyMatchingState).isNone = true := by decide
example : (matchRestore [.message 0, .message 0] [.message (.atom 10), .message (.atom 10)] emptyMatchingState).isSome = true := by decide
example : (matchRestore [.message 0] [] emptyMatchingState).isNone = true := by decide
example : (matchRestore [.message 0] [.verified] emptyMatchingState).isNone = true := by decide
example : (matchRestore [.message 0] [.message (Message.atom 10)]
    ⟨fun _ => none, [(3, .atom 9)], fun _ => false⟩).map (fun s => s.events) = some [(3, .atom 9)] := by decide

#print axioms bindMessage_compilation
#print axioms bindCell_compilation
#print axioms matchRestore_compilation
#print axioms matchFrame_compilation
#print axioms bindMessage_mismatch

example {α : Type} [DecidableEq α] (header : Header) (layout : List Field)
    (frame : Frame α) (before after : State α)
    (success : matchFrame header layout frame before = some after)
    (slot : Nat) (value : α) (bound : before.locals slot = some value) :
    after.locals slot = some value :=
  matchFrame_preserves_bound header layout frame before after success slot value bound

#print axioms bindCell_preserves_bound
#print axioms matchRestore_preserves_bound
#print axioms matchFrame_preserves_bound

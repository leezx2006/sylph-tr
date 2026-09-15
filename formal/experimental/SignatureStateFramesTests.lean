import SignatureStateFrames
open SylphTRFormal.SignatureCryptoTerms SylphTRFormal.SignatureBlock
open SylphTRFormal.SignatureStateFrames

def emptyFrameState : State Message := ⟨fun _ => none, [], fun _ => false⟩
def frameHeader : Header := ⟨12, 3, false⟩
def frameLayout : List Field := [.message 1, .verified 4]
def honestFrameState : State Message := markVerified (assign emptyFrameState 1 (.atom 77)) 4

-- An ordinary term in the right numbered slot must not become a capability.
example : (capture [.verified 4] (assign emptyFrameState 4 (.atom 77))).isNone = true := by decide
example : (capture [.message 4] honestFrameState).isNone = true := by decide
example : capture frameLayout honestFrameState = some [.message (.atom 77), .verified] := by decide
example : (restore [.verified 4] [.message (.atom 77)] emptyFrameState).isNone = true := by decide
example : (restore [.message 4] [Cell.verified] emptyFrameState).isNone = true := by decide
example : (restore frameLayout [Cell.verified] emptyFrameState).isNone = true := by decide
example : (restore [] [Cell.message (.atom 77)] emptyFrameState).isNone = true := by decide
example : (restore [.message 4] [.message (.atom 77)] honestFrameState).map
    (fun s => s.verified 4) = some false := by decide
example : (restore [.verified 1] [Cell.verified] honestFrameState).map
    (fun s => s.locals 1) = some none := by decide

def savedFrame : Frame Message := ⟨frameHeader, frameLayout, [.message (.atom 77), .verified]⟩
example : (restoreFrame ⟨12, 8, false⟩ frameLayout savedFrame emptyFrameState).isNone = true := by decide
example : (restoreFrame ⟨13, 3, false⟩ frameLayout savedFrame emptyFrameState).isNone = true := by decide
example : (restoreFrame ⟨12, 3, true⟩ frameLayout savedFrame emptyFrameState).isNone = true := by decide
example : (restoreFrame frameHeader [.verified 4, .message 1] savedFrame emptyFrameState).isNone = true := by decide
example : (restoreFrame frameHeader frameLayout savedFrame emptyFrameState).map
    (fun s => (s.locals 1, s.verified 4)) = some (some (.atom 77), true) := by decide

def frameSigner : Key := ⟨3, 8⟩
def frameContext : KeyContext := ⟨[frameSigner], [frameSigner]⟩
def beforeSave : List SourceInstruction := [
  .assign 1 (.atom 77), .verifyBind 4 (.ref 1) (.sign (.ref 1) frameSigner) frameSigner]
def afterRestore : List SourceInstruction := [.requireVerified 4, .emit 88 (.ref 1)]

-- The marker is created by real primitive verification in the existing block
-- semantics, then carried through a typed frame into a fresh local state.
example : ((runSource frameContext beforeSave emptyFrameState).bind fun s =>
    (captureFrame frameHeader frameLayout s).bind fun frame =>
    (restoreFrame frameHeader frameLayout frame emptyFrameState).bind
      (runSource frameContext afterRestore)).map State.events = some [(88, .atom 77)] := by decide
example : ((runTarget frameContext (beforeSave.map compileInstruction) (encodeState emptyFrameState)).bind fun s =>
    (captureFrame frameHeader frameLayout s).bind fun frame =>
    (restoreFrame frameHeader frameLayout frame (encodeState emptyFrameState)).bind
      (runTarget frameContext (afterRestore.map compileInstruction))).map State.events =
    some [(88, encode (.atom 77))] := by decide

example : checkedDecodeFrame (encodeFrame savedFrame) = some savedFrame := by decide
def encryptedSourceFrame : Frame Message := ⟨frameHeader, frameLayout,
  [.message (.encrypted (.signed (.atom 77) frameSigner) ⟨4, 9⟩), .verified]⟩
example : checkedDecodeFrame (encodeFrame encryptedSourceFrame) = some encryptedSourceFrame := by decide
example : checkedDecodeFrame {encodeFrame savedFrame with cells := [.verified, .message (.atom 77)]} = none := by decide
example : checkedDecodeFrame {encodeFrame savedFrame with cells := [.message (.privateKey frameSigner), .verified]} = none := by decide
example : checkedDecodePool [encodeFrame savedFrame, encodeFrame encryptedSourceFrame] =
    some [savedFrame, encryptedSourceFrame] := by decide

#print axioms encodeCell_injective
#print axioms capture_compilation
#print axioms restore_compilation
#print axioms captureFrame_compilation
#print axioms restoreFrame_compilation
#print axioms capture_failure_iff
#print axioms restore_failure_iff
#print axioms unverified_capture_rejected
#print axioms two_blocks_frame_compilation
#print axioms checked_frame_roundtrip
#print axioms checked_pool_roundtrip

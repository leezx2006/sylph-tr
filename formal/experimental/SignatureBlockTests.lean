import SignatureBlock
open SylphTRFormal.SignatureCryptoTerms SylphTRFormal.SignatureBlock

def alice : Key := ⟨0, 10⟩
def bob : Key := ⟨1, 20⟩
def wrongBob : Key := ⟨1, 21⟩
-- The wrong recipient key is available: failure must be due to mismatch,
-- not a missing-key check accidentally masking broken decryption semantics.
def context : KeyContext := ⟨[alice, bob, wrongBob], [alice, bob]⟩
def emptyState : State Message := ⟨fun _ => none, [], fun _ => false⟩

def delivery : List SourceInstruction := [
  .assign 0 (.pair (.atom 7) (.atom 8)),
  .assign 1 (.encrypt (.ref 0) bob),
  .assign 2 (.sign (.ref 1) alice),
  .requireSignature (.ref 1) (.ref 2) alice,
  .assign 3 (.decrypt (.ref 1) bob),
  .requireEqual (.ref 3) (.ref 0),
  .emit 99 (.project false (.ref 3))]

example : (runSource context delivery emptyState).map State.events = some [(99, .atom 8)] := by decide
example : (runTarget context (delivery.map compileInstruction) (encodeState emptyState)).map State.events =
    some [(99, encode (.atom 8))] := by decide
example : (runSource context [.assign 0 (.ref 5)] emptyState).isNone = true := by decide
example : (runSource context [.assign 0 (.decrypt (.encrypt (.atom 7) bob) wrongBob)] emptyState).isNone = true := by decide
example : (runSource context [.assign 0 (.project true (.sign (.atom 7) alice))] emptyState).isNone = true := by decide
example : (runSource context [.requireEqual (.atom 7) (.atom 8), .emit 99 (.atom 1)] emptyState).isNone = true := by decide
example : (runSource context [.requireSignature (.atom 8) (.sign (.atom 7) alice) alice] emptyState).isNone = true := by decide
example : (runSource ⟨[], [alice]⟩ [.assign 0 (.sign (.atom 7) alice)] emptyState).isNone = true := by decide

def signedEnvelope : List SourceInstruction := [
  .assign 0 (.encrypt (.sign (.atom 7) alice) bob),
  .assign 1 (.decrypt (.ref 0) bob),
  .requireSignature (.atom 7) (.ref 1) alice,
  .emit 88 (.ref 1)]

example : (runSource context signedEnvelope emptyState).map State.events =
    some [(88, .signed (.atom 7) alice)] := by decide
example : (runTarget context (signedEnvelope.map compileInstruction) (encodeState emptyState)).map State.events =
    some [(88, encode (.signed (.atom 7) alice))] := by decide
example : (runTarget context [.requireEqual (.atom 7) (.atom 8), .emit 99 (.atom 1)] (encodeState emptyState)).isNone = true := by decide
-- Deliberately weakening the target guard changes the result; this is not
-- compileInstruction of the failing source block above.
example : (runTarget context [.requireEqual (.atom 7) (.atom 7), .emit 99 (.atom 1)] (encodeState emptyState)).map State.events =
    some [(99, .atom 1)] := by decide

example (ctx : KeyContext) (program : List SourceInstruction) (initial : State Message) :
    runTarget ctx (program.map compileInstruction) (encodeState initial) =
      (runSource ctx program initial).map encodeState := run_compilation ctx program initial

example (ctx : KeyContext) (program : List SourceInstruction) (initial : State Message) :
    runTarget ctx (program.map compileInstruction) (encodeState initial) = none ↔
      runSource ctx program initial = none := run_failure_iff ctx program initial

#print axioms SylphTRFormal.SignatureBlock.eval_compilation
#print axioms SylphTRFormal.SignatureBlock.step_compilation
#print axioms SylphTRFormal.SignatureBlock.run_compilation
#print axioms SylphTRFormal.SignatureBlock.source_execution_preserved
#print axioms SylphTRFormal.SignatureBlock.target_execution_reflected
#print axioms SylphTRFormal.SignatureBlock.run_failure_iff
#print axioms SylphTRFormal.SignatureBlock.decrypt_compilation
#print axioms SylphTRFormal.SignatureBlock.project_compilation
#print axioms SylphTRFormal.SignatureBlock.encode_assign
#print axioms SylphTRFormal.SignatureBlock.encode_observe
#print axioms SylphTRFormal.SignatureBlock.encoded_equal_iff
#print axioms SylphTRFormal.SignatureBlock.verify_compilation

-- Verified is an internal capability, not an ordinary message cell.
def verifiedDelivery : List SourceInstruction := [
  .verifyBind 4 (.atom 7) (.sign (.atom 7) alice) alice,
  .requireVerified 4,
  .emit 99 (.atom 7)]

example : (runSource context verifiedDelivery emptyState).map (fun s => s.verified 4) = some true := by decide
example : (runTarget context (verifiedDelivery.map compileInstruction) (encodeState emptyState)).map
    (fun s => s.verified 4) = some true := by decide
example : (runSource context verifiedDelivery emptyState).map (fun s => s.locals 4) = some none := by decide
example : (runSource context [.assign 4 (.atom 1), .requireVerified 4] emptyState).isNone = true := by decide
example : (runSource context [.verifyBind 4 (.atom 8) (.sign (.atom 7) alice) alice] emptyState).isNone = true := by decide
example : (runSource context [.verifyBind 4 (.atom 7) (.sign (.atom 7) alice) bob] emptyState).isNone = true := by decide
example : (runSource ⟨[alice], []⟩ [.verifyBind 4 (.atom 7) (.sign (.atom 7) alice) alice] emptyState).isNone = true := by decide
example : (runSource context [
    .verifyBind 4 (.atom 7) (.sign (.atom 7) alice) alice,
    .assign 4 (.atom 1), .requireVerified 4] emptyState).isNone = true := by decide
example : (runSource context [
    .verifyBind 4 (.atom 7) (.sign (.atom 7) alice) alice,
    .requireVerified 5] emptyState).isNone = true := by decide
example : (runSource context [
    .verifyBind 4 (.atom 7) (.sign (.atom 7) alice) alice,
    .emit 99 (.ref 4)] emptyState).isNone = true := by decide

#print axioms SylphTRFormal.SignatureBlock.encode_markVerified
#print axioms SylphTRFormal.SignatureBlock.verifyBind_success_iff

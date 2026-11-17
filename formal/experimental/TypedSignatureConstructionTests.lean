import TypedSignatureConstruction
open SylphTRFormal.SignatureCryptoTerms
open SylphTRFormal.TypedSignatureConstruction

namespace TypedSignatureConstructionTests

def env : Env where
  types := fun n => if n = 10 then some (.atom .transcript)
    else if n = 11 then some (.signature 0 (.atom .transcript) (some 100))
    else if n = 12 then some (.verified (.atom .transcript))
    else if n = 13 then some (.verificationKey 0 (some 100)) else none
  keys := fun n => if n = 100 then some (.signingPrivate 0)
    else if n = 200 then some (.verificationPublic 0 100 .registered) else none
  authentications := [⟨0, 1, 10, 11, 12⟩]

def sign : SignRequest := ⟨100, 10, 11⟩
def verify : VerifyRequest := ⟨200, 10, 11, 12, none⟩

-- Break caught: owned precise private key and matching recursive types admit signing.
example : checkSign env 0 [10] sign = .ok ⟨0, 100⟩ := by rfl

-- Break caught: registered public pair and exact payload type admit the check.
example : checkVerify env 1 [10, 11] verify = .ok ⟨0, 100⟩ := by rfl

-- Break caught: another role cannot sign using the named private key.
example : (checkSign env 1 [10] sign).isOk = false := by rfl

-- Break caught: mere declarations do not provide message operands.
example : (checkVerify env 1 [11] verify).isOk = false := by rfl

-- Break caught: same owner is insufficient when signature key_ref names another key.
def otherKeyType : Env := {env with types := fun n => if n = 11 then some (.signature 0 (.atom .transcript) (some 101)) else env.types n}
example : (checkVerify otherKeyType 1 [10, 11] verify).isOk = false := by rfl

-- Break caught: attacker-supplied public key trust does not bind an identity.
def networkKey : Env := {env with keys := fun n => if n = 200 then some (.verificationPublic 0 100 .network) else env.keys n}
example : (checkVerify networkKey 1 [10, 11] verify).isOk = false := by rfl

-- Break caught: nested payload equality cannot be reduced to a top-level type tag.
def wrongPayload : Env := {env with types := fun n => if n = 11 then some (.signature 0 (.pair (.atom .agent) (.atom .nonce)) (some 100)) else env.types n}
example : (checkVerify wrongPayload 1 [10, 11] verify).isOk = false := by rfl

-- Break caught: legacy omitted key_ref remains accepted, while the returned key
-- still has the unique declared private identity.
def omittedRef : Env := {env with types := fun n => if n = 11 then some (.signature 0 (.atom .transcript) none) else env.types n}
example : checkVerify omittedRef 1 [10, 11] verify = .ok ⟨0, 100⟩ := by rfl

-- Break caught: an advertised key operand must itself be in scope.
example : (checkVerify env 1 [10, 11] {verify with advertisedKey := some 13}).isOk = false := by rfl
example : checkVerify env 1 [10, 11, 13] {verify with advertisedKey := some 13} =
    .ok ⟨0, 100⟩ := by rfl

-- Break caught: frozen authentication relation binds verifier and message ids.
def wrongRelation : Env := {env with authentications := [⟨0, 1, 99, 11, 12⟩]}
example : (checkVerify wrongRelation 1 [10, 11] verify).isOk = false := by rfl

-- Break caught: Python's evidence-indexed dict retains the last declared
-- authentication relation when distinct verified outputs share one evidence.
def sharedEvidence : Env := {env with authentications := [⟨0, 1, 99, 11, 14⟩, ⟨0, 1, 10, 11, 12⟩]}
example : checkSign sharedEvidence 0 [10] sign = .ok ⟨0, 100⟩ := by rfl

def payload : Message := .pair (.atom 1) (.atom 2)
def goodRecord : EvidenceRecord where
  actor := 1
  scope := [10, 11]
  request := verify
  key := ⟨0, 100⟩
  locals := fun n => if n = 10 then some payload
    else if n = 11 then some (.signed payload ⟨0, 100⟩) else none

-- Break caught: static signature types alone cannot create runtime evidence.
example : recordOK env goodRecord = true := by rfl
def forgedRecord : EvidenceRecord := {goodRecord with locals := fun n => if n = 10 then some payload else if n = 11 then some (.atom 99) else none}
example : recordOK env forgedRecord = false := by rfl

-- Break caught: an actual signature from another same-owner key fails even if
-- its declared signature type omitted the optional key_ref.
def otherActualKey : EvidenceRecord := {goodRecord with locals := fun n => if n = 10 then some payload else if n = 11 then some (.signed payload ⟨0, 101⟩) else none}
example : recordOK omittedRef otherActualKey = false := by rfl

-- Break caught: received integer evidence names do not mint a capability.
example : (runHistory env [.receive 12, .emit 12] emptyHistory).isSome = false := by rfl

-- Break caught: only a checked real signature equation permits observation.
example : (runHistory env [.verify goodRecord, .emit 12] emptyHistory).map
    (fun s => s.flow.observed) = some [12] := by rfl
example : (runHistory env [.verify forgedRecord, .emit 12] emptyHistory).isSome = false := by rfl

-- Break caught: a new local rule must clear earlier verification capability.
example : (runHistory env [.verify goodRecord, .enterRule, .emit 12] emptyHistory).isSome = false := by rfl

-- The runtime gate connects to the existing compiled instruction, rather than
-- an unrelated Boolean witness or an unconditional verify-capability operator.
example : SylphTRFormal.SignatureBlock.stepTarget ⟨[], [goodRecord.key]⟩
    (SylphTRFormal.SignatureBlock.compileInstruction (recordInstruction goodRecord))
    (SylphTRFormal.SignatureBlock.encodeState (recordBlockState goodRecord)) =
    some (SylphTRFormal.SignatureBlock.encodeState
      (SylphTRFormal.SignatureBlock.markVerified (recordBlockState goodRecord) 12)) :=
  recordOK_executes_compiled_block env goodRecord rfl

#print axioms checkSign_spec
#print axioms checkVerify_spec
#print axioms verificationKey_sound
#print axioms sign_output_declared
#print axioms verify_output_declared
#print axioms checked_sign_scope_typed
#print axioms checked_verify_scope_typed
#print axioms groundEquation_sound
#print axioms recordOK_sound
#print axioms good_record_executes_existing_block
#print axioms good_record_executes_compiled_block
#print axioms recordOK_executes_existing_block
#print axioms recordOK_executes_compiled_block
#print axioms empty_history_valid
#print axioms historyStep_facts
#print axioms projected_origins
#print axioms historyStep_preserves
#print axioms runHistory_preserves
#print axioms observed_evidence_has_checked_signature

end TypedSignatureConstructionTests

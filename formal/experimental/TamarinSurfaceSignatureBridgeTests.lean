import TamarinSurfaceSignatureBridge

set_option autoImplicit false
namespace SylphTRFormal.TamarinSurfaceSignatureBridgeTests
open SignatureCryptoTerms
open TamarinSurfaceSubstitution
open TamarinSurfaceTrace
open TamarinSurfaceSignatureBridge
open TamarinSurfaceRuleExecution

def signer : Key := ⟨0, 8⟩

def bridge : SignatureBridge := {
  policy := {
    equalityFactSymbol := 1
    trueAtom := 2
    verifySymbol := 3
    signSymbol := 4
    publicKeySymbol := 5
  }
  pairSymbol := 6
  keyOfAtom := fun atom => if atom = 9 then some signer else none
  messageAtom := fun atom => atom + 100
  surfaceAtom := fun atom => if 100 ≤ atom then some (atom - 100) else none
  surfaceKey := fun key => if key = signer then some 9 else none
}

def surfaceMessage : GroundTerm := .app2 6 (.atom 7) (.atom 8)
def targetMessage : Target := .binary .pair (.atom 107) (.atom 108)
def surfaceSignature : GroundTerm := .app2 4 surfaceMessage (.atom 9)
def surfacePublicKey : GroundTerm := .app1 5 (.atom 9)

example : projectGround bridge surfaceMessage = some targetMessage := by decide
example : projectGround bridge surfaceSignature =
    some (.binary .sign targetMessage (.privateKey signer)) := by decide
example : projectGround bridge surfacePublicKey =
    some (.publicKey (.privateKey signer)) := by decide

example : surfaceSignatureGuard bridge surfaceSignature surfaceMessage surfacePublicKey = true := by decide
example : projectedSignatureGuard bridge surfaceSignature surfaceMessage surfacePublicKey = true := by decide
example : surfaceSignatureGuard bridge surfaceSignature (.atom 99) surfacePublicKey = false := by decide
example : projectedSignatureGuard bridge surfaceSignature (.atom 99) surfacePublicKey = false := by decide

def otherSigner : Key := ⟨1, 8⟩
def wrongKeyBridge : SignatureBridge := {
  bridge with
  keyOfAtom := fun atom =>
    if atom = 9 then some signer
    else if atom = 10 then some otherSigner
    else none
  surfaceKey := fun key =>
    if key = signer then some 9 else if key = otherSigner then some 10 else none
}
def otherSurfacePublicKey : GroundTerm := .app1 5 (.atom 10)

example : surfaceSignatureGuard wrongKeyBridge surfaceSignature surfaceMessage
    otherSurfacePublicKey = false := by decide
example : projectedSignatureGuard wrongKeyBridge surfaceSignature surfaceMessage
    otherSurfacePublicKey = false := by decide

example : surfaceSignatureGuard bridge surfaceSignature surfaceMessage surfacePublicKey =
    projectedSignatureGuard bridge surfaceSignature surfaceMessage surfacePublicKey :=
  canonical_signature_guard_refinement bridge surfaceMessage 9 signer targetMessage
    (by decide) (by decide) (by decide) (by decide) (by decide)

def conflictingBridge : SignatureBridge := {bridge with pairSymbol := 4}
example : projectGround conflictingBridge surfaceSignature = none := by decide

-- Renaming may not turn two different messages or keys into a valid signature.
def aliasedMessageBridge : SignatureBridge := {bridge with messageAtom := fun _ => 107}
example : surfaceSignatureGuard aliasedMessageBridge
    (.app2 4 (.atom 7) (.atom 9)) (.atom 8) surfacePublicKey = false := by decide
example : projectedSignatureGuard aliasedMessageBridge
    (.app2 4 (.atom 7) (.atom 9)) (.atom 8) surfacePublicKey = false := by decide

def aliasedKeyBridge : SignatureBridge := {
  bridge with keyOfAtom := fun atom =>
    if atom = 9 ∨ atom = 10 then some signer else none
}
example : surfaceSignatureGuard aliasedKeyBridge surfaceSignature surfaceMessage
    otherSurfacePublicKey = false := by decide
example : projectedSignatureGuard aliasedKeyBridge surfaceSignature surfaceMessage
    otherSurfacePublicKey = false := by decide

def verificationRule : SurfaceRule := {
  premises := [⟨false, 10, [.variable 0, .variable 1, .variable 2]⟩]
  bindings := []
  actions := [⟨false, 1, [.app3 3 (.variable 1) (.variable 0) (.variable 2), .atom 2]⟩,
    ⟨false, 11, [.variable 0]⟩]
  conclusions := [⟨false, 12, [.variable 0]⟩]
}
def verificationPool (message signature publicKey : GroundTerm) : FactPool :=
  [⟨false, 10, [message, signature, publicKey]⟩]

example : (executeProjectedRule bridge
    (verificationPool surfaceMessage surfaceSignature surfacePublicKey) verificationRule).isSome = true := by decide
example : executeProjectedRule bridge
    (verificationPool (.atom 99) surfaceSignature surfacePublicKey) verificationRule = none := by decide
example : executeProjectedRule aliasedMessageBridge
    (verificationPool (.atom 8) (.app2 4 (.atom 7) (.atom 9)) surfacePublicKey)
    verificationRule = none := by decide
example : executeProjectedRule aliasedKeyBridge
    (verificationPool surfaceMessage surfaceSignature otherSurfacePublicKey) verificationRule = none := by decide
example : projectedGuardFact bridge ⟨false, 1, []⟩ = false := by decide
example : projectedGuardFact bridge ⟨false, 1, [.atom 7, .atom 7]⟩ = true := by decide
example : projectedGuardFact bridge ⟨false, 1, [.atom 7, .atom 8]⟩ = false := by decide
example : projectedGuardFact bridge ⟨false, 1,
    [.atom 2, .app3 3 surfaceSignature surfaceMessage surfacePublicKey]⟩ = true := by decide

def verificationStart : TraceState :=
  ⟨verificationPool surfaceMessage surfaceSignature surfacePublicKey, [], []⟩
example : (runProjectedTrace bridge [verificationRule] [.applyRule 0] verificationStart).isSome = true := by decide
example : (runProjectedTrace bridge [verificationRule] [.applyRule 0, .applyRule 0]
    verificationStart) = none := by decide
example : runProjectedTrace bridge [verificationRule] [.applyRule 0, .enqueueOutput 12 surfaceMessage,
    .deliverPacket 13 0] verificationStart =
    runTrace bridge.policy [verificationRule] [.applyRule 0, .enqueueOutput 12 surfaceMessage,
      .deliverPacket 13 0] verificationStart := by decide

-- Syntax projection of ciphertext is not an operation that reveals plaintext.
def encryptionBridge : SignatureBridge := {
  wrongKeyBridge with policy := {bridge.policy with
    encryptionSymbol := some 11, decryptionSymbol := some 12}
}
def encryptedSignature : GroundTerm := .app2 11 surfaceSignature otherSurfacePublicKey
def encryptedMessage : GroundTerm := .app2 11 surfaceMessage otherSurfacePublicKey
def signedCiphertext : GroundTerm := .app2 4 encryptedMessage (.atom 9)
def targetEncryptedSignature : Target :=
  .binary .aenc (.binary .sign targetMessage (.privateKey signer))
    (.publicKey (.privateKey otherSigner))
def targetEncryptedMessage : Target :=
  .binary .aenc targetMessage (.publicKey (.privateKey otherSigner))

example : checkedProjectGround encryptionBridge encryptedSignature =
    some targetEncryptedSignature := by decide
example : checkedProjectGround encryptionBridge signedCiphertext =
    some (.binary .sign targetEncryptedMessage (.privateKey signer)) := by decide
example : reifyGround encryptionBridge targetEncryptedSignature = some encryptedSignature := by decide
example : projectedSignatureGuard encryptionBridge signedCiphertext encryptedMessage
    surfacePublicKey = true := by decide
example : projectedSignatureGuard encryptionBridge signedCiphertext surfaceMessage
    surfacePublicKey = false := by decide
example : (checkedProjectGround encryptionBridge encryptedSignature).bind
    (fun ciphertext => decryptTarget ciphertext otherSigner) =
    some (.binary .sign targetMessage (.privateKey signer)) := by decide
example : (checkedProjectGround encryptionBridge encryptedSignature).bind
    (fun ciphertext => decryptTarget ciphertext signer) = none := by decide
example : checkedProjectGround bridge encryptedSignature = none := by decide
-- A key alias cannot make a distinct recipient's ciphertext pass the inverse check.
def aliasedRecipientBridge : SignatureBridge := {encryptionBridge with
  keyOfAtom := fun atom => if atom = 9 ∨ atom = 10 then some signer else none}
example : checkedProjectGround aliasedRecipientBridge encryptedSignature = none := by decide

example : ∃ plaintext,
    reifyGround encryptionBridge (.binary .sign targetMessage (.privateKey signer)) = some plaintext ∧
    normalizeTerm encryptionBridge.policy (.app2 12 encryptedSignature (.atom 10)) =
      normalizeTerm encryptionBridge.policy plaintext :=
  checked_decryption_correspondence encryptionBridge 11 12 encryptedSignature (.atom 10)
    targetEncryptedSignature (.binary .sign targetMessage (.privateKey signer)) otherSigner
    (by decide) (by decide) (by decide) (by decide) (by decide) (by decide) (by decide)

#print axioms checked_decryption_correspondence
-- Actual compiler guards contain destructor expressions after substitution.
def recoveredSignature : GroundTerm := .app2 12 encryptedSignature (.atom 10)
example : projectedGuardFact encryptionBridge ⟨false, 1,
    [.app3 3 recoveredSignature surfaceMessage surfacePublicKey, .atom 2]⟩ = true := by decide
example : projectedGuardFact encryptionBridge ⟨false, 1,
    [encryptedSignature, .app2 11 recoveredSignature otherSurfacePublicKey]⟩ = true := by decide
example : projectedGuardFact encryptionBridge ⟨false, 1,
    [.app2 12 encryptedMessage (.atom 10), surfaceMessage]⟩ = true := by decide
example : projectedGuardFact encryptionBridge ⟨false, 1,
    [.app3 3 (.app2 12 encryptedSignature (.atom 9)) surfaceMessage surfacePublicKey, .atom 2]⟩ = false := by decide
example : projectedGuardFact encryptionBridge ⟨false, 1,
    [encryptedSignature, .app2 11 recoveredSignature surfacePublicKey]⟩ = false := by decide
example : projectedGuardFact aliasedMessageBridge ⟨false, 1, [.atom 7, .atom 8]⟩ = false := by decide
def missingInverse : SignatureBridge := {bridge with surfaceAtom := fun _ => none}
example : projectedGuardFact missingInverse ⟨false, 1,
    [.app3 3 surfaceSignature surfaceMessage surfacePublicKey, .atom 2]⟩ = false := by decide
example : projectedGuardFact aliasedMessageBridge ⟨false, 1,
    [.app3 3 surfaceSignature surfaceMessage surfacePublicKey, .atom 2]⟩ = false := by decide
#print axioms canonical_signature_projection
#print axioms canonical_signature_guard_refinement
#print axioms checked_projection_roundtrip
#print axioms checked_projection_injective
#print axioms projected_signature_guard_sound
#print axioms projected_true_sound
#print axioms projected_guard_fact_sound
#print axioms normalized_projected_equal_sound
#print axioms execute_projected_rule_refinement
#print axioms step_projected_trace_refinement
#print axioms run_projected_trace_refinement
end SylphTRFormal.TamarinSurfaceSignatureBridgeTests

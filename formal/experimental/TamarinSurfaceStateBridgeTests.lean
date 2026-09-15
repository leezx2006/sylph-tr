import TamarinSurfaceStateBridge

set_option autoImplicit false
namespace SylphTRFormal.TamarinSurfaceStateBridgeTests
open SignatureCryptoTerms SignatureStateFrames TamarinSurfaceSubstitution
open TamarinSurfaceRuleExecution TamarinSurfaceSignatureBridge TamarinSurfaceStateBridge

def key : Key := ⟨0, 8⟩
def bridge : SignatureBridge := {
  policy := { equalityFactSymbol := 1, trueAtom := 2, verifySymbol := 3,
              signSymbol := 4, publicKeySymbol := 5 }
  pairSymbol := 6
  keyOfAtom := fun n => if n = 9 then some key else none
  messageAtom := fun n => n + 100
  surfaceAtom := fun n => if n ≥ 100 then some (n - 100) else none
  surfaceKey := fun k => if k = key then some 9 else none
}
def schema : StateFactSchema := {
  symbol := 20
  ownerTerm := .atom 50
  header := ⟨0, 1, false⟩
  layout := [.message 10, .message 11, .verified 12]
  verifiedLink := fun slot => if slot = 12 then some (1, key) else none
}
def message : GroundTerm := .app2 6 (.atom 7) (.atom 8)
def marker (m : GroundTerm) : GroundTerm :=
  .app3 3 (.app2 4 m (.atom 9)) m (.app1 5 (.atom 9))
def fact : GroundFact := ⟨false, 20, [.atom 50, .atom 7, message, marker message]⟩
def expected : Frame Target := ⟨⟨0, 1, false⟩,
  [.message 10, .message 11, .verified 12],
  [.message (.atom 107), .message (.binary .pair (.atom 107) (.atom 108)), .verified]⟩

example : projectStateFact bridge schema fact = some expected := by decide
example : projectStateFact bridge schema {fact with symbol := 21} = none := by decide
example : projectStateFact bridge schema {fact with persistent := true} = none := by decide
example : projectStateFact bridge schema
  {fact with arguments := [.atom 51, .atom 7, message, marker message]} = none := by decide
example : projectStateFact bridge schema
  {fact with arguments := [.atom 50, message, .atom 7, marker message]} = none := by decide
-- The other marker genuinely verifies, but proves the wrong state message.
example : projectedTrue bridge (marker (.atom 99)) = true := by decide
example : projectStateFact bridge schema
  {fact with arguments := [.atom 50, .atom 7, message, marker (.atom 99)]} = none := by decide
example : projectStateFact bridge schema
  {fact with arguments := [.atom 50, .atom 7, message, .atom 2]} = none := by decide
example : projectStateFact bridge {schema with verifiedLink := fun _ => some (1, ⟨1, 8⟩)} fact = none := by decide
example : projectStateFact bridge {schema with verifiedLink := fun _ => some (9, key)} fact = none := by decide
example : projectStateFact bridge {schema with verifiedLink := fun _ => none} fact = none := by decide
example : projectStateFact bridge schema {fact with arguments := [.atom 50]} = none := by decide
example : projectStateFact bridge schema {fact with arguments := fact.arguments ++ [.atom 7]} = none := by decide

def recipient : Key := ⟨1, 7⟩
def encryptionBridge : SignatureBridge := {bridge with
  policy := {bridge.policy with encryptionSymbol := some 11, decryptionSymbol := some 12}
  keyOfAtom := fun n => if n = 9 then some key else if n = 10 then some recipient else none
  surfaceKey := fun k => if k = key then some 9 else if k = recipient then some 10 else none}
def encryptedSignature : GroundTerm :=
  .app2 11 (.app2 4 message (.atom 9)) (.app1 5 (.atom 10))
def decryptedMarker (privateKey : Nat) : GroundTerm :=
  .app3 3 (.app2 12 encryptedSignature (.atom privateKey)) message (.app1 5 (.atom 9))
example : projectStateFact encryptionBridge schema
  {fact with arguments := [.atom 50, .atom 7, message, decryptedMarker 10]} = some expected := by decide
example : projectStateFact encryptionBridge schema
  {fact with arguments := [.atom 50, .atom 7, message, decryptedMarker 9]} = none := by decide
example : projectStateFact encryptionBridge schema
  {fact with arguments := [.atom 50,
    .app2 12 (.app2 11 (.atom 7) (.app1 5 (.atom 10))) (.atom 10), message,
    decryptedMarker 10]} = some expected := by decide

#print axioms verified_marker_sound
#print axioms project_state_header_sound
end SylphTRFormal.TamarinSurfaceStateBridgeTests

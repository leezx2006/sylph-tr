import TamarinSurfaceTrace

set_option autoImplicit false
namespace SylphTRFormal.TamarinSurfaceTraceTests
open TamarinSurfaceSubstitution
open TamarinSurfaceRuleExecution
open TamarinSurfaceTrace

def policy : CryptoGuardPolicy := {
  equalityFactSymbol := 1
  trueAtom := 2
  verifySymbol := 3
  signSymbol := 4
  publicKeySymbol := 5
}

def message : GroundTerm := .app2 6 (.atom 7) (.atom 8)
def secretKey : GroundTerm := .atom 9
def validSignature : GroundTerm := .app2 4 message secretKey
def publicKey : GroundTerm := .app1 5 secretKey
def validVerification : GroundTerm := .app3 3 validSignature message publicKey
def invalidVerification : GroundTerm := .app3 3 validSignature (.atom 99) publicKey

example : normalizeTerm policy validVerification = .atom 2 := by decide
example : normalizeTerm policy invalidVerification ≠ .atom 2 := by decide

example : guardsHold policy [⟨false, 1, [validVerification, .atom 2]⟩] = true := by decide
example : guardsHold policy [⟨false, 1, [invalidVerification, .atom 2]⟩] = false := by decide
example : guardsHold policy [⟨false, 1, [validVerification]⟩] = false := by decide

def encryptionPolicy : CryptoGuardPolicy := {
  policy with encryptionSymbol := some 15, decryptionSymbol := some 16
}
def ciphertext : GroundTerm := .app2 15 validSignature publicKey
def recovered : GroundTerm := .app2 16 ciphertext secretKey
example : normalizeTerm encryptionPolicy recovered = validSignature := by decide
example : normalizeTerm encryptionPolicy (.app2 16 ciphertext (.atom 99)) ≠ validSignature := by decide
example : normalizeTerm encryptionPolicy (.app2 16 validSignature secretKey) ≠ message := by decide
example : guardsHold encryptionPolicy [⟨false, 1,
  [ciphertext, .app2 15 recovered publicKey]⟩] = true := by decide
example : normalizeTerm encryptionPolicy (.app3 3 recovered message publicKey) = .atom 2 := by decide
example : normalizeTerm encryptionPolicy
  (.app3 3 (.app2 4 ciphertext secretKey) ciphertext publicKey) = .atom 2 := by decide
example : normalizeTerm encryptionPolicy
  (.app3 3 (.app2 4 ciphertext secretKey) message publicKey) ≠ .atom 2 := by decide
#print axioms normalize_matching_decryption
#print axioms normalize_wrong_decryption_stuck

def freshness : SurfaceFact := ⟨false, 10, [.variable 0]⟩
def persistentSession : SurfaceFact := ⟨true, 11, [.variable 0]⟩
def networkInput : SurfaceFact := ⟨false, 12, [.variable 0]⟩

def sender : SurfaceRule := {
  premises := [freshness]
  bindings := []
  actions := []
  conclusions := [
    ⟨false, 13, [.variable 0]⟩,
    persistentSession
  ]
}

def receiver : SurfaceRule := {
  premises := [persistentSession, networkInput]
  bindings := []
  actions := [⟨false, 14, [.variable 0]⟩]
  conclusions := []
}

def freshMessage : GroundTerm := .atom 20
def initialPool : FactPool := [⟨false, 10, [freshMessage]⟩]
def honestOps : List TraceOp := [
  .applyRule 0,
  .enqueueOutput 13 freshMessage,
  .deliverPacket 12 0,
  .applyRule 1
]

example : (runTrace policy [sender, receiver] honestOps
    ⟨initialPool, [], []⟩).isSome = true := by decide

example : (runTrace policy [sender, receiver]
    [.applyRule 0, .applyRule 1]
    ⟨initialPool, [], []⟩).isNone = true := by decide

example : (runTrace policy [sender, receiver]
    [.applyRule 0, .enqueueOutput 13 (.atom 21)]
    ⟨initialPool, [], []⟩).isNone = true := by decide

example : (match runTrace policy [sender, receiver] honestOps
    ⟨initialPool, [], []⟩ with
  | none => false
  | some final =>
      final.queue.isEmpty &&
      final.actions.contains ⟨false, 14, [freshMessage]⟩ &&
      final.pool.contains ⟨true, 11, [freshMessage]⟩
  ) = true := by decide

def validVerificationPattern : SurfaceTerm :=
  .app3 3
    (.app2 4 (.app2 6 (.atom 7) (.atom 8)) (.atom 9))
    (.app2 6 (.atom 7) (.atom 8))
    (.app1 5 (.atom 9))

def invalidVerificationPattern : SurfaceTerm :=
  .app3 3
    (.app2 4 (.app2 6 (.atom 7) (.atom 8)) (.atom 9))
    (.atom 99)
    (.app1 5 (.atom 9))

def guardedRule (verification : SurfaceTerm) : SurfaceRule := {
  premises := []
  bindings := []
  actions := [⟨false, 1, [verification, .atom 2]⟩]
  conclusions := []
}

example : (executeRuleWithGuards policy [] (guardedRule validVerificationPattern)).isSome = true := by decide
example : (executeRuleWithGuards policy [] (guardedRule invalidVerificationPattern)).isNone = true := by decide

example : ∃ final, runTrace policy [sender, receiver] honestOps
    ⟨initialPool, [], []⟩ = some final :=
  run_trace_sound policy [sender, receiver] honestOps ⟨initialPool, [], []⟩ (by decide)

#print axioms execute_rule_with_guards_sound
#print axioms run_trace_sound
end SylphTRFormal.TamarinSurfaceTraceTests

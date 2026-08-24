import CompleteCertificate
import ContractSemantics

/-!
# Executable T7/T8 examples
-/

namespace SemanticAdequacy.NativeTamarin.CompleteExamples

open SemanticAdequacy.NativeTamarin
open SemanticAdequacy

def identity : Term := .var 0
def session : Term := .var 1
def payload : Term := .var 2
def freshness : Term := .var 3
def signingKey : Term := .publicName 7

def signedBody : Term :=
  .pair identity (.pair session (.pair payload freshness))

def freshFact : Fact where
  tag := 99
  arguments := [freshness]
  persistent := false

def receiveFact : Fact where
  tag := 10
  arguments := [.sign signedBody signingKey]
  persistent := false

def commitAll : Event where
  tag := 20
  arguments := [identity, session, payload, freshness]

def commitDrifted : Event where
  tag := 20
  arguments := [identity, session, session, freshness]

def goldRule : Rule where
  premises := [freshFact, receiveFact]
  actions := [commitAll]
  conclusions := []

def driftedRule : Rule where
  premises := [freshFact, receiveFact]
  actions := [commitDrifted]
  conclusions := []

def goldModel : Model := { rules := [goldRule] }
def driftedModel : Model := { rules := [driftedRule] }

def fieldBridge (slot : SemanticSlot) (fieldPath : TermPath)
    (commitIndex : Nat) : SlotBridge where
  slot := slot
  field := {
    ruleIndex := 0
    receivePremiseIndex := 1
    receiveArgumentIndex := 0
    signedContainerPath := []
    signedPayloadPath := fieldPath
    commitActionIndex := 0
    commitArgumentIndex := commitIndex
  }

def identityBridge : SlotBridge :=
  fieldBridge .identity [.pairLeft] 0

def sessionBridge : SlotBridge :=
  fieldBridge .session [.pairRight, .pairLeft] 1

def payloadBridge : SlotBridge :=
  fieldBridge .payload [.pairRight, .pairRight, .pairLeft] 2

def freshnessFieldBridge : SlotBridge :=
  fieldBridge .freshness [.pairRight, .pairRight, .pairRight] 3

def freshnessBridge : FreshnessBridge where
  field := freshnessFieldBridge.field
  freshPremiseIndex := 0
  freshArgumentIndex := 0
  freshFactTag := 99

def fourBindings : FourSlotBindings where
  identity := identityBridge
  session := sessionBridge
  payload := payloadBridge
  freshness := freshnessBridge
  identityKind := rfl
  sessionKind := rfl
  payloadKind := rfl

def wrongFreshTagBindings : FourSlotBindings :=
  { fourBindings with
    freshness := { freshnessBridge with freshFactTag := 100 } }

theorem four_semantic_slots_pass :
    semanticBindingsCheck goldModel fourBindings = true := by
  decide

theorem payload_joint_drift_is_rejected :
    semanticBindingsCheck driftedModel fourBindings = false := by
  decide

theorem wrong_fresh_source_tag_is_rejected :
    semanticBindingsCheck goldModel wrongFreshTagBindings = false := by
  decide

def identitySubstitution : Substitution := fun identifier => .var identifier

def witness : WitnessStep where
  ruleIndex := 0
  substitution := identitySubstitution

def initial : State := [freshFact, receiveFact]

def positiveCommit (trace : Trace) : Bool :=
  match trace with
  | [event] => decide (event = commitAll)
  | _ => false

def safeCommit (trace : Trace) : Bool :=
  match trace with
  | [] => true
  | [event] => decide (event = commitAll)
  | _ => false

def noCommitSafe (trace : Trace) : Bool :=
  match trace with
  | [] => true
  | _ => false

theorem bounded_universal_accepts_gold :
    boundedUniversalCheck goldModel initial [witness] 1 safeCommit = true := by
  decide

theorem bounded_universal_rejects_unsafe_property :
    boundedUniversalCheck goldModel initial [witness] 1 noCommitSafe = false := by
  decide

def strictException : ExceptionDNF ExampleExceptionAtom :=
  [[.receiverRevealed, .beforeCommit]]

theorem complete_t7_t8_certificate_passes :
    completeBoundedCertificateCheck goldModel initial [witness] positiveCommit
      fourBindings strictException strictException [witness] 1 safeCommit
      (5 : Nat) 5 = true := by
  decide

theorem complete_certificate_rejects_joint_drift :
    completeBoundedCertificateCheck driftedModel initial [witness]
      (fun trace => decide (trace.length = 1)) fourBindings
      strictException strictException [witness] 1 (fun _ => true)
      (5 : Nat) 5 = false := by
  decide

end SemanticAdequacy.NativeTamarin.CompleteExamples

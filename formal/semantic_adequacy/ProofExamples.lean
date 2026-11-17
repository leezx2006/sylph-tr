import TraceExceptionSemantics

/-!
# Executable gold and semantic-drift witnesses
-/

namespace SemanticAdequacy.NativeTamarin.Examples

open SemanticAdequacy.NativeTamarin

def payload : Term := .var 0
def session : Term := .var 1
def signerKey : Term := .publicName 7
def signedMessage : Term := .sign (.pair session payload) signerKey

def receiveFact : Fact where
  tag := 10
  arguments := [signedMessage]
  persistent := false

def commitPayload : Event where
  tag := 20
  arguments := [payload]

def commitSessionOnly : Event where
  tag := 20
  arguments := [session]

def goldRule : Rule where
  premises := [receiveFact]
  actions := [commitPayload]
  conclusions := []

def driftedRule : Rule where
  premises := [receiveFact]
  actions := [commitSessionOnly]
  conclusions := []

def goldModel : Model := { rules := [goldRule] }
def driftedModel : Model := { rules := [driftedRule] }

def payloadBridge : PayloadBridge where
  ruleIndex := 0
  receivePremiseIndex := 0
  receiveArgumentIndex := 0
  signedContainerPath := []
  signedPayloadPath := [.pairRight]
  commitActionIndex := 0
  commitArgumentIndex := 0

theorem gold_payload_bridge_passes :
    payloadBridgeCheck goldModel payloadBridge = true := by
  decide

theorem joint_payload_drift_bridge_fails :
    payloadBridgeCheck driftedModel payloadBridge = false := by
  decide

def identitySubstitution : Substitution := fun identifier => .var identifier

def goldWitness : WitnessStep where
  ruleIndex := 0
  substitution := identitySubstitution

def positiveCommit (trace : Trace) : Bool :=
  match trace with
  | [_] => true
  | _ => false

theorem gold_positive_witness_passes :
    positiveCheck goldModel [receiveFact] [goldWitness] positiveCommit = true := by
  decide

theorem tampered_rule_index_fails :
    positiveCheck goldModel [receiveFact]
      [{ ruleIndex := 1, substitution := identitySubstitution }]
      positiveCommit = false := by
  decide

theorem missing_premise_fails :
    positiveCheck goldModel [] [goldWitness] positiveCommit = false := by
  decide

def strictException : ExceptionDNF ExampleExceptionAtom :=
  [[.receiverRevealed, .beforeCommit]]

theorem gold_full_certificate_passes :
    certificateCheck goldModel [receiveFact] [goldWitness] positiveCommit
      payloadBridge strictException strictException true (5 : Nat) 5 = true := by
  decide

theorem drifted_full_certificate_rejects :
    certificateCheck driftedModel [receiveFact] [goldWitness] positiveCommit
      payloadBridge strictException strictException true (5 : Nat) 5 = false := by
  decide

theorem mismatched_hash_rejects :
    certificateCheck goldModel [receiveFact] [goldWitness] positiveCommit
      payloadBridge strictException strictException true (5 : Nat) 6 = false := by
  decide

theorem widened_exception_rejects :
    certificateCheck goldModel [receiveFact] [goldWitness] positiveCommit
      payloadBridge widenedReceiverException strictException true (5 : Nat) 5 = false := by
  decide

end SemanticAdequacy.NativeTamarin.Examples

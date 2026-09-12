import SignatureHonestRouting

set_option autoImplicit false
namespace SylphTRFormal.SignatureHonestRoutingTests
open SignatureCryptoTerms SignatureBlock SignatureStateFrames SignatureStateMachine SignatureHonestRouting

def senderState : State Message :=
  ⟨fun n => if n = 0 then some (.atom 10) else none, [(7, .atom 8)], fun n => n = 9⟩

def sender : Machine Message :=
  ⟨senderState, [⟨⟨3, 4, false⟩, [.message 5], [.message (.atom 11)]⟩], 4⟩

def route : List RouteReference := [.local 0, .publicAtom 1]

example : sourceRoutePattern route = some (.pair (.ref 0) (.atom 1)) := by rfl
example : targetRoutePattern route = some (.binary .pair (.ref 0) (.atom 1)) := by rfl

example : sourceRouteInput route senderState 0 = some (.atom 10) := by decide
example : sourceRouteInput route senderState 1 = some (.atom 1) := by decide
example : sourceRouteInput route senderState 2 = none := by decide
example : targetRouteInput route (encodeState senderState) 0 = some (encode (.atom 10)) := by decide
example : targetRouteInput route (encodeState senderState) 1 = some (encode (.atom 1)) := by decide

example : (sourceHandoff 2 route sender).actor = 2 := by decide
example : (sourceHandoff 2 route sender).pool = sender.pool := by rfl
example : (sourceHandoff 2 route sender).runtime.events = sender.runtime.events := by rfl
example : (sourceHandoff 2 route sender).runtime.locals 0 = some (.atom 10) := by decide
example : (sourceHandoff 2 route sender).runtime.locals 1 = some (.atom 1) := by decide
example : (sourceHandoff 2 route sender).runtime.locals 2 = none := by decide
example : (sourceHandoff 2 route sender).runtime.verified 9 = false := by decide
example : targetHandoff 2 route (encodeMachine sender) = encodeMachine (sourceHandoff 2 route sender) :=
  handoff_compilation 2 route sender

example : sourcePacket route senderState = some [(0, .atom 10), (1, .atom 1)] := by decide
example : targetPacket route (encodeState senderState) =
    some (encodePacket [(0, .atom 10), (1, .atom 1)]) := by decide
example : (sourceTransmit 2 route sender).map (fun m => m.runtime.locals 0) =
    some (some (.atom 10)) := by decide
example : sourceTransmit 2 [.local 999] sender = none := by decide
example : targetTransmit 2 route (encodeMachine sender) =
    (sourceTransmit 2 route sender).map encodeMachine :=
  transmit_compilation 2 route sender

def queued : Network Message :=
  [[(0, .atom 20)], [(0, .atom 30)]]

example : sourceEnqueue route sender [] =
    some [[(0, .atom 10), (1, .atom 1)]] := by decide
example : targetEnqueue route (encodeMachine sender) [] =
    (sourceEnqueue route sender []).map encodeNetwork :=
  enqueue_compilation route sender []
example : (sourceDeliver 2 1 queued sender).map
    (fun result => (result.1, result.2.runtime.locals 0)) =
      some ([[(0, .atom 20)]], some (.atom 30)) := by decide
example : sourceDeliver 2 2 queued sender = none := by decide
example : targetDeliver 2 1 (encodeNetwork queued) (encodeMachine sender) =
    (sourceDeliver 2 1 queued sender).map encodeDelivery :=
  deliver_compilation 2 1 queued sender
example : (sourceReplayDeliver 2 1 queued sender).map
    (fun result => (result.1.length, result.2.runtime.locals 0)) =
      some (2, some (.atom 30)) := by decide
example : sourceReplayDeliver 2 2 queued sender = none := by decide
example : targetReplayDeliver 2 1 (encodeNetwork queued) (encodeMachine sender) =
    (sourceReplayDeliver 2 1 queued sender).map encodeDelivery :=
  replay_deliver_compilation 2 1 queued sender

def attackerKey : Key := ⟨1, 7⟩
def otherKey : Key := ⟨2, 8⟩
def attackerContext : KeyContext := ⟨[attackerKey], [attackerKey, otherKey]⟩
def observedPacket : Packet Message := [(0, .atom 10), (1, .atom 11)]
def observedKnowledge : Knowledge Message := sourceObservePacket [] observedPacket

example : observedKnowledge = [.atom 10, .atom 11] := by decide
example : targetObservePacket [] (encodePacket observedPacket) =
    encodeKnowledge observedKnowledge := observe_packet_compilation [] observedPacket
example : (targetPacket route (encodeState senderState)).map
    (targetObservePacket (encodeKnowledge [])) =
      (sourcePacket route senderState).map
        (fun packet => encodeKnowledge (sourceObservePacket [] packet)) :=
  observe_route_packet_compilation [] route senderState
example : sourceDeduce attackerContext observedKnowledge (.pair 0 1) =
    some (.pair (.atom 10) (.atom 11)) := by decide
example : sourceDeduce attackerContext [.signed (.atom 10) attackerKey] (.first 0) = none := by decide
example : sourceDeduce attackerContext [.signed (.atom 10) attackerKey] (.decrypt 0 attackerKey) = none := by decide
example : sourceDeduce attackerContext [.encrypted (.atom 10) attackerKey] (.decrypt 0 attackerKey) =
    some (.atom 10) := by decide
example : sourceDeduce attackerContext [.encrypted (.atom 10) otherKey] (.decrypt 0 otherKey) = none := by decide

def attackerProgram : List DeductionAction :=
  [.pair 0 1, .sign 2 attackerKey, .encrypt 2 otherKey]

example : sourceKnowledgeClosure attackerContext attackerProgram observedKnowledge =
    some [.atom 10, .atom 11, .pair (.atom 10) (.atom 11),
      .signed (.pair (.atom 10) (.atom 11)) attackerKey,
      .encrypted (.pair (.atom 10) (.atom 11)) otherKey] := by decide
example : targetKnowledgeClosure attackerContext attackerProgram (encodeKnowledge observedKnowledge) =
    (sourceKnowledgeClosure attackerContext attackerProgram observedKnowledge).map encodeKnowledge :=
  knowledge_closure_compilation attackerContext attackerProgram observedKnowledge

example (refs : List RouteReference) (state : State Message) (slot : Nat) :
    targetRouteInput refs (encodeState state) slot =
      (sourceRouteInput refs state slot).map encode :=
  route_input_compilation refs state slot

#print axioms route_input_compilation
#print axioms route_pattern_compilation
#print axioms handoff_compilation
#print axioms routed_machine_compilation
#print axioms packet_compilation
#print axioms packet_input_compilation
#print axioms transmit_compilation
#print axioms removePacketAt_compilation
#print axioms enqueue_compilation
#print axioms deliver_compilation
#print axioms replay_deliver_compilation
#print axioms observe_packet_compilation
#print axioms observe_route_packet_compilation
#print axioms deduce_compilation
#print axioms knowledge_closure_compilation

end SylphTRFormal.SignatureHonestRoutingTests

import SignatureStateMachine

/-!
A finite honest message handoff for the existing experimental machine.
Only explicitly listed local values and public atoms are transferred into the
next rule's input environment. State frames and observations are preserved;
verification capabilities are cleared by `enterRule`.

This is a finite executability and attacker-action witness, not a complete
Dolev-Yao network. It models indexed scheduling, copy-replay and bounded,
explicit constructor/destructor actions over observed packets. It does not
model a least-fixed-point attacker closure, arbitrary message synthesis,
Tamarin `In`/`Out` substitution, freshness, unbounded traces or MSR scheduling.
Connecting Python-extracted message paths to raw parsed Tamarin syntax remains
a separate checked obligation.
-/
set_option autoImplicit false
namespace SylphTRFormal.SignatureHonestRouting
open SignatureCryptoTerms SignatureBlock SignatureStateFrames SignatureStateMachine

inductive RouteReference where
  | local : Nat → RouteReference
  | publicAtom : Nat → RouteReference
  deriving DecidableEq

def referenceSlot : RouteReference → Nat
  | .local slot => slot
  | .publicAtom slot => slot

def sourceRouteValue (reference : RouteReference) (state : State Message) : Option Message :=
  match reference with
  | .local slot => state.locals slot
  | .publicAtom slot => some (.atom slot)

def targetRouteValue (reference : RouteReference) (state : State Target) : Option Target :=
  match reference with
  | .local slot => state.locals slot
  | .publicAtom slot => some (.atom slot)

theorem route_value_compilation (reference : RouteReference) (state : State Message) :
    targetRouteValue reference (encodeState state) =
      (sourceRouteValue reference state).map encode := by
  cases reference <;> rfl

def sourceReferenceExpression : RouteReference → SourceExpr
  | .local slot => .ref slot
  | .publicAtom slot => .atom slot

def targetReferenceExpression : RouteReference → TargetExpr
  | .local slot => .ref slot
  | .publicAtom slot => .atom slot

theorem reference_expression_compilation (reference : RouteReference) :
    targetReferenceExpression reference = compileExpr (sourceReferenceExpression reference) := by
  cases reference <;> rfl

def sourceRoutePatternFrom : RouteReference → List RouteReference → SourceExpr
  | first, [] => sourceReferenceExpression first
  | first, next :: rest => .pair (sourceReferenceExpression first) (sourceRoutePatternFrom next rest)

def targetRoutePatternFrom : RouteReference → List RouteReference → TargetExpr
  | first, [] => targetReferenceExpression first
  | first, next :: rest => .binary .pair (targetReferenceExpression first) (targetRoutePatternFrom next rest)

theorem route_pattern_from_compilation (first : RouteReference) (rest : List RouteReference) :
    targetRoutePatternFrom first rest = compileExpr (sourceRoutePatternFrom first rest) := by
  induction rest generalizing first with
  | nil => exact reference_expression_compilation first
  | cons next rest ih =>
      simp only [targetRoutePatternFrom, sourceRoutePatternFrom, compileExpr,
        reference_expression_compilation, ih]

def sourceRoutePattern : List RouteReference → Option SourceExpr
  | [] => none
  | first :: rest => some (sourceRoutePatternFrom first rest)

def targetRoutePattern : List RouteReference → Option TargetExpr
  | [] => none
  | first :: rest => some (targetRoutePatternFrom first rest)

theorem route_pattern_compilation (references : List RouteReference) :
    targetRoutePattern references = (sourceRoutePattern references).map compileExpr := by
  cases references with
  | nil => rfl
  | cons first rest => simp [targetRoutePattern, sourceRoutePattern, route_pattern_from_compilation]

def sourceRouteInput : List RouteReference → State Message → Nat → Option Message
  | [], _, _ => none
  | reference :: rest, state, slot =>
      if referenceSlot reference = slot then sourceRouteValue reference state
      else sourceRouteInput rest state slot

def targetRouteInput : List RouteReference → State Target → Nat → Option Target
  | [], _, _ => none
  | reference :: rest, state, slot =>
      if referenceSlot reference = slot then targetRouteValue reference state
      else targetRouteInput rest state slot

abbrev Packet (α : Type) := List (Nat × α)

def encodePacket (packet : Packet Message) : Packet Target :=
  packet.map (fun (slot, value) => (slot, encode value))

def sourcePacket : List RouteReference → State Message → Option (Packet Message)
  | [], _ => some []
  | reference :: rest, state => do
      let value ← sourceRouteValue reference state
      let tail ← sourcePacket rest state
      pure ((referenceSlot reference, value) :: tail)

def targetPacket : List RouteReference → State Target → Option (Packet Target)
  | [], _ => some []
  | reference :: rest, state => do
      let value ← targetRouteValue reference state
      let tail ← targetPacket rest state
      pure ((referenceSlot reference, value) :: tail)

theorem packet_compilation (references : List RouteReference) (state : State Message) :
    targetPacket references (encodeState state) =
      (sourcePacket references state).map encodePacket := by
  induction references with
  | nil => rfl
  | cons reference rest ih =>
      simp only [targetPacket, sourcePacket]
      rw [route_value_compilation, ih]
      cases sourceRouteValue reference state <;> cases sourcePacket rest state <;> rfl

def packetInput {α : Type} : Packet α → Nat → Option α
  | [], _ => none
  | (packetSlot, value) :: rest, slot =>
      if packetSlot = slot then some value else packetInput rest slot

theorem packet_input_compilation (packet : Packet Message) (slot : Nat) :
    packetInput (encodePacket packet) slot = (packetInput packet slot).map encode := by
  induction packet with
  | nil => rfl
  | cons first rest ih =>
      rcases first with ⟨packetSlot, value⟩
      by_cases same : packetSlot = slot
      · subst slot
        simp [encodePacket, packetInput]
      · change packetInput ((packetSlot, encode value) :: encodePacket rest) slot =
          (packetInput ((packetSlot, value) :: rest) slot).map encode
        simp only [packetInput, same, if_false]
        exact ih

theorem route_input_compilation (references : List RouteReference) (state : State Message) (slot : Nat) :
    targetRouteInput references (encodeState state) slot =
      (sourceRouteInput references state slot).map encode := by
  induction references with
  | nil => rfl
  | cons reference rest ih =>
      cases reference <;> rename_i referenceIndex <;> by_cases same : referenceIndex = slot
      · subst slot
        simp [targetRouteInput, sourceRouteInput, referenceSlot, targetRouteValue,
          sourceRouteValue, encodeState]
      · simp only [targetRouteInput, sourceRouteInput, referenceSlot, same, if_false]
        exact ih
      · subst slot
        simp [targetRouteInput, sourceRouteInput, referenceSlot, targetRouteValue,
          sourceRouteValue, encode]
      · simp only [targetRouteInput, sourceRouteInput, referenceSlot, same, if_false]
        exact ih

def sourceHandoff (actor : Nat) (references : List RouteReference) (machine : Machine Message) :
    Machine Message :=
  enterRule actor (sourceRouteInput references machine.runtime) machine

def targetHandoff (actor : Nat) (references : List RouteReference) (machine : Machine Target) :
    Machine Target :=
  enterRule actor (targetRouteInput references machine.runtime) machine

def sourceTransmit (actor : Nat) (references : List RouteReference) (machine : Machine Message) :
    Option (Machine Message) := do
  let packet ← sourcePacket references machine.runtime
  pure (enterRule actor (packetInput packet) machine)

def targetTransmit (actor : Nat) (references : List RouteReference) (machine : Machine Target) :
    Option (Machine Target) := do
  let packet ← targetPacket references machine.runtime
  pure (enterRule actor (packetInput packet) machine)

theorem packet_enter_compilation (actor : Nat) (packet : Packet Message) (machine : Machine Message) :
    enterRule actor (packetInput (encodePacket packet)) (encodeMachine machine) =
      encodeMachine (enterRule actor (packetInput packet) machine) := by
  cases machine with
  | mk runtime pool oldActor =>
      simp only [enterRule, encodeMachine]
      congr 2
      congr 1
      funext slot
      exact packet_input_compilation packet slot

theorem handoff_compilation (actor : Nat) (references : List RouteReference) (machine : Machine Message) :
    targetHandoff actor references (encodeMachine machine) =
      encodeMachine (sourceHandoff actor references machine) := by
  cases machine with
  | mk runtime pool oldActor =>
      simp only [targetHandoff, sourceHandoff, encodeMachine, enterRule, encodeState]
      congr
      funext slot
      exact route_input_compilation references runtime slot

theorem transmit_compilation (actor : Nat) (references : List RouteReference) (machine : Machine Message) :
    targetTransmit actor references (encodeMachine machine) =
      (sourceTransmit actor references machine).map encodeMachine := by
  unfold targetTransmit sourceTransmit
  change (do
      let packet ← targetPacket references (encodeState machine.runtime)
      pure (enterRule actor (packetInput packet) (encodeMachine machine))) = _
  rw [packet_compilation]
  cases packetResult : sourcePacket references machine.runtime with
  | none => rfl
  | some packet =>
      simp only [Option.map_some, Bind.bind, Option.bind]
      exact congrArg some (packet_enter_compilation actor packet machine)

/-!
A finite schedulable network. Sending appends a concrete packet; ordinary
delivery chooses one queued packet by index and removes it. This makes delay
and reordering explicit. Copy-replay and bounded deduction are defined below;
arbitrary packet synthesis remains excluded.
-/
abbrev Network (α : Type) := List (Packet α)

def encodeNetwork (network : Network Message) : Network Target :=
  network.map encodePacket

def removePacketAt {α : Type} : Nat → Network α → Option (Packet α × Network α)
  | _, [] => none
  | 0, packet :: rest => some (packet, rest)
  | index + 1, packet :: rest => do
      let selected ← removePacketAt index rest
      pure (selected.1, packet :: selected.2)

theorem removePacketAt_compilation (index : Nat) (network : Network Message) :
    removePacketAt index (encodeNetwork network) =
      (removePacketAt index network).map
        (fun selected => (encodePacket selected.1, encodeNetwork selected.2)) := by
  induction index generalizing network with
  | zero => cases network <;> rfl
  | succ index ih =>
      cases network with
      | nil => rfl
      | cons packet rest =>
          simp only [encodeNetwork, List.map_cons, removePacketAt]
          change (do
              let selected ← removePacketAt index (encodeNetwork rest)
              pure (selected.1, encodePacket packet :: selected.2)) = _
          rw [ih]
          cases selected : removePacketAt index rest with
          | none => rfl
          | some result =>
              rcases result with ⟨chosen, remaining⟩
              rfl

def sourceEnqueue (references : List RouteReference) (machine : Machine Message)
    (network : Network Message) : Option (Network Message) := do
  let packet ← sourcePacket references machine.runtime
  pure (network ++ [packet])

def targetEnqueue (references : List RouteReference) (machine : Machine Target)
    (network : Network Target) : Option (Network Target) := do
  let packet ← targetPacket references machine.runtime
  pure (network ++ [packet])

theorem enqueue_compilation (references : List RouteReference) (machine : Machine Message)
    (network : Network Message) :
    targetEnqueue references (encodeMachine machine) (encodeNetwork network) =
      (sourceEnqueue references machine network).map encodeNetwork := by
  unfold targetEnqueue sourceEnqueue
  change (do
      let packet ← targetPacket references (encodeState machine.runtime)
      pure (encodeNetwork network ++ [packet])) = _
  rw [packet_compilation]
  cases packetResult : sourcePacket references machine.runtime with
  | none => rfl
  | some packet => simp [encodeNetwork]

def encodeDelivery (delivery : Network Message × Machine Message) :
    Network Target × Machine Target :=
  (encodeNetwork delivery.1, encodeMachine delivery.2)

def sourceDeliver (actor index : Nat) (network : Network Message)
    (machine : Machine Message) : Option (Network Message × Machine Message) := do
  let selected ← removePacketAt index network
  pure (selected.2, enterRule actor (packetInput selected.1) machine)

def targetDeliver (actor index : Nat) (network : Network Target)
    (machine : Machine Target) : Option (Network Target × Machine Target) := do
  let selected ← removePacketAt index network
  pure (selected.2, enterRule actor (packetInput selected.1) machine)

theorem deliver_compilation (actor index : Nat) (network : Network Message)
    (machine : Machine Message) :
    targetDeliver actor index (encodeNetwork network) (encodeMachine machine) =
      (sourceDeliver actor index network machine).map encodeDelivery := by
  unfold targetDeliver sourceDeliver
  rw [removePacketAt_compilation]
  cases selected : removePacketAt index network with
  | none => rfl
  | some result =>
      rcases result with ⟨packet, remaining⟩
      simp only [Option.map_some, Bind.bind, Option.bind]
      rw [packet_enter_compilation]
      rfl

def sourceReplayDeliver (actor index : Nat) (network : Network Message)
    (machine : Machine Message) : Option (Network Message × Machine Message) := do
  let selected ← removePacketAt index network
  pure (network, enterRule actor (packetInput selected.1) machine)

def targetReplayDeliver (actor index : Nat) (network : Network Target)
    (machine : Machine Target) : Option (Network Target × Machine Target) := do
  let selected ← removePacketAt index network
  pure (network, enterRule actor (packetInput selected.1) machine)

theorem replay_deliver_compilation (actor index : Nat) (network : Network Message)
    (machine : Machine Message) :
    targetReplayDeliver actor index (encodeNetwork network) (encodeMachine machine) =
      (sourceReplayDeliver actor index network machine).map encodeDelivery := by
  unfold targetReplayDeliver sourceReplayDeliver
  rw [removePacketAt_compilation]
  cases selected : removePacketAt index network with
  | none => rfl
  | some result =>
      rcases result with ⟨packet, remaining⟩
      simp only [Option.map_some, Bind.bind, Option.bind]
      rw [packet_enter_compilation]
      rfl

/-!
A bounded attacker-knowledge program over the existing constructor fragment.
It is intentionally not a least fixed point and has no signature-message
recovery rule. Every derived value names earlier knowledge slots explicitly.
-/
abbrev Knowledge (α : Type) := List α

def encodeKnowledge (knowledge : Knowledge Message) : Knowledge Target :=
  knowledge.map encode

def packetValues {α : Type} (packet : Packet α) : List α :=
  packet.map Prod.snd

def sourceObservePacket (knowledge : Knowledge Message) (packet : Packet Message) :
    Knowledge Message :=
  knowledge ++ packetValues packet

def targetObservePacket (knowledge : Knowledge Target) (packet : Packet Target) :
    Knowledge Target :=
  knowledge ++ packetValues packet

theorem observe_packet_compilation (knowledge : Knowledge Message) (packet : Packet Message) :
    targetObservePacket (encodeKnowledge knowledge) (encodePacket packet) =
      encodeKnowledge (sourceObservePacket knowledge packet) := by
  simp [targetObservePacket, sourceObservePacket, encodeKnowledge, encodePacket,
    packetValues, List.map_append, Function.comp_def]

theorem observe_route_packet_compilation (knowledge : Knowledge Message)
    (references : List RouteReference) (state : State Message) :
    (targetPacket references (encodeState state)).map
        (targetObservePacket (encodeKnowledge knowledge)) =
      (sourcePacket references state).map
        (fun packet => encodeKnowledge (sourceObservePacket knowledge packet)) := by
  rw [packet_compilation]
  cases sourcePacket references state with
  | none => rfl
  | some packet => exact congrArg some (observe_packet_compilation knowledge packet)

def knowledgeLookup {α : Type} : Nat → Knowledge α → Option α
  | _, [] => none
  | 0, value :: _ => some value
  | index + 1, _ :: rest => knowledgeLookup index rest

theorem knowledge_lookup_compilation (index : Nat) (knowledge : Knowledge Message) :
    knowledgeLookup index (encodeKnowledge knowledge) =
      (knowledgeLookup index knowledge).map encode := by
  induction index generalizing knowledge with
  | zero => cases knowledge <;> rfl
  | succ index ih =>
      cases knowledge with
      | nil => rfl
      | cons head tail =>
          change knowledgeLookup index (encodeKnowledge tail) =
            (knowledgeLookup index tail).map encode
          exact ih tail

inductive DeductionAction where
  | pair : Nat → Nat → DeductionAction
  | first : Nat → DeductionAction
  | second : Nat → DeductionAction
  | sign : Nat → Key → DeductionAction
  | encrypt : Nat → Key → DeductionAction
  | decrypt : Nat → Key → DeductionAction
  deriving DecidableEq

def sourceDeduce (context : KeyContext) (knowledge : Knowledge Message) :
    DeductionAction → Option Message
  | .pair left right => do
      pure (.pair (← knowledgeLookup left knowledge) (← knowledgeLookup right knowledge))
  | .first index => (knowledgeLookup index knowledge).bind (sourceProject true)
  | .second index => (knowledgeLookup index knowledge).bind (sourceProject false)
  | .sign index key =>
      if key ∈ context.privateKeys then
        (knowledgeLookup index knowledge).map (fun message => .signed message key)
      else none
  | .encrypt index key =>
      if key ∈ context.publicKeys then
        (knowledgeLookup index knowledge).map (fun message => .encrypted message key)
      else none
  | .decrypt index key =>
      if key ∈ context.privateKeys then
        (knowledgeLookup index knowledge).bind (fun message => sourceDecrypt message key)
      else none

def targetDeduce (context : KeyContext) (knowledge : Knowledge Target) :
    DeductionAction → Option Target
  | .pair left right => do
      pure (.binary .pair (← knowledgeLookup left knowledge) (← knowledgeLookup right knowledge))
  | .first index => (knowledgeLookup index knowledge).bind (targetProject true)
  | .second index => (knowledgeLookup index knowledge).bind (targetProject false)
  | .sign index key =>
      if key ∈ context.privateKeys then
        (knowledgeLookup index knowledge).map (fun message => .binary .sign message (.privateKey key))
      else none
  | .encrypt index key =>
      if key ∈ context.publicKeys then
        (knowledgeLookup index knowledge).map
          (fun message => .binary .aenc message (.publicKey (.privateKey key)))
      else none
  | .decrypt index key =>
      if key ∈ context.privateKeys then
        (knowledgeLookup index knowledge).bind (fun message => decryptTarget message key)
      else none

theorem deduce_compilation (context : KeyContext) (knowledge : Knowledge Message)
    (action : DeductionAction) :
    targetDeduce context (encodeKnowledge knowledge) action =
      (sourceDeduce context knowledge action).map encode := by
  cases action with
  | pair left right =>
      simp only [targetDeduce, sourceDeduce]
      rw [knowledge_lookup_compilation, knowledge_lookup_compilation]
      cases knowledgeLookup left knowledge <;>
        cases knowledgeLookup right knowledge <;> rfl
  | first index =>
      simp only [targetDeduce, sourceDeduce]
      rw [knowledge_lookup_compilation]
      cases value : knowledgeLookup index knowledge with
      | none => rfl
      | some message => exact project_compilation true message
  | second index =>
      simp only [targetDeduce, sourceDeduce]
      rw [knowledge_lookup_compilation]
      cases value : knowledgeLookup index knowledge with
      | none => rfl
      | some message => exact project_compilation false message
  | sign index key =>
      simp only [targetDeduce, sourceDeduce]
      rw [knowledge_lookup_compilation]
      by_cases available : key ∈ context.privateKeys
      · simp only [available, if_true]
        cases knowledgeLookup index knowledge <;> rfl
      · simp [available]
  | encrypt index key =>
      simp only [targetDeduce, sourceDeduce]
      rw [knowledge_lookup_compilation]
      by_cases available : key ∈ context.publicKeys
      · simp only [available, if_true]
        cases knowledgeLookup index knowledge <;> rfl
      · simp [available]
  | decrypt index key =>
      simp only [targetDeduce, sourceDeduce]
      rw [knowledge_lookup_compilation]
      by_cases available : key ∈ context.privateKeys
      · simp only [available, if_true]
        cases value : knowledgeLookup index knowledge with
        | none => rfl
        | some message => exact decrypt_compilation message key
      · simp [available]

def sourceKnowledgeStep (context : KeyContext) (action : DeductionAction)
    (knowledge : Knowledge Message) : Option (Knowledge Message) :=
  (sourceDeduce context knowledge action).map (fun value => knowledge ++ [value])

def targetKnowledgeStep (context : KeyContext) (action : DeductionAction)
    (knowledge : Knowledge Target) : Option (Knowledge Target) :=
  (targetDeduce context knowledge action).map (fun value => knowledge ++ [value])

theorem knowledge_step_compilation (context : KeyContext) (action : DeductionAction)
    (knowledge : Knowledge Message) :
    targetKnowledgeStep context action (encodeKnowledge knowledge) =
      (sourceKnowledgeStep context action knowledge).map encodeKnowledge := by
  unfold targetKnowledgeStep sourceKnowledgeStep
  rw [deduce_compilation]
  cases sourceDeduce context knowledge action <;> simp [encodeKnowledge]

def sourceKnowledgeClosure (context : KeyContext) :
    List DeductionAction → Knowledge Message → Option (Knowledge Message)
  | [], knowledge => some knowledge
  | action :: rest, knowledge =>
      (sourceKnowledgeStep context action knowledge).bind
        (sourceKnowledgeClosure context rest)

def targetKnowledgeClosure (context : KeyContext) :
    List DeductionAction → Knowledge Target → Option (Knowledge Target)
  | [], knowledge => some knowledge
  | action :: rest, knowledge =>
      (targetKnowledgeStep context action knowledge).bind
        (targetKnowledgeClosure context rest)

theorem knowledge_closure_compilation (context : KeyContext) (actions : List DeductionAction)
    (knowledge : Knowledge Message) :
    targetKnowledgeClosure context actions (encodeKnowledge knowledge) =
      (sourceKnowledgeClosure context actions knowledge).map encodeKnowledge := by
  induction actions generalizing knowledge with
  | nil => rfl
  | cons action rest ih =>
      simp only [targetKnowledgeClosure, sourceKnowledgeClosure]
      rw [knowledge_step_compilation]
      cases next : sourceKnowledgeStep context action knowledge with
      | none => rfl
      | some nextKnowledge =>
          simp only [Option.map_some, Option.bind]
          exact ih nextKnowledge

theorem routed_machine_compilation (actor : Nat) (references : List RouteReference)
    (policy : AccessPolicy) (contexts : Nat → KeyContext) (program : List SourceOp)
    (machine : Machine Message) :
    runTargetMachine policy contexts (program.map compileOp)
        (targetHandoff actor references (encodeMachine machine)) =
      (runSourceMachine policy contexts program
        (sourceHandoff actor references machine)).map encodeMachine := by
  rw [handoff_compilation]
  exact run_machine_compilation policy contexts program (sourceHandoff actor references machine)

end SylphTRFormal.SignatureHonestRouting

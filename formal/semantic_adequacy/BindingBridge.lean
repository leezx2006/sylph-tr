import WitnessReplay

/-!
# Proof-carrying payload bindings

The bridge checker proves a deliberately local but security-relevant claim:
the payload argument emitted by a commit action is syntactically the payload
selected from the body of a signature in a receive premise.  Peer-origin
authentication remains a universal trace obligation discharged by Tamarin;
this module prevents the generated action interface from silently pointing at
a constant, another field, or an unprotected message component.
-/

namespace SemanticAdequacy.NativeTamarin

inductive PathStep where
  | pairLeft
  | pairRight
  | publicKeyBody
  | signatureBody
  | signatureKey
  | macBody
  | macKey
  | symmetricBody
  | symmetricKey
  | asymmetricBody
  | asymmetricKey
  | hashBody
  deriving BEq, ReflBEq, LawfulBEq, DecidableEq, Repr

abbrev TermPath := List PathStep

def descend : Term → PathStep → Option Term
  | .pair left _, .pairLeft => some left
  | .pair _ right, .pairRight => some right
  | .publicKey body, .publicKeyBody => some body
  | .sign body _, .signatureBody => some body
  | .sign _ key, .signatureKey => some key
  | .mac body _, .macBody => some body
  | .mac _ key, .macKey => some key
  | .symmetricEncrypt body _, .symmetricBody => some body
  | .symmetricEncrypt _ key, .symmetricKey => some key
  | .asymmetricEncrypt body _, .asymmetricBody => some body
  | .asymmetricEncrypt _ key, .asymmetricKey => some key
  | .hash body, .hashBody => some body
  | _, _ => none

def resolvePath : Term → TermPath → Option Term
  | term, [] => some term
  | term, step :: rest =>
      match descend term step with
      | none => none
      | some child => resolvePath child rest

theorem descend_substitution
    (substitution : Substitution) (term : Term) (step : PathStep)
    (child : Term)
    (hDescend : descend term step = some child) :
    descend (substitute substitution term) step =
      some (substitute substitution child) := by
  cases term <;> cases step <;> cases hDescend <;> rfl

/-- Resolving a constructor path commutes with instantiating rule variables. -/
theorem resolve_path_substitution
    (substitution : Substitution) :
    ∀ (term : Term) (path : TermPath) (result : Term),
      resolvePath term path = some result →
      resolvePath (substitute substitution term) path =
        some (substitute substitution result) := by
  intro term path
  induction path generalizing term with
  | nil =>
      intro result hResolve
      unfold resolvePath at hResolve
      cases hResolve
      rfl
  | cons step rest ih =>
      intro result hResolve
      unfold resolvePath at hResolve
      cases hDescend : descend term step with
      | none =>
          rw [hDescend] at hResolve
          cases hResolve
      | some child =>
          rw [hDescend] at hResolve
          unfold resolvePath
          rw [descend_substitution substitution term step child hDescend]
          exact ih child result hResolve

structure PayloadBridge where
  ruleIndex : Nat
  receivePremiseIndex : Nat
  receiveArgumentIndex : Nat
  signedContainerPath : TermPath
  signedPayloadPath : TermPath
  commitActionIndex : Nat
  commitArgumentIndex : Nat
  deriving Repr

def resolveSignedPayload (rule : Rule) (bridge : PayloadBridge) : Option Term :=
  match lookup rule.premises bridge.receivePremiseIndex with
  | none => none
  | some premise =>
      match lookup premise.arguments bridge.receiveArgumentIndex with
      | none => none
      | some received =>
          match resolvePath received bridge.signedContainerPath with
          | some (.sign body _) => resolvePath body bridge.signedPayloadPath
          | _ => none

def resolveCommitArgument (rule : Rule) (bridge : PayloadBridge) : Option Term :=
  match lookup rule.actions bridge.commitActionIndex with
  | none => none
  | some action => lookup action.arguments bridge.commitArgumentIndex

def payloadBridgeCheck (model : Model) (bridge : PayloadBridge) : Bool :=
  match lookup model.rules bridge.ruleIndex with
  | none => false
  | some rule =>
      match resolveSignedPayload rule bridge with
      | none => false
      | some payload =>
          match resolveCommitArgument rule bridge with
          | none => false
          | some commitArgument => decide (commitArgument = payload)

def PayloadBridgeValid (model : Model) (bridge : PayloadBridge) : Prop :=
  ∃ rule payload,
    lookup model.rules bridge.ruleIndex = some rule ∧
    resolveSignedPayload rule bridge = some payload ∧
    resolveCommitArgument rule bridge = some payload

/-- T7a: checker acceptance produces a concrete signed-payload/commit
equality witness. -/
theorem payload_bridge_check_sound
    {model : Model} {bridge : PayloadBridge}
    (hCheck : payloadBridgeCheck model bridge = true) :
    PayloadBridgeValid model bridge := by
  unfold payloadBridgeCheck at hCheck
  cases hRule : lookup model.rules bridge.ruleIndex with
  | none =>
      rw [hRule] at hCheck
      cases hCheck
  | some rule =>
      rw [hRule] at hCheck
      dsimp at hCheck
      cases hPayload : resolveSignedPayload rule bridge with
      | none =>
          rw [hPayload] at hCheck
          cases hCheck
      | some payload =>
          rw [hPayload] at hCheck
          dsimp at hCheck
          cases hCommit : resolveCommitArgument rule bridge with
          | none =>
              rw [hCommit] at hCheck
              cases hCheck
          | some commitArgument =>
              rw [hCommit] at hCheck
              have hSame : commitArgument = payload := of_decide_eq_true hCheck
              have hCommitPayload :
                  resolveCommitArgument rule bridge = some payload :=
                hCommit.trans (congrArg some hSame)
              exact ⟨rule, payload, hRule, hPayload, hCommitPayload⟩

theorem resolved_signed_payload_is_protected
    {rule : Rule} {bridge : PayloadBridge} {payload : Term}
    (hResolve : resolveSignedPayload rule bridge = some payload) :
    ∃ premise received body key,
      lookup rule.premises bridge.receivePremiseIndex = some premise ∧
      lookup premise.arguments bridge.receiveArgumentIndex = some received ∧
      resolvePath received bridge.signedContainerPath = some (.sign body key) ∧
      resolvePath body bridge.signedPayloadPath = some payload := by
  unfold resolveSignedPayload at hResolve
  cases hPremise : lookup rule.premises bridge.receivePremiseIndex with
  | none =>
      rw [hPremise] at hResolve
      cases hResolve
  | some premise =>
      rw [hPremise] at hResolve
      dsimp at hResolve
      cases hArgument : lookup premise.arguments bridge.receiveArgumentIndex with
      | none =>
          rw [hArgument] at hResolve
          cases hResolve
      | some received =>
          rw [hArgument] at hResolve
          dsimp at hResolve
          cases hContainer : resolvePath received bridge.signedContainerPath with
          | none =>
              rw [hContainer] at hResolve
              cases hResolve
          | some container =>
              rw [hContainer] at hResolve
              cases container with
              | sign body key =>
                  exact ⟨premise, received, body, key, rfl, hArgument,
                    hContainer, hResolve⟩
              | _ => cases hResolve

theorem lookup_map
    {α β : Type} (function : α → β) :
    ∀ (values : List α) (index : Nat),
      lookup (values.map function) index = (lookup values index).map function := by
  intro values index
  induction values generalizing index with
  | nil => cases index <;> rfl
  | cons head tail ih =>
      cases index with
      | zero => rfl
      | succ index => exact ih index

theorem resolve_commit_argument_sound
    {rule : Rule} {bridge : PayloadBridge} {payload : Term}
    (hResolve : resolveCommitArgument rule bridge = some payload) :
    ∃ action,
      lookup rule.actions bridge.commitActionIndex = some action ∧
      lookup action.arguments bridge.commitArgumentIndex = some payload := by
  unfold resolveCommitArgument at hResolve
  cases hAction : lookup rule.actions bridge.commitActionIndex with
  | none =>
      rw [hAction] at hResolve
      cases hResolve
  | some action =>
      rw [hAction] at hResolve
      dsimp at hResolve
      exact ⟨action, rfl, hResolve⟩

def EmittedPayloadBinding
    (emitted : Trace) (substitution : Substitution)
    (bridge : PayloadBridge) (payload : Term) : Prop :=
  ∃ action,
    lookup emitted bridge.commitActionIndex =
      some (instantiateEvent substitution action) ∧
    lookup (instantiateEvent substitution action).arguments
      bridge.commitArgumentIndex = some (substitute substitution payload)

/-- A semantic bridge witness continues to bind the emitted commit argument in
an actual accepted rule execution. -/
theorem payload_bridge_valid_execution_sound
    {model : Model} {bridge : PayloadBridge}
    {before after : State} {witness : WitnessStep} {emitted : Trace}
    (hValid : PayloadBridgeValid model bridge)
    (hIndex : witness.ruleIndex = bridge.ruleIndex)
    (hStep : ValidStep model before witness after emitted) :
    ∃ payload,
      (∃ rule, resolveSignedPayload rule bridge = some payload) ∧
      EmittedPayloadBinding emitted witness.substitution bridge payload := by
  rcases hValid with
    ⟨bridgeRule, payload, hBridgeRule, hPayload, hCommit⟩
  rcases hStep with ⟨stepRule, hStepRule, hValidRule⟩
  rw [hIndex] at hStepRule
  have hRules : stepRule = bridgeRule := by
    exact Option.some.inj (hStepRule.symm.trans hBridgeRule)
  subst stepRule
  rcases hValidRule with ⟨remainder, hConsumed, hAfter, hEmitted⟩
  rcases resolve_commit_argument_sound hCommit with
    ⟨action, hAction, hArgument⟩
  have hEmittedAction :
      lookup emitted bridge.commitActionIndex =
        some (instantiateEvent witness.substitution action) := by
    rw [hEmitted, lookup_map, hAction]
    rfl
  have hEmittedArgument :
      lookup (instantiateEvent witness.substitution action).arguments
        bridge.commitArgumentIndex =
        some (substitute witness.substitution payload) := by
    unfold instantiateEvent
    rw [lookup_map, hArgument]
    rfl
  exact ⟨payload, ⟨bridgeRule, hPayload⟩,
    ⟨action, hEmittedAction, hEmittedArgument⟩⟩

/-- T7b: checker acceptance continues to bind the emitted commit argument in
an actual accepted rule execution. -/
theorem payload_bridge_execution_sound
    {model : Model} {bridge : PayloadBridge}
    {before after : State} {witness : WitnessStep} {emitted : Trace}
    (hCheck : payloadBridgeCheck model bridge = true)
    (hIndex : witness.ruleIndex = bridge.ruleIndex)
    (hStep : ValidStep model before witness after emitted) :
    ∃ payload,
      (∃ rule, resolveSignedPayload rule bridge = some payload) ∧
      EmittedPayloadBinding emitted witness.substitution bridge payload := by
  exact payload_bridge_valid_execution_sound
    (payload_bridge_check_sound hCheck) hIndex hStep

end SemanticAdequacy.NativeTamarin

import BindingBridge

/-!
# T7: identity, session, payload, and freshness bindings

The same proof-carrying term-path discipline is used for identity, session,
and payload fields.  Freshness additionally requires the selected signed field
to be the argument of a distinguished, linear fresh-source premise.  In the
raw Tamarin bridge this distinguished tag must be translation-validated as the
built-in `Fr` fact; this file proves the checker for the reference model.
-/

namespace SemanticAdequacy.NativeTamarin

inductive SemanticSlot where
  | identity
  | session
  | payload
  | freshness
  deriving BEq, ReflBEq, LawfulBEq, DecidableEq, Repr

structure SlotBridge where
  slot : SemanticSlot
  field : PayloadBridge
  deriving Repr

def slotBridgeCheck (model : Model) (bridge : SlotBridge) : Bool :=
  payloadBridgeCheck model bridge.field

def SlotBridgeValid (model : Model) (bridge : SlotBridge) : Prop :=
  PayloadBridgeValid model bridge.field

theorem slot_bridge_check_sound
    {model : Model} {bridge : SlotBridge}
    (hCheck : slotBridgeCheck model bridge = true) :
    SlotBridgeValid model bridge := by
  exact payload_bridge_check_sound hCheck

theorem slot_bridge_execution_sound
    {model : Model} {bridge : SlotBridge}
    {before after : State} {witness : WitnessStep} {emitted : Trace}
    (hCheck : slotBridgeCheck model bridge = true)
    (hIndex : witness.ruleIndex = bridge.field.ruleIndex)
    (hStep : ValidStep model before witness after emitted) :
    ∃ value,
      (∃ rule, resolveSignedPayload rule bridge.field = some value) ∧
      EmittedPayloadBinding emitted witness.substitution bridge.field value := by
  exact payload_bridge_execution_sound hCheck hIndex hStep

structure FreshnessBridge where
  field : PayloadBridge
  freshPremiseIndex : Nat
  freshArgumentIndex : Nat
  freshFactTag : Nat
  deriving Repr

def resolveFreshPremise
    (rule : Rule) (bridge : FreshnessBridge) : Option Term :=
  match lookup rule.premises bridge.freshPremiseIndex with
  | none => none
  | some premise =>
      if premise.tag = bridge.freshFactTag ∧ premise.persistent = false then
        lookup premise.arguments bridge.freshArgumentIndex
      else
        none

def freshnessBridgeCheck (model : Model) (bridge : FreshnessBridge) : Bool :=
  match lookup model.rules bridge.field.ruleIndex with
  | none => false
  | some rule =>
      match resolveSignedPayload rule bridge.field with
      | none => false
      | some signedFresh =>
          match resolveCommitArgument rule bridge.field with
          | none => false
          | some committedFresh =>
              match resolveFreshPremise rule bridge with
              | none => false
              | some premiseFresh =>
                  decide
                    (committedFresh = signedFresh ∧ premiseFresh = signedFresh)

def FreshnessBridgeValid (model : Model) (bridge : FreshnessBridge) : Prop :=
  ∃ rule fresh,
    lookup model.rules bridge.field.ruleIndex = some rule ∧
    resolveSignedPayload rule bridge.field = some fresh ∧
    resolveCommitArgument rule bridge.field = some fresh ∧
    resolveFreshPremise rule bridge = some fresh

/-- The freshness checker simultaneously binds the commit argument, signed
field, and distinguished linear fresh-source premise. -/
theorem freshness_bridge_check_sound
    {model : Model} {bridge : FreshnessBridge}
    (hCheck : freshnessBridgeCheck model bridge = true) :
    FreshnessBridgeValid model bridge := by
  unfold freshnessBridgeCheck at hCheck
  cases hRule : lookup model.rules bridge.field.ruleIndex with
  | none =>
      rw [hRule] at hCheck
      cases hCheck
  | some rule =>
      rw [hRule] at hCheck
      dsimp at hCheck
      cases hSigned : resolveSignedPayload rule bridge.field with
      | none =>
          rw [hSigned] at hCheck
          cases hCheck
      | some signedFresh =>
          rw [hSigned] at hCheck
          dsimp at hCheck
          cases hCommit : resolveCommitArgument rule bridge.field with
          | none =>
              rw [hCommit] at hCheck
              cases hCheck
          | some committedFresh =>
              rw [hCommit] at hCheck
              dsimp at hCheck
              cases hFresh : resolveFreshPremise rule bridge with
              | none =>
                  rw [hFresh] at hCheck
                  cases hCheck
              | some premiseFresh =>
                  rw [hFresh] at hCheck
                  have hEqual :
                      committedFresh = signedFresh ∧
                        premiseFresh = signedFresh :=
                    of_decide_eq_true hCheck
                  exact ⟨rule, signedFresh, hRule, hSigned,
                    hCommit.trans (congrArg some hEqual.1),
                    hFresh.trans (congrArg some hEqual.2)⟩

/-- A resolved fresh source really is selected from a linear premise carrying
the configured fresh-fact tag. -/
theorem resolved_fresh_premise_has_declared_origin
    {rule : Rule} {bridge : FreshnessBridge} {fresh : Term}
    (hResolve : resolveFreshPremise rule bridge = some fresh) :
    ∃ premise,
      lookup rule.premises bridge.freshPremiseIndex = some premise ∧
      premise.tag = bridge.freshFactTag ∧
      premise.persistent = false ∧
      lookup premise.arguments bridge.freshArgumentIndex = some fresh := by
  unfold resolveFreshPremise at hResolve
  cases hPremise : lookup rule.premises bridge.freshPremiseIndex with
  | none =>
      rw [hPremise] at hResolve
      cases hResolve
  | some premise =>
      rw [hPremise] at hResolve
      dsimp at hResolve
      by_cases hOrigin :
          premise.tag = bridge.freshFactTag ∧ premise.persistent = false
      · rw [if_pos hOrigin] at hResolve
        exact ⟨premise, rfl, hOrigin.1, hOrigin.2, hResolve⟩
      · rw [if_neg hOrigin] at hResolve
        cases hResolve

theorem freshness_bridge_execution_sound
    {model : Model} {bridge : FreshnessBridge}
    {before after : State} {witness : WitnessStep} {emitted : Trace}
    (hCheck : freshnessBridgeCheck model bridge = true)
    (hIndex : witness.ruleIndex = bridge.field.ruleIndex)
    (hStep : ValidStep model before witness after emitted) :
    FreshnessBridgeValid model bridge ∧
      ∃ value,
        (∃ rule, resolveSignedPayload rule bridge.field = some value) ∧
        EmittedPayloadBinding emitted witness.substitution bridge.field value := by
  have hFresh := freshness_bridge_check_sound hCheck
  rcases hFresh with ⟨rule, fresh, hRule, hSigned, hCommit, hOrigin⟩
  have hField : PayloadBridgeValid model bridge.field :=
    ⟨rule, fresh, hRule, hSigned, hCommit⟩
  exact ⟨⟨rule, fresh, hRule, hSigned, hCommit, hOrigin⟩,
    payload_bridge_valid_execution_sound hField hIndex hStep⟩

/-! A realistic cross-rule freshness bridge.  A generator rule emits a
`Fresh` action from a linear `Fr` premise; a separate slot bridge binds the
accepted commit field.  Their temporal/value relation is an all-traces
obligation supplied to the T8 universal branch. -/

structure FreshGeneratorBridge where
  ruleIndex : Nat
  freshPremiseIndex : Nat
  freshArgumentIndex : Nat
  freshFactTag : Nat
  freshActionIndex : Nat
  freshActionArgumentIndex : Nat
  deriving Repr

def resolveGeneratorFreshPremise
    (rule : Rule) (bridge : FreshGeneratorBridge) : Option Term :=
  match lookup rule.premises bridge.freshPremiseIndex with
  | none => none
  | some premise =>
      if premise.tag = bridge.freshFactTag ∧ premise.persistent = false then
        lookup premise.arguments bridge.freshArgumentIndex
      else
        none

def resolveGeneratedFreshAction
    (rule : Rule) (bridge : FreshGeneratorBridge) : Option Term :=
  match lookup rule.actions bridge.freshActionIndex with
  | none => none
  | some action => lookup action.arguments bridge.freshActionArgumentIndex

def freshGeneratorCheck
    (model : Model) (bridge : FreshGeneratorBridge) : Bool :=
  match lookup model.rules bridge.ruleIndex with
  | none => false
  | some rule =>
      match resolveGeneratorFreshPremise rule bridge with
      | none => false
      | some premiseFresh =>
          match resolveGeneratedFreshAction rule bridge with
          | none => false
          | some actionFresh => decide (actionFresh = premiseFresh)

def FreshGeneratorValid
    (model : Model) (bridge : FreshGeneratorBridge) : Prop :=
  ∃ rule fresh,
    lookup model.rules bridge.ruleIndex = some rule ∧
    resolveGeneratorFreshPremise rule bridge = some fresh ∧
    resolveGeneratedFreshAction rule bridge = some fresh

theorem fresh_generator_check_sound
    {model : Model} {bridge : FreshGeneratorBridge}
    (hCheck : freshGeneratorCheck model bridge = true) :
    FreshGeneratorValid model bridge := by
  unfold freshGeneratorCheck at hCheck
  cases hRule : lookup model.rules bridge.ruleIndex with
  | none =>
      rw [hRule] at hCheck
      cases hCheck
  | some rule =>
      rw [hRule] at hCheck
      dsimp at hCheck
      cases hPremise : resolveGeneratorFreshPremise rule bridge with
      | none =>
          rw [hPremise] at hCheck
          cases hCheck
      | some premiseFresh =>
          rw [hPremise] at hCheck
          dsimp at hCheck
          cases hAction : resolveGeneratedFreshAction rule bridge with
          | none =>
              rw [hAction] at hCheck
              cases hCheck
          | some actionFresh =>
              rw [hAction] at hCheck
              have hSame : actionFresh = premiseFresh := of_decide_eq_true hCheck
              exact ⟨rule, premiseFresh, hRule, hPremise,
                hAction.trans (congrArg some hSame)⟩

def EmittedFreshOrigin
    (emitted : Trace) (substitution : Substitution)
    (bridge : FreshGeneratorBridge) (fresh : Term) : Prop :=
  ∃ action,
    lookup emitted bridge.freshActionIndex =
      some (instantiateEvent substitution action) ∧
    lookup (instantiateEvent substitution action).arguments
      bridge.freshActionArgumentIndex = some (substitute substitution fresh)

theorem fresh_generator_execution_sound
    {model : Model} {bridge : FreshGeneratorBridge}
    {before after : State} {witness : WitnessStep} {emitted : Trace}
    (hCheck : freshGeneratorCheck model bridge = true)
    (hIndex : witness.ruleIndex = bridge.ruleIndex)
    (hStep : ValidStep model before witness after emitted) :
    ∃ fresh,
      (∃ rule, resolveGeneratorFreshPremise rule bridge = some fresh) ∧
      EmittedFreshOrigin emitted witness.substitution bridge fresh := by
  rcases fresh_generator_check_sound hCheck with
    ⟨bridgeRule, fresh, hBridgeRule, hPremise, hActionFresh⟩
  rcases hStep with ⟨stepRule, hStepRule, hValidRule⟩
  rw [hIndex] at hStepRule
  have hRules : stepRule = bridgeRule := by
    exact Option.some.inj (hStepRule.symm.trans hBridgeRule)
  subst stepRule
  rcases hValidRule with ⟨remainder, hConsumed, hAfter, hEmitted⟩
  unfold resolveGeneratedFreshAction at hActionFresh
  cases hAction : lookup bridgeRule.actions bridge.freshActionIndex with
  | none =>
      rw [hAction] at hActionFresh
      cases hActionFresh
  | some action =>
      rw [hAction] at hActionFresh
      dsimp at hActionFresh
      have hEmittedAction :
          lookup emitted bridge.freshActionIndex =
            some (instantiateEvent witness.substitution action) := by
        rw [hEmitted, lookup_map, hAction]
        rfl
      have hEmittedArgument :
          lookup (instantiateEvent witness.substitution action).arguments
            bridge.freshActionArgumentIndex =
            some (substitute witness.substitution fresh) := by
        unfold instantiateEvent
        rw [lookup_map, hActionFresh]
        rfl
      exact ⟨fresh, ⟨bridgeRule, hPremise⟩,
        ⟨action, hEmittedAction, hEmittedArgument⟩⟩

structure CrossRuleFourSlotBindings where
  identity : SlotBridge
  session : SlotBridge
  payload : SlotBridge
  freshness : SlotBridge
  freshOrigin : FreshGeneratorBridge
  identityKind : identity.slot = .identity
  sessionKind : session.slot = .session
  payloadKind : payload.slot = .payload
  freshnessKind : freshness.slot = .freshness
  deriving Repr

def crossRuleSemanticBindingsCheck
    (model : Model) (bindings : CrossRuleFourSlotBindings) : Bool :=
  slotBridgeCheck model bindings.identity &&
    (slotBridgeCheck model bindings.session &&
      (slotBridgeCheck model bindings.payload &&
        (slotBridgeCheck model bindings.freshness &&
          freshGeneratorCheck model bindings.freshOrigin)))

structure CrossRuleSemanticBindingsValid
    (model : Model) (bindings : CrossRuleFourSlotBindings) : Prop where
  identity : SlotBridgeValid model bindings.identity
  session : SlotBridgeValid model bindings.session
  payload : SlotBridgeValid model bindings.payload
  freshness : SlotBridgeValid model bindings.freshness
  freshOrigin : FreshGeneratorValid model bindings.freshOrigin

private theorem cross_and_left {left right : Bool}
    (hBoth : (left && right) = true) : left = true := by
  cases left <;> cases right <;> cases hBoth <;> rfl

private theorem cross_and_right {left right : Bool}
    (hBoth : (left && right) = true) : right = true := by
  cases left <;> cases right <;> cases hBoth <;> rfl

theorem cross_rule_semantic_bindings_check_sound
    {model : Model} {bindings : CrossRuleFourSlotBindings}
    (hCheck : crossRuleSemanticBindingsCheck model bindings = true) :
    CrossRuleSemanticBindingsValid model bindings := by
  unfold crossRuleSemanticBindingsCheck at hCheck
  have hIdentity := cross_and_left hCheck
  have hRest := cross_and_right hCheck
  have hSession := cross_and_left hRest
  have hRest₂ := cross_and_right hRest
  have hPayload := cross_and_left hRest₂
  have hRest₃ := cross_and_right hRest₂
  have hFreshness := cross_and_left hRest₃
  have hOrigin := cross_and_right hRest₃
  exact {
    identity := slot_bridge_check_sound hIdentity
    session := slot_bridge_check_sound hSession
    payload := slot_bridge_check_sound hPayload
    freshness := slot_bridge_check_sound hFreshness
    freshOrigin := fresh_generator_check_sound hOrigin
  }

structure FourSlotBindings where
  identity : SlotBridge
  session : SlotBridge
  payload : SlotBridge
  freshness : FreshnessBridge
  identityKind : identity.slot = .identity
  sessionKind : session.slot = .session
  payloadKind : payload.slot = .payload
  deriving Repr

def semanticBindingsCheck
    (model : Model) (bindings : FourSlotBindings) : Bool :=
  slotBridgeCheck model bindings.identity &&
    (slotBridgeCheck model bindings.session &&
      (slotBridgeCheck model bindings.payload &&
        freshnessBridgeCheck model bindings.freshness))

structure SemanticBindingsValid
    (model : Model) (bindings : FourSlotBindings) : Prop where
  identity : SlotBridgeValid model bindings.identity
  session : SlotBridgeValid model bindings.session
  payload : SlotBridgeValid model bindings.payload
  freshness : FreshnessBridgeValid model bindings.freshness

private theorem semantic_and_left {left right : Bool}
    (hBoth : (left && right) = true) : left = true := by
  cases left <;> cases right <;> cases hBoth <;> rfl

private theorem semantic_and_right {left right : Bool}
    (hBoth : (left && right) = true) : right = true := by
  cases left <;> cases right <;> cases hBoth <;> rfl

theorem semantic_bindings_check_sound
    {model : Model} {bindings : FourSlotBindings}
    (hCheck : semanticBindingsCheck model bindings = true) :
    SemanticBindingsValid model bindings := by
  unfold semanticBindingsCheck at hCheck
  have hIdentity := semantic_and_left hCheck
  have hRest := semantic_and_right hCheck
  have hSession := semantic_and_left hRest
  have hRest₂ := semantic_and_right hRest
  have hPayload := semantic_and_left hRest₂
  have hFreshness := semantic_and_right hRest₂
  exact {
    identity := slot_bridge_check_sound hIdentity
    session := slot_bridge_check_sound hSession
    payload := slot_bridge_check_sound hPayload
    freshness := freshness_bridge_check_sound hFreshness
  }

end SemanticAdequacy.NativeTamarin

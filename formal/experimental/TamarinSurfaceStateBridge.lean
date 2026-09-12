import TamarinSurfaceSignatureBridge
import SignatureStateFrames

/-!
Checked, schema-directed projection of actual ground state facts to existing
typed frames. Owner literals, persistence and field order are checked. A
verified field must contain a successful signature expression for the exact
state message at its declared index and the declared key; raw `true` alone
does not establish provenance. This is not a proof of schema extraction,
authorization, session freshness, arbitrary initial fact admission or MSR
reachability. Projecting an arbitrary fact cannot establish its provenance.
-/
set_option autoImplicit false
namespace SylphTRFormal.TamarinSurfaceStateBridge
open SignatureCryptoTerms SignatureStateFrames TamarinSurfaceSubstitution
open TamarinSurfaceRuleExecution TamarinSurfaceSignatureBridge
open TamarinSurfaceTrace

structure StateFactSchema where
  symbol : Nat
  ownerTerm : GroundTerm
  header : Header
  layout : List Field
  -- Index is in the data vector, excluding the owner argument.
  verifiedLink : Nat → Option (Nat × Key)

def markerMatches (bridge : SignatureBridge) (expected : GroundTerm) (key : Key) : GroundTerm → Bool
  | .app3 symbol signature message publicKey =>
      decide (symbol = bridge.policy.verifySymbol ∧ message = expected ∧
        checkedProjectGround bridge publicKey = some (.publicKey (.privateKey key))) &&
      projectedGuardFact bridge ⟨false, bridge.policy.equalityFactSymbol,
        [.app3 symbol signature message publicKey, .atom bridge.policy.trueAtom]⟩
  | _ => false

theorem verified_marker_sound (bridge : SignatureBridge) (expected term : GroundTerm)
    (key : Key) (accepted : markerMatches bridge expected key term = true) :
    ∃ signature publicKey,
      term = .app3 bridge.policy.verifySymbol signature expected publicKey ∧
      checkedProjectGround bridge publicKey = some (.publicKey (.privateKey key)) ∧
      surfaceSignatureGuard bridge signature expected publicKey = true := by
  cases term with
  | atom _ => simp [markerMatches] at accepted
  | app0 _ => simp [markerMatches] at accepted
  | app1 _ _ => simp [markerMatches] at accepted
  | app2 _ _ _ => simp [markerMatches] at accepted
  | app3 symbol signature message publicKey =>
    simp only [markerMatches, Bool.and_eq_true, decide_eq_true_eq] at accepted
    rcases accepted with ⟨⟨rfl, rfl, keyMatches⟩, verifies⟩
    have rawGuard := projected_guard_fact_sound bridge
      ⟨false, bridge.policy.equalityFactSymbol,
        [.app3 bridge.policy.verifySymbol signature message publicKey,
         .atom bridge.policy.trueAtom]⟩ verifies
    refine ⟨signature, publicKey, rfl, keyMatches, ?_⟩
    simpa [guardFact, surfaceSignatureGuard, normalizeTerm] using rawGuard

def projectStateCells (bridge : SignatureBridge) (schema : StateFactSchema)
    (data : List GroundTerm) : List Field → List GroundTerm → Option (List (Cell Target))
  | [], [] => some []
  | .message _ :: fields, term :: terms => do
      let value ← checkedProjectGround bridge (normalizeTerm bridge.policy term)
      let rest ← projectStateCells bridge schema data fields terms
      pure (.message value :: rest)
  | .verified slot :: fields, term :: terms => do
      let (messageIndex, key) ← schema.verifiedLink slot
      let expected ← data[messageIndex]?
      if markerMatches bridge expected key term then
        (projectStateCells bridge schema data fields terms).map (.verified :: ·)
      else none
  | _, _ => none

def projectStateFact (bridge : SignatureBridge) (schema : StateFactSchema)
    (fact : GroundFact) : Option (Frame Target) :=
  if fact.symbol = schema.symbol ∧ fact.persistent = schema.header.persistent then
    match fact.arguments with
    | owner :: data =>
      if owner = schema.ownerTerm then
        (projectStateCells bridge schema data schema.layout data).map
          (fun cells => ⟨schema.header, schema.layout, cells⟩)
      else none
    | [] => none
  else none

theorem project_state_header_sound (bridge : SignatureBridge) (schema : StateFactSchema)
    (fact : GroundFact) (frame : Frame Target)
    (accepted : projectStateFact bridge schema fact = some frame) :
    fact.symbol = schema.symbol ∧ fact.persistent = frame.header.persistent ∧
    fact.arguments.head? = some schema.ownerTerm ∧
    frame.header = schema.header ∧ frame.layout = schema.layout := by
  unfold projectStateFact at accepted
  split at accepted
  next headerMatches =>
    cases args : fact.arguments with
    | nil => simp [args] at accepted
    | cons owner data =>
      simp only [args] at accepted
      split at accepted
      next ownerMatches =>
        cases cells : projectStateCells bridge schema data schema.layout data with
        | none => simp [cells] at accepted
        | some values =>
          simp [cells] at accepted
          subst frame
          exact ⟨headerMatches.1, headerMatches.2, by simp [ownerMatches], rfl, rfl⟩
      next => contradiction
  next => contradiction

end SylphTRFormal.TamarinSurfaceStateBridge

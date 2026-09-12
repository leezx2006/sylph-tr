import TamarinSurfaceTrace
import SignatureCryptoTerms

/-!
A narrow bridge between the constructor terms extracted from generated
Tamarin rules and the existing typed signature target terms.  The projection
is deliberately partial.  It recognizes only atoms, binary tuples,
signatures, public-key construction, and optionally asymmetric ciphertexts.
Projection inspects syntax only and grants no plaintext knowledge. Atom and key interpretations are
explicit inputs, so a generated witness must expose rather than guess the
renaming between the two finite representations.

The raw projection alone is not trusted: checkedProjectGround requires an
explicit inverse to recover the original term.  This proves a soundness
direction for every accepted signature guard in the finite fragment, and a
canonical positive correspondence when the supplied mapping round-trips.
It is not a refinement to Tamarin's official parser, equational theory,
multiset-rewrite semantics, adversary model, or trace logic.
-/
set_option autoImplicit false
namespace SylphTRFormal.TamarinSurfaceSignatureBridge
open SignatureCryptoTerms
open TamarinSurfaceSubstitution
open TamarinSurfaceTrace
open TamarinSurfaceRuleExecution

structure SignatureBridge where
  policy : CryptoGuardPolicy
  pairSymbol : Nat
  keyOfAtom : Nat → Option Key
  messageAtom : Nat → Nat
  surfaceAtom : Nat → Option Nat
  surfaceKey : Key → Option Nat

def projectGround (bridge : SignatureBridge) : GroundTerm → Option Target
  | .atom atom =>
      match bridge.keyOfAtom atom with
      | some key => some (.privateKey key)
      | none => some (.atom (bridge.messageAtom atom))
  | .app0 _ => none
  | .app1 symbol argument =>
      if symbol = bridge.policy.publicKeySymbol then
        (projectGround bridge argument).map Target.publicKey
      else none
  | .app2 symbol left right =>
      if symbol = bridge.pairSymbol then do
        pure (.binary .pair (← projectGround bridge left) (← projectGround bridge right))
      else if symbol = bridge.policy.signSymbol then do
        pure (.binary .sign (← projectGround bridge left) (← projectGround bridge right))
      else if bridge.policy.encryptionSymbol = some symbol then do
        pure (.binary .aenc (← projectGround bridge left) (← projectGround bridge right))
      else none
  | .app3 _ _ _ _ => none

-- Meta-level decoding for the checker, not an adversary message-recovery operation.
def reifyGround (bridge : SignatureBridge) : Target → Option GroundTerm
  | .atom atom => (bridge.surfaceAtom atom).map GroundTerm.atom
  | .privateKey key => (bridge.surfaceKey key).map GroundTerm.atom
  | .publicKey argument =>
      (reifyGround bridge argument).map (.app1 bridge.policy.publicKeySymbol)
  | .binary .pair left right => do
      pure (.app2 bridge.pairSymbol (← reifyGround bridge left) (← reifyGround bridge right))
  | .binary .sign left right => do
      pure (.app2 bridge.policy.signSymbol (← reifyGround bridge left) (← reifyGround bridge right))
  | .binary .aenc left right => do
      let symbol ← bridge.policy.encryptionSymbol
      pure (.app2 symbol (← reifyGround bridge left) (← reifyGround bridge right))

-- A supplied renaming is untrusted until the concrete term round-trips.
def checkedProjectGround (bridge : SignatureBridge) (term : GroundTerm) : Option Target := do
  let target ← projectGround bridge term
  if reifyGround bridge target = some term then some target else none

theorem checked_projection_roundtrip (bridge : SignatureBridge)
    (term : GroundTerm) (target : Target)
    (accepted : checkedProjectGround bridge term = some target) :
    reifyGround bridge target = some term := by
  unfold checkedProjectGround at accepted
  cases h : projectGround bridge term with
  | none => simp [h] at accepted
  | some value =>
    simp only [h] at accepted
    change (if reifyGround bridge value = some term then some value else none) =
      some target at accepted
    split at accepted
    next roundtrip =>
      cases Option.some.inj accepted
      exact roundtrip
    next => contradiction

theorem checked_projection_injective (bridge : SignatureBridge)
    (left right : GroundTerm) (target : Target)
    (leftAccepted : checkedProjectGround bridge left = some target)
    (rightAccepted : checkedProjectGround bridge right = some target) : left = right := by
  exact Option.some.inj ((checked_projection_roundtrip bridge left target leftAccepted).symm.trans
    (checked_projection_roundtrip bridge right target rightAccepted))

private theorem decrypted_target_shape (ciphertext result : Target) (key : Key)
    (accepted : decryptTarget ciphertext key = some result) :
    ciphertext = .binary .aenc result (.publicKey (.privateKey key)) := by
  unfold decryptTarget at accepted
  split at accepted
  next message recipient =>
    split at accepted
    next sameKey =>
      cases Option.some.inj accepted
      subst recipient
      rfl
    next => contradiction
  next => contradiction

-- Successful typed decryption of round-tripped inputs entails the corresponding
-- raw decryption equation. No plaintext is obtained merely by projecting syntax.
theorem checked_decryption_correspondence (bridge : SignatureBridge) (enc dec : Nat)
    (ciphertext rawKey : GroundTerm) (projectedCipher result : Target) (key : Key)
    (encryption : bridge.policy.encryptionSymbol = some enc)
    (decryption : bridge.policy.decryptionSymbol = some dec)
    (distinct : enc ≠ dec) (notSigning : dec ≠ bridge.policy.signSymbol)
    (cipherChecked : checkedProjectGround bridge ciphertext = some projectedCipher)
    (keyChecked : checkedProjectGround bridge rawKey = some (.privateKey key))
    (decrypted : decryptTarget projectedCipher key = some result) :
    ∃ plaintext, reifyGround bridge result = some plaintext ∧
      normalizeTerm bridge.policy (.app2 dec ciphertext rawKey) =
        normalizeTerm bridge.policy plaintext := by
  have shape := decrypted_target_shape projectedCipher result key decrypted
  have cipherRound := checked_projection_roundtrip bridge ciphertext projectedCipher cipherChecked
  have keyRound := checked_projection_roundtrip bridge rawKey (.privateKey key) keyChecked
  cases keySource : bridge.surfaceKey key with
  | none => simp [reifyGround, keySource] at keyRound
  | some atom =>
    have keySame : .atom atom = rawKey := by
      simpa [reifyGround, keySource] using keyRound
    cases plaintextSource : reifyGround bridge result with
    | none => simp [shape, reifyGround, encryption, plaintextSource] at cipherRound
    | some plaintext =>
      have cipherSame : .app2 enc plaintext (.app1 bridge.policy.publicKeySymbol (.atom atom)) =
          ciphertext := by
        simpa [shape, reifyGround, encryption, keySource, plaintextSource] using cipherRound
      refine ⟨plaintext, rfl, ?_⟩
      rw [← cipherSame, ← keySame]
      exact normalize_matching_decryption bridge.policy enc dec atom plaintext
        encryption decryption distinct notSigning

def surfaceSignatureGuard (bridge : SignatureBridge) (signature message publicKey : GroundTerm) : Bool :=
  normalizeTerm bridge.policy
      (.app3 bridge.policy.verifySymbol signature message publicKey) ==
    .atom bridge.policy.trueAtom

def projectedSignatureGuard (bridge : SignatureBridge)
    (signature message publicKey : GroundTerm) : Bool :=
  match checkedProjectGround bridge signature, checkedProjectGround bridge message,
      checkedProjectGround bridge publicKey with
  | some projectedSignature, some projectedMessage, some projectedPublicKey =>
      verifyTarget projectedMessage projectedSignature projectedPublicKey
  | _, _, _ => false

private theorem verified_target_shape (message signature publicKey : Target)
    (accepted : verifyTarget message signature publicKey = true) :
    ∃ key, signature = .binary .sign message (.privateKey key) ∧
      publicKey = .publicKey (.privateKey key) := by
  unfold verifyTarget at accepted
  split at accepted
  next signedMessage signer verifier =>
    simp only [Bool.and_eq_true, decide_eq_true_eq] at accepted
    have messageSame := accepted.1
    have keySame := accepted.2
    subst signedMessage
    subst verifier
    exact ⟨signer, rfl, rfl⟩
  next => contradiction

theorem projected_signature_guard_sound (bridge : SignatureBridge)
    (signature message publicKey : GroundTerm)
    (accepted : projectedSignatureGuard bridge signature message publicKey = true) :
    surfaceSignatureGuard bridge signature message publicKey = true := by
  unfold projectedSignatureGuard at accepted
  cases hs : checkedProjectGround bridge signature with
  | none => simp [hs] at accepted
  | some sig =>
    cases hm : checkedProjectGround bridge message with
    | none => simp [hs, hm] at accepted
    | some msg =>
      cases hp : checkedProjectGround bridge publicKey with
      | none => simp [hs, hm, hp] at accepted
      | some pk =>
        simp only [hs, hm, hp] at accepted
        obtain ⟨key, sigShape, pkShape⟩ := verified_target_shape msg sig pk accepted
        have sigRound := checked_projection_roundtrip bridge signature sig hs
        have msgRound := checked_projection_roundtrip bridge message msg hm
        have pkRound := checked_projection_roundtrip bridge publicKey pk hp
        cases hk : bridge.surfaceKey key with
        | none => simp [pkShape, reifyGround, hk] at pkRound
        | some atom =>
          have signatureSame : .app2 bridge.policy.signSymbol message (.atom atom) = signature := by
            simpa [sigShape, reifyGround, hk, msgRound] using sigRound
          have publicKeySame : .app1 bridge.policy.publicKeySymbol (.atom atom) = publicKey := by
            simpa [pkShape, reifyGround, hk] using pkRound
          rw [← signatureSame, ← publicKeySame]
          simp [surfaceSignatureGuard, normalizeTerm]

def projectedTrue (bridge : SignatureBridge) : GroundTerm → Bool
  | .atom atom => atom == bridge.policy.trueAtom
  | .app3 symbol signature message publicKey =>
      if symbol = bridge.policy.verifySymbol then
        projectedSignatureGuard bridge signature message publicKey
      else false
  | _ => false

theorem projected_true_sound (bridge : SignatureBridge) (term : GroundTerm)
    (accepted : projectedTrue bridge term = true) :
    normalizeTerm bridge.policy term = .atom bridge.policy.trueAtom := by
  cases term with
  | atom atom => simpa [projectedTrue, normalizeTerm] using accepted
  | app0 symbol => simp [projectedTrue] at accepted
  | app1 symbol argument => simp [projectedTrue] at accepted
  | app2 symbol left right => simp [projectedTrue] at accepted
  | app3 symbol signature message publicKey =>
    simp only [projectedTrue] at accepted
    split at accepted
    next sameSymbol =>
      subst symbol
      have sound := projected_signature_guard_sound bridge signature message publicKey accepted
      simpa [surfaceSignatureGuard] using sound
    next => contradiction

-- Extend the existing finite normalizer, not the official Tamarin theory.
-- Truth is distinguished from message/key renaming. Other normal forms must
-- round-trip before comparing their typed projections.
def normalizedTruthEvidence (bridge : SignatureBridge) : GroundTerm → Bool
  | .atom atom => atom == bridge.policy.trueAtom
  | .app3 symbol signature message publicKey =>
      if symbol = bridge.policy.verifySymbol then
        projectedSignatureGuard bridge (normalizeTerm bridge.policy signature)
          (normalizeTerm bridge.policy message) (normalizeTerm bridge.policy publicKey)
      else false
  | _ => false

def normalizedProjectedEqual (bridge : SignatureBridge) (left right : GroundTerm) : Bool :=
  let l := normalizeTerm bridge.policy left
  let r := normalizeTerm bridge.policy right
  if l = .atom bridge.policy.trueAtom ∧ r = .atom bridge.policy.trueAtom then
    normalizedTruthEvidence bridge left && normalizedTruthEvidence bridge right
  else match checkedProjectGround bridge l, checkedProjectGround bridge r with
    | some a, some b => decide (a = b)
    | _, _ => false

theorem normalized_projected_equal_sound (bridge : SignatureBridge) (left right : GroundTerm)
    (accepted : normalizedProjectedEqual bridge left right = true) :
    normalizeTerm bridge.policy left = normalizeTerm bridge.policy right := by
  unfold normalizedProjectedEqual at accepted
  dsimp only at accepted
  split at accepted
  next truths => exact truths.1.trans truths.2.symm
  next =>
    cases hl : checkedProjectGround bridge (normalizeTerm bridge.policy left) with
    | none => simp [hl] at accepted
    | some a =>
      cases hr : checkedProjectGround bridge (normalizeTerm bridge.policy right) with
      | none => simp [hl, hr] at accepted
      | some b =>
        have same : a = b := by simpa [hl, hr] using accepted
        subst b
        exact checked_projection_injective bridge _ _ a hl hr

-- Identical raw terms, independently verified truths, or checked normal forms.
-- Unknown unequal constructors and renaming collisions still fail closed.
def projectedGuardFact (bridge : SignatureBridge) (fact : GroundFact) : Bool :=
  if fact.symbol = bridge.policy.equalityFactSymbol then
    match fact.arguments with
    | [left, right] =>
        if left = right then true else
          (projectedTrue bridge left && projectedTrue bridge right) ||
            normalizedProjectedEqual bridge left right
    | _ => false
  else true

theorem projected_guard_fact_sound (bridge : SignatureBridge) (fact : GroundFact)
    (accepted : projectedGuardFact bridge fact = true) :
    guardFact bridge.policy fact = true := by
  unfold projectedGuardFact at accepted
  split at accepted
  next equalitySymbol =>
    split at accepted
    next left right arguments =>
      split at accepted
      next sameTerms => simp [guardFact, equalitySymbol, arguments, sameTerms]
      next =>
        cases oldCheck : (projectedTrue bridge left && projectedTrue bridge right) with
        | true =>
          have checks : projectedTrue bridge left = true ∧ projectedTrue bridge right = true := by
            simpa only [Bool.and_eq_true] using oldCheck
          have leftTrue := projected_true_sound bridge left checks.1
          have rightTrue := projected_true_sound bridge right checks.2
          simp [guardFact, equalitySymbol, arguments, leftTrue, rightTrue]
        | false =>
          have normalCheck : normalizedProjectedEqual bridge left right = true := by
            simpa [oldCheck] using accepted
          have same := normalized_projected_equal_sound bridge left right normalCheck
          simp [guardFact, equalitySymbol, arguments, same]
    next => contradiction
  next notEquality => simp [guardFact, notEquality]

def executeProjectedRule (bridge : SignatureBridge) (pool : FactPool)
    (rule : SurfaceRule) : Option RuleExecution := do
  let execution ← executeRule pool rule
  if execution.actions.all (projectedGuardFact bridge) then some execution else none

theorem execute_projected_rule_refinement (bridge : SignatureBridge)
    (pool : FactPool) (rule : SurfaceRule) (result : RuleExecution)
    (accepted : executeProjectedRule bridge pool rule = some result) :
    executeRuleWithGuards bridge.policy pool rule = some result := by
  cases executed : executeRule pool rule with
  | none => simp [executeProjectedRule, executed] at accepted
  | some execution =>
    have acceptedFacts : (∀ fact ∈ execution.actions, projectedGuardFact bridge fact = true) ∧
        execution = result := by simpa [executeProjectedRule, executed] using accepted
    rcases acceptedFacts with ⟨checks, rfl⟩
    have rawChecks : guardsHold bridge.policy execution.actions = true := by
      apply List.all_eq_true.mpr
      intro fact member
      exact projected_guard_fact_sound bridge fact (checks fact member)
    simp [executeRuleWithGuards, executed, rawChecks]

-- The adapter reuses the existing pool matcher and queue operations. Only
-- rule guard evaluation is replaced by the typed, round-trip-checked guard.
def stepProjectedTrace (bridge : SignatureBridge) (rules : List SurfaceRule)
    (state : TraceState) (operation : TraceOp) : Option TraceState :=
  match operation with
  | .applyRule index => do
      let rule ← rules[index]?
      let execution ← executeProjectedRule bridge state.pool rule
      pure ⟨execution.nextPool, state.queue, state.actions ++ execution.actions⟩
  | _ => stepTrace bridge.policy rules state operation

theorem step_projected_trace_refinement (bridge : SignatureBridge)
    (rules : List SurfaceRule) (state final : TraceState) (operation : TraceOp)
    (accepted : stepProjectedTrace bridge rules state operation = some final) :
    stepTrace bridge.policy rules state operation = some final := by
  cases operation with
  | applyRule index =>
    cases selected : rules[index]? with
    | none => simp [stepProjectedTrace, selected] at accepted
    | some rule =>
      cases executed : executeProjectedRule bridge state.pool rule with
      | none => simp [stepProjectedTrace, selected, executed] at accepted
      | some execution =>
        have rawExecution := execute_projected_rule_refinement bridge state.pool rule execution executed
        simpa [stepProjectedTrace, stepTrace, selected, executed, rawExecution] using accepted
  | enqueueOutput symbol message => exact accepted
  | deliverPacket symbol index => exact accepted

def runProjectedTrace (bridge : SignatureBridge) (rules : List SurfaceRule) :
    List TraceOp → TraceState → Option TraceState
  | [], state => some state
  | operation :: rest, state => do
      let next ← stepProjectedTrace bridge rules state operation
      runProjectedTrace bridge rules rest next

theorem run_projected_trace_refinement (bridge : SignatureBridge)
    (rules : List SurfaceRule) (operations : List TraceOp) (initial final : TraceState)
    (accepted : runProjectedTrace bridge rules operations initial = some final) :
    runTrace bridge.policy rules operations initial = some final := by
  induction operations generalizing initial with
  | nil => exact accepted
  | cons operation rest ih =>
    cases stepped : stepProjectedTrace bridge rules initial operation with
    | none => simp [runProjectedTrace, stepped] at accepted
    | some next =>
      have rawStep := step_projected_trace_refinement bridge rules initial next operation stepped
      have remaining : runProjectedTrace bridge rules rest next = some final := by
        simpa [runProjectedTrace, stepped] using accepted
      simpa [runTrace, rawStep] using ih next remaining

theorem canonical_signature_projection (bridge : SignatureBridge)
    (message : GroundTerm) (keyAtom : Nat) (key : Key) (projectedMessage : Target)
    (distinctConstructors : bridge.policy.signSymbol ≠ bridge.pairSymbol)
    (keyProjection : bridge.keyOfAtom keyAtom = some key)
    (messageProjection : projectGround bridge message = some projectedMessage) :
    projectGround bridge
        (.app2 bridge.policy.signSymbol message (.atom keyAtom)) =
          some (.binary .sign projectedMessage (.privateKey key)) ∧
      projectGround bridge (.app1 bridge.policy.publicKeySymbol (.atom keyAtom)) =
          some (.publicKey (.privateKey key)) := by
  simp [projectGround, distinctConstructors, keyProjection, messageProjection]

theorem canonical_signature_guard_refinement (bridge : SignatureBridge)
    (message : GroundTerm) (keyAtom : Nat) (key : Key) (projectedMessage : Target)
    (distinctConstructors : bridge.policy.signSymbol ≠ bridge.pairSymbol)
    (keyProjection : bridge.keyOfAtom keyAtom = some key)
    (messageProjection : projectGround bridge message = some projectedMessage)
    (messageRoundtrip : reifyGround bridge projectedMessage = some message)
    (keyRoundtrip : bridge.surfaceKey key = some keyAtom) :
    surfaceSignatureGuard bridge
        (.app2 bridge.policy.signSymbol message (.atom keyAtom))
        message
        (.app1 bridge.policy.publicKeySymbol (.atom keyAtom)) =
      projectedSignatureGuard bridge
        (.app2 bridge.policy.signSymbol message (.atom keyAtom))
        message
        (.app1 bridge.policy.publicKeySymbol (.atom keyAtom)) := by
  simp [surfaceSignatureGuard, projectedSignatureGuard, normalizeTerm,
    checkedProjectGround, projectGround, reifyGround, distinctConstructors,
    keyProjection, messageProjection, messageRoundtrip, keyRoundtrip, verifyTarget]

end SylphTRFormal.TamarinSurfaceSignatureBridge

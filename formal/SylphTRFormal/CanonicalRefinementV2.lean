import SylphTRFormal.CanonicalBridgeV1

/-! Local, substitution-parametric correspondence for the actual v1 numeric
surface. This is not the Tamarin MSR semantics or an adversary/trace theorem.
Python independently builds source obligations and parses target facts. -/
namespace SylphTRFormal.CanonicalRefinementV2
open CanonicalBridgeV1

theorem encode_injective : Function.Injective encode := by
  intro a
  induction a <;> intro b h <;> cases b <;> simp only [encode] at h <;> grind

def substitute (ρ : Nat → SurfaceTerm) : SurfaceTerm → SurfaceTerm
  | .var n _ => ρ n
  | .atom n => .atom n
  | .pair a b => .pair (substitute ρ a) (substitute ρ b)
  | .app1 f a => .app1 f (substitute ρ a)
  | .app2 f a b => .app2 f (substitute ρ a) (substitute ρ b)
  | .app3 f a b c => .app3 f (substitute ρ a) (substitute ρ b) (substitute ρ c)

def substituteTarget (ρ : Nat → TamTerm) : TamTerm → TamTerm
  | .var n _ => ρ n
  | .publicConst n => .publicConst n
  | .pair a b => .pair (substituteTarget ρ a) (substituteTarget ρ b)
  | .app1 f a => .app1 f (substituteTarget ρ a)
  | .app2 f a b => .app2 f (substituteTarget ρ a) (substituteTarget ρ b)

theorem substitution_commutes (ρ : Nat → SurfaceTerm) (term : SurfaceTerm) :
    substituteTarget (fun n => encode (ρ n)) (encode term) = encode (substitute ρ term) := by
  induction term <;> simp_all [encode, substitute, substituteTarget]

structure KeyRef (α : Type) where
  owner : Nat
  keyId : Nat
  privateValue : α
  deriving DecidableEq

def encodeKey (key : KeyRef SurfaceTerm) : KeyRef TamTerm :=
  ⟨key.owner, key.keyId, encode key.privateValue⟩

def sourceSign (actor : Nat) (key : KeyRef SurfaceTerm) (message : SurfaceTerm) : Option SurfaceTerm :=
  if actor = key.owner then some (.app2 1 message key.privateValue) else none

def targetSign (actor : Nat) (key : KeyRef TamTerm) (message : TamTerm) : Option TamTerm :=
  if actor = key.owner then some (.app2 4 message key.privateValue) else none

theorem signing_commutes (actor : Nat) (key : KeyRef SurfaceTerm) (message : SurfaceTerm) :
    targetSign actor (encodeKey key) (encode message) = (sourceSign actor key message).map encode := by
  simp only [targetSign, sourceSign, encodeKey]
  split <;> simp_all [encode]

-- Ordinary registered-key verification in the constructor image. The owner
-- and key identity are checked separately from equality of the key material.
def sourceVerify (signer verifier : KeyRef SurfaceTerm) (signedMessage expected : SurfaceTerm) : Bool :=
  decide (signer.owner = verifier.owner ∧ signer.keyId = verifier.keyId ∧
    signer.privateValue = verifier.privateValue ∧ signedMessage = expected)

def verifyEquation (message signature publicKey : TamTerm) : Bool :=
  match signature, publicKey with
  | .app2 4 signedMessage privateValue, .app1 0 verificationKey =>
      decide (privateValue = verificationKey ∧ signedMessage = message)
  | _, _ => false

def targetVerify (signer verifier : KeyRef TamTerm) (signedMessage expected : TamTerm) : Bool :=
  decide (signer.owner = verifier.owner ∧ signer.keyId = verifier.keyId) &&
    verifyEquation expected (.app2 4 signedMessage signer.privateValue) (.app1 0 verifier.privateValue)

theorem registered_verification_commutes (signer verifier : KeyRef SurfaceTerm) (message expected : SurfaceTerm) :
    targetVerify (encodeKey signer) (encodeKey verifier) (encode message) (encode expected) =
      sourceVerify signer verifier message expected := by
  by_cases owner : signer.owner = verifier.owner <;>
    by_cases key : signer.keyId = verifier.keyId <;>
    by_cases material : signer.privateValue = verifier.privateValue <;>
    by_cases payload : message = expected <;>
    simp_all [sourceVerify, targetVerify, verifyEquation, encodeKey, encode_injective.eq_iff]

theorem wrong_key_identity_rejected (signer verifier : KeyRef SurfaceTerm) (message expected : SurfaceTerm)
    (different : signer.keyId ≠ verifier.keyId) :
    targetVerify (encodeKey signer) (encodeKey verifier) (encode message) (encode expected) = false := by
  simp [targetVerify, encodeKey, different]

theorem equality_guard_commutes (ρ : Nat → SurfaceTerm) (left right : SurfaceTerm) :
    decide (substituteTarget (fun n => encode (ρ n)) (encode left) =
            substituteTarget (fun n => encode (ρ n)) (encode right)) =
      decide (substitute ρ left = substitute ρ right) := by
  simp [substitution_commutes, encode_injective.eq_iff]

structure Frame (α : Type) where
  owner : Nat
  stateId : Nat
  payload : List α
  deriving DecidableEq

def encodeFrame (frame : Frame SurfaceTerm) : Frame TamTerm :=
  ⟨frame.owner, frame.stateId, frame.payload.map encode⟩

theorem encodeFrame_injective : Function.Injective encodeFrame := by
  have lists : ∀ (xs ys : List SurfaceTerm), xs.map encode = ys.map encode → xs = ys := by
    intro xs
    induction xs with
    | nil => intro ys h; cases ys <;> simpa using h
    | cons x xs ih =>
        intro ys h
        cases ys with
        | nil => simp at h
        | cons y ys =>
            simp only [List.map_cons, List.cons.injEq] at h
            have first := encode_injective h.1
            have rest := ih ys h.2
            simp [first, rest]
  intro a b h
  cases a; cases b
  simp only [encodeFrame, Frame.mk.injEq] at h ⊢
  exact ⟨h.1, h.2.1, lists _ _ h.2.2⟩

-- Remove one matching linear occurrence; preserve all unrelated frames and
-- their order. These internal state operations emit no network/event action.
def consume [DecidableEq α] (actor : Nat) (wanted : Frame α) : List (Frame α) → Option (List (Frame α))
  | [] => none
  | head :: tail =>
      if actor ≠ wanted.owner then none
      else if head = wanted then some tail
      else (consume actor wanted tail).map (head :: ·)

theorem linear_consume_commutes (actor : Nat) (wanted : Frame SurfaceTerm) (pool : List (Frame SurfaceTerm)) :
    consume actor (encodeFrame wanted) (pool.map encodeFrame) =
      (consume actor wanted pool).map (List.map encodeFrame) := by
  induction pool with
  | nil => rfl
  | cons head tail ih =>
      simp only [List.map_cons, consume, encodeFrame]
      split
      · rfl
      · by_cases same : head = wanted
        · subst head; simp
        · have distinct : encodeFrame head ≠ encodeFrame wanted := fun h => same (encodeFrame_injective h)
          change (if encodeFrame head = encodeFrame wanted then _ else _) = _
          simp only [distinct, ↓reduceIte, same]
          simp only [encodeFrame] at ih
          rw [ih]
          cases consume actor wanted tail <;> rfl

theorem consume_removes_exactly_one (actor : Nat) (wanted : Frame SurfaceTerm) (pool rest : List (Frame SurfaceTerm))
    (success : consume actor wanted pool = some rest) : pool.length = rest.length + 1 := by
  induction pool generalizing rest with
  | nil => simp [consume] at success
  | cons head tail ih =>
      simp only [consume] at success
      split at success
      · contradiction
      · split at success
        · cases Option.some.inj success; rfl
        · cases result : consume actor wanted tail with
          | none => simp [result] at success
          | some remaining =>
              simp only [result, Option.map_some, Option.some.injEq] at success
              subst rest
              simpa using congrArg Nat.succ (ih remaining result)

theorem single_frame_cannot_be_reused (frame : Frame SurfaceTerm) :
    (consume frame.owner frame [frame]).bind (consume frame.owner frame) = none := by
  simp [consume]

theorem create_then_consume (frame : Frame SurfaceTerm) (pool : List (Frame SurfaceTerm)) :
    consume frame.owner (encodeFrame frame) ((frame :: pool).map encodeFrame) = some (pool.map encodeFrame) := by
  simp [consume, encodeFrame]

structure Obligation where
  source : SurfaceFact
  targetIndex : Nat
  deriving DecidableEq, Repr

def checkObligationB (facts : List SurfaceFact) (row : Obligation) : Bool :=
  decide (facts[row.targetIndex]? = some row.source)

def checkB (surface : Surface) (rows : List Obligation) : Bool :=
  rows.all (checkObligationB surface.facts)

structure TermObligation where
  source : SurfaceTerm
  targetIndex : Nat
  deriving DecidableEq, Repr

def checkTermsB (terms : List SurfaceTerm) (rows : List TermObligation) : Bool :=
  rows.all (fun row => decide (terms[row.targetIndex]? = some row.source))

theorem checked_computation_instantiates (terms : List SurfaceTerm) (rows : List TermObligation)
    (checked : checkTermsB terms rows = true) (row : TermObligation) (member : row ∈ rows)
    (target : SurfaceTerm) (selected : terms[row.targetIndex]? = some target) (ρ : Nat → SurfaceTerm) :
    substituteTarget (fun n => encode (ρ n)) (encode target) = encode (substitute ρ row.source) := by
  have same := of_decide_eq_true (List.all_eq_true.mp checked row member)
  rw [selected] at same
  cases Option.some.inj same
  exact substitution_commutes ρ row.source

theorem checked_obligation_instantiates (facts : List SurfaceFact) (row : Obligation)
    (checked : checkObligationB facts row = true) (target : SurfaceFact)
    (selected : facts[row.targetIndex]? = some target) (ρ : Nat → SurfaceTerm) :
    target.rule = row.source.rule ∧ target.position = row.source.position ∧
    target.signature = row.source.signature ∧
    target.arguments.map (fun term => substituteTarget (fun n => encode (ρ n)) (encode term)) =
      row.source.arguments.map (fun term => encode (substitute ρ term)) := by
  have same := of_decide_eq_true checked
  rw [selected] at same
  cases Option.some.inj same
  exact ⟨rfl, rfl, rfl, by simp only [substitution_commutes]⟩

theorem checked_all_obligations (surface : Surface) (rows : List Obligation)
    (checked : checkB surface rows = true) (row : Obligation) (member : row ∈ rows) :
    checkObligationB surface.facts row = true := by
  exact List.all_eq_true.mp checked row member

end SylphTRFormal.CanonicalRefinementV2


import SignatureBlock
import VerifiedStateFlow

set_option autoImplicit false
namespace SylphTRFormal.TypedSignatureConstruction
open SignatureCryptoTerms

inductive AtomTy where
  | agent | sessionId | nonce | challenge | request | payload | transcript
  deriving DecidableEq, Repr

inductive Ty where
  | atom (kind : AtomTy)
  | signature (signer : Nat) (body : Ty) (keyRef : Option Nat)
  | verified (body : Ty)
  | verificationKey (owner : Nat) (keyRef : Option Nat)
  | pair (left right : Ty)
  deriving DecidableEq, Repr

inductive Trust where
  | registered | certificate | initial | network
  deriving DecidableEq, Repr

inductive KeySpec where
  | signingPrivate (owner : Nat)
  | verificationPublic (owner privateId : Nat) (trust : Trust)
  deriving DecidableEq, Repr

structure Authentication where
  producer : Nat
  verifier : Nat
  message : Nat
  evidence : Nat
  output : Nat
  deriving DecidableEq, Repr

structure Env where
  types : Nat → Option Ty
  keys : Nat → Option KeySpec
  authentications : List Authentication := []

structure SignRequest where
  key : Nat
  message : Nat
  output : Nat
  deriving DecidableEq, Repr

structure VerifyRequest where
  key : Nat
  message : Nat
  signature : Nat
  output : Nat
  advertisedKey : Option Nat := none
  deriving DecidableEq, Repr

/-!
This extends the existing signature ground/block/provenance specifications.
The two static checkers model only sign_registered / verify_registered_signature
after requirement validation, reference-id normalization and scope collection.
The public/private pair is explicit; Python's unique legacy pair resolution is
an exporter obligation. Authentication ids are compared literally because the
closed signed-authentication-v1 profile has no compare_bound_field operation.
Authentication output ids are unique map keys upstream; signature lookup uses
the last row for a shared evidence id, exactly as the elaborator's derived dict.
Only signature-kind relations are projected: MAC rows must be rejected by the
exporter, never silently omitted. Malformed JSON is rejected upstream.
The core admits certificate trust and recursive payload types as the elaborator
does; the v1 profile separately narrows them to registered/initial transcript
signatures. This module does not replace that profile checker.

Static check success means a verification instruction can be emitted. A later
ground gate below additionally evaluates the EXISTING cryptographic equation
before allowing the EXISTING VerifiedStateFlow.verify transition.
-/

def keyRefAllows (reference : Option Nat) (privateId : Nat) : Bool :=
  match reference with
  | none => true
  | some selected => decide (selected = privateId)

def signRelationOK (e : Env) (actor : Nat) (r : SignRequest) : Bool :=
  match e.authentications.reverse.find? (fun a => a.evidence == r.output) with
  | none => true
  | some a => decide (a.producer = actor ∧ a.message = r.message)

def verifyRelationOK (e : Env) (actor : Nat) (r : VerifyRequest) : Bool :=
  match e.authentications.find? (fun a => a.output == r.output) with
  | none => true
  | some a => decide (a.verifier = actor ∧ a.message = r.message ∧ a.evidence = r.signature)

def signTypesOK (e : Env) (actor : Nat) (r : SignRequest) : Bool :=
  match e.types r.message, e.types r.output with
  | some messageTy, some (.signature signer body reference) =>
      decide (signer = actor ∧ body = messageTy) && keyRefAllows reference r.key
  | _, _ => false

def verificationKey (e : Env) (publicId : Nat) : Option Key :=
  match e.keys publicId with
  | some (.verificationPublic owner privateId trust) =>
      if trust ≠ .network ∧ e.keys privateId = some (.signingPrivate owner) then
        some ⟨owner, privateId⟩ else none
  | _ => none

def verifyTypesOK (e : Env) (r : VerifyRequest) (key : Key) : Bool :=
  match e.types r.message, e.types r.signature, e.types r.output with
  | some messageTy, some (.signature signer body reference), some (.verified verifiedBody) =>
      decide (signer = key.owner ∧ body = messageTy ∧ verifiedBody = messageTy) &&
        keyRefAllows reference key.id
  | _, _, _ => false

def advertisedKeyOK (e : Env) (scope : List Nat) (r : VerifyRequest) (key : Key) : Bool :=
  match r.advertisedKey with
  | none => true
  | some reference => match e.types reference with
    | some (.verificationKey owner selected) =>
        decide (reference ∈ scope ∧ owner = key.owner) && keyRefAllows selected key.id
    | _ => false

def SignAdmission (e : Env) (actor : Nat) (scope : List Nat) (r : SignRequest) : Prop :=
  e.keys r.key = some (.signingPrivate actor) ∧ r.message ∈ scope ∧ r.output ∉ scope ∧
  signTypesOK e actor r = true ∧ signRelationOK e actor r = true

instance (e : Env) (actor : Nat) (scope : List Nat) (r : SignRequest) :
    Decidable (SignAdmission e actor scope r) := inferInstanceAs (Decidable (_ ∧ _ ∧ _ ∧ _ ∧ _))

def VerifyRest (e : Env) (actor : Nat) (scope : List Nat) (r : VerifyRequest) (key : Key) : Prop :=
  r.message ∈ scope ∧ r.signature ∈ scope ∧ r.output ∉ scope ∧
  verifyTypesOK e r key = true ∧ advertisedKeyOK e scope r key = true ∧
  verifyRelationOK e actor r = true

instance (e : Env) (actor : Nat) (scope : List Nat) (r : VerifyRequest) (key : Key) :
    Decidable (VerifyRest e actor scope r key) := inferInstanceAs (Decidable (_ ∧ _ ∧ _ ∧ _ ∧ _ ∧ _))

def VerifyAdmission (e : Env) (actor : Nat) (scope : List Nat) (r : VerifyRequest) (key : Key) : Prop :=
  verificationKey e r.key = some key ∧ VerifyRest e actor scope r key

def checkSign (e : Env) (actor : Nat) (scope : List Nat) (r : SignRequest) : Except String Key :=
  if SignAdmission e actor scope r then .ok ⟨actor, r.key⟩ else .error "typed_signature.sign_rejected"

def checkVerify (e : Env) (actor : Nat) (scope : List Nat) (r : VerifyRequest) : Except String Key :=
  match verificationKey e r.key with
  | none => .error "typed_signature.verification_key_rejected"
  | some key => if VerifyRest e actor scope r key then .ok key else .error "typed_signature.verify_rejected"

theorem checkSign_spec (e : Env) (actor : Nat) (scope : List Nat) (r : SignRequest) (key : Key) :
    checkSign e actor scope r = .ok key ↔ SignAdmission e actor scope r ∧ key = ⟨actor, r.key⟩ := by
  by_cases h : SignAdmission e actor scope r <;> simp [checkSign, h, eq_comm]

theorem checkVerify_spec (e : Env) (actor : Nat) (scope : List Nat) (r : VerifyRequest) (key : Key) :
    checkVerify e actor scope r = .ok key ↔ VerifyAdmission e actor scope r key := by
  cases hk : verificationKey e r.key with
  | none => simp [checkVerify, VerifyAdmission, hk]
  | some candidate =>
      by_cases accepted : VerifyRest e actor scope r candidate
      · simp [checkVerify, VerifyAdmission, hk, accepted]
        intro same
        subst key
        exact accepted
      · simp [checkVerify, VerifyAdmission, hk, accepted]
        intro same
        subst key
        exact accepted

theorem verificationKey_sound (e : Env) (publicId : Nat) (key : Key)
    (accepted : verificationKey e publicId = some key) :
    ∃ trust, e.keys publicId = some (.verificationPublic key.owner key.id trust) ∧
      trust ≠ .network ∧ e.keys key.id = some (.signingPrivate key.owner) := by
  cases pub : e.keys publicId with
  | none => simp [verificationKey, pub] at accepted
  | some spec =>
      cases spec with
      | signingPrivate owner => simp [verificationKey, pub] at accepted
      | verificationPublic owner privateId trust =>
          simp only [verificationKey, pub] at accepted
          split at accepted
          next permission =>
            cases Option.some.inj accepted
            exact ⟨trust, rfl, permission.1, permission.2⟩
          next => contradiction

theorem sign_output_declared (e : Env) (actor : Nat) (scope : List Nat) (r : SignRequest) (key : Key)
    (checked : checkSign e actor scope r = .ok key) :
    ∃ body reference, e.types r.message = some body ∧
      e.types r.output = some (.signature actor body reference) ∧ keyRefAllows reference r.key = true := by
  have guard := (checkSign_spec e actor scope r key).mp checked |>.1.2.2.2.1
  cases hm : e.types r.message with
  | none => simp [signTypesOK, hm] at guard
  | some body =>
      cases ho : e.types r.output with
      | none => simp [signTypesOK, hm, ho] at guard
      | some output =>
          cases output <;> simp [signTypesOK, hm, ho] at guard
          rename_i signer declared reference
          rcases guard with ⟨⟨rfl, rfl⟩, allowed⟩
          exact ⟨_, reference, rfl, rfl, allowed⟩

theorem verify_output_declared (e : Env) (actor : Nat) (scope : List Nat) (r : VerifyRequest) (key : Key)
    (checked : checkVerify e actor scope r = .ok key) :
    ∃ body reference, e.types r.message = some body ∧
      e.types r.signature = some (.signature key.owner body reference) ∧
      e.types r.output = some (.verified body) ∧ keyRefAllows reference key.id = true := by
  have guard := (checkVerify_spec e actor scope r key).mp checked |>.2.2.2.2.1
  cases hm : e.types r.message with
  | none => simp [verifyTypesOK, hm] at guard
  | some body =>
      cases hs : e.types r.signature with
      | none => simp [verifyTypesOK, hm, hs] at guard
      | some signature =>
          cases signature <;> simp [verifyTypesOK, hm, hs] at guard
          rename_i signer signedBody reference
          cases ho : e.types r.output with
          | none => simp [ho] at guard
          | some output =>
              cases output <;> simp [ho] at guard
              rename_i verifiedBody
              rcases guard with ⟨⟨rfl, rfl, rfl⟩, allowed⟩
              exact ⟨_, reference, rfl, rfl, rfl, allowed⟩

def ScopeTyped (e : Env) (scope : List Nat) : Prop :=
  ∀ value ∈ scope, ∃ ty, e.types value = some ty

theorem checked_sign_scope_typed (e : Env) (actor : Nat) (scope : List Nat) (r : SignRequest) (key : Key)
    (before : ScopeTyped e scope) (checked : checkSign e actor scope r = .ok key) :
    ScopeTyped e (r.output :: scope) := by
  intro value member
  rcases List.mem_cons.mp member with rfl | old
  · rcases sign_output_declared e actor scope r key checked with ⟨body, reference, _, output, _⟩
    exact ⟨_, output⟩
  · exact before value old

theorem checked_verify_scope_typed (e : Env) (actor : Nat) (scope : List Nat) (r : VerifyRequest) (key : Key)
    (before : ScopeTyped e scope) (checked : checkVerify e actor scope r = .ok key) :
    ScopeTyped e (r.output :: scope) := by
  intro value member
  rcases List.mem_cons.mp member with rfl | old
  · rcases verify_output_declared e actor scope r key checked with ⟨body, _, _, _, output, _⟩
    exact ⟨_, output⟩
  · exact before value old

structure EvidenceRecord where
  actor : Nat
  scope : List Nat
  request : VerifyRequest
  key : Key
  locals : Nat → Option Message

-- A supplied ground local snapshot is checked, not trusted to assert success.
-- Connecting snapshots to a whole runtime/state trace belongs to the later
-- state/compilation certificate. This gate proves the exact local block guard.
def groundEquation (r : EvidenceRecord) : Bool :=
  match r.locals r.request.message, r.locals r.request.signature with
  | some message, some signature =>
      verifyTarget (encode message) (encode signature) (encode (.pub r.key))
  | _, _ => false

def recordOK (e : Env) (r : EvidenceRecord) : Bool :=
  match checkVerify e r.actor r.scope r.request with
  | .error _ => false
  | .ok checkedKey => decide (checkedKey = r.key) && groundEquation r

def GoodRecord (e : Env) (r : EvidenceRecord) : Prop :=
  checkVerify e r.actor r.scope r.request = .ok r.key ∧
  ∃ message signature, r.locals r.request.message = some message ∧
    r.locals r.request.signature = some signature ∧ signature = .signed message r.key

theorem groundEquation_sound (r : EvidenceRecord) (h : groundEquation r = true) :
    ∃ message signature, r.locals r.request.message = some message ∧
      r.locals r.request.signature = some signature ∧ signature = .signed message r.key := by
  cases hm : r.locals r.request.message with
  | none => simp [groundEquation, hm] at h
  | some message =>
      cases hs : r.locals r.request.signature with
      | none => simp [groundEquation, hm, hs] at h
      | some signature =>
          simp only [groundEquation, hm, hs, encode] at h
          exact ⟨message, signature, rfl, rfl, (SignatureBlock.verify_compilation message signature r.key).mp h⟩

theorem recordOK_sound (e : Env) (r : EvidenceRecord) (h : recordOK e r = true) : GoodRecord e r := by
  cases checked : checkVerify e r.actor r.scope r.request with
  | error error => simp [recordOK, checked] at h
  | ok key =>
      simp only [recordOK, checked, Bool.and_eq_true, decide_eq_true_eq] at h
      exact ⟨by simpa [h.1] using checked, groundEquation_sound r h.2⟩

def recordBlockState (r : EvidenceRecord) : SignatureBlock.State Message :=
  ⟨r.locals, [], fun _ => false⟩

def recordInstruction (r : EvidenceRecord) : SignatureBlock.SourceInstruction :=
  .verifyBind r.request.output (.ref r.request.message) (.ref r.request.signature) r.key

-- Explicitly connects the evidence gate to the existing checked source block;
-- no unconditional abstract verify instruction supplies the desired premise.
theorem good_record_executes_existing_block (e : Env) (r : EvidenceRecord)
    (good : GoodRecord e r) :
    SignatureBlock.stepSource ⟨[], [r.key]⟩ (recordInstruction r) (recordBlockState r) =
      some (SignatureBlock.markVerified (recordBlockState r) r.request.output) := by
  rcases good.2 with ⟨message, signature, hm, hs, same⟩
  simp [recordInstruction, recordBlockState, SignatureBlock.stepSource,
    SignatureBlock.evalSource, hm, hs, same]

theorem good_record_executes_compiled_block (e : Env) (r : EvidenceRecord)
    (good : GoodRecord e r) :
    SignatureBlock.stepTarget ⟨[], [r.key]⟩
      (SignatureBlock.compileInstruction (recordInstruction r))
      (SignatureBlock.encodeState (recordBlockState r)) =
      some (SignatureBlock.encodeState
        (SignatureBlock.markVerified (recordBlockState r) r.request.output)) := by
  rw [SignatureBlock.step_compilation, good_record_executes_existing_block e r good]
  rfl

theorem recordOK_executes_existing_block (e : Env) (r : EvidenceRecord)
    (checked : recordOK e r = true) :
    SignatureBlock.stepSource ⟨[], [r.key]⟩ (recordInstruction r) (recordBlockState r) =
      some (SignatureBlock.markVerified (recordBlockState r) r.request.output) :=
  good_record_executes_existing_block e r (recordOK_sound e r checked)

theorem recordOK_executes_compiled_block (e : Env) (r : EvidenceRecord)
    (checked : recordOK e r = true) :
    SignatureBlock.stepTarget ⟨[], [r.key]⟩
      (SignatureBlock.compileInstruction (recordInstruction r))
      (SignatureBlock.encodeState (recordBlockState r)) =
      some (SignatureBlock.encodeState
        (SignatureBlock.markVerified (recordBlockState r) r.request.output)) :=
  good_record_executes_compiled_block e r (recordOK_sound e r checked)

inductive GroundOp where
  | verify (record : EvidenceRecord)
  | receive (slot : Nat)
  | enterRule
  | emit (slot : Nat)

structure HistoryState where
  flow : VerifiedStateFlow.State
  records : List EvidenceRecord

def emptyHistory : HistoryState := ⟨VerifiedStateFlow.empty, []⟩

def flowOp : GroundOp → VerifiedStateFlow.Op
  | .verify record => .verify record.request.output
  | .receive slot => .receive slot
  | .enterRule => .enterRule
  | .emit slot => .emit slot

def operationAllowed (e : Env) : GroundOp → Bool
  | .verify record => recordOK e record
  | _ => true

def extendRecords (op : GroundOp) (records : List EvidenceRecord) : List EvidenceRecord :=
  match op with
  | .verify record => record :: records
  | _ => records

def historyStep (e : Env) (op : GroundOp) (s : HistoryState) : Option HistoryState :=
  if operationAllowed e op then
    (VerifiedStateFlow.step (flowOp op) s.flow).map (fun flow => ⟨flow, extendRecords op s.records⟩)
  else none

def runHistory (e : Env) : List GroundOp → HistoryState → Option HistoryState
  | [], s => some s
  | op :: rest, s => (historyStep e op s).bind (runHistory e rest)

def HistoryValid (e : Env) (s : HistoryState) : Prop :=
  VerifiedStateFlow.Valid s.flow ∧
  (∀ record ∈ s.records, GoodRecord e record) ∧
  (∀ slot ∈ s.flow.origins, ∃ record ∈ s.records, record.request.output = slot)

theorem empty_history_valid (e : Env) : HistoryValid e emptyHistory := by
  exact ⟨VerifiedStateFlow.empty_valid, by simp [emptyHistory], by simp [emptyHistory, VerifiedStateFlow.empty]⟩

theorem historyStep_facts (e : Env) (op : GroundOp) (s t : HistoryState)
    (h : historyStep e op s = some t) :
    operationAllowed e op = true ∧
    VerifiedStateFlow.step (flowOp op) s.flow = some t.flow ∧
    t.records = extendRecords op s.records := by
  cases allowed : operationAllowed e op with
  | false => simp [historyStep, allowed] at h
  | true =>
      cases stepped : VerifiedStateFlow.step (flowOp op) s.flow with
      | none => simp [historyStep, allowed, stepped] at h
      | some flow =>
          simp [historyStep, allowed, stepped] at h
          subst t
          exact ⟨rfl, rfl, rfl⟩

def originsAfter (op : GroundOp) (origins : List Nat) : List Nat :=
  match op with
  | .verify record => record.request.output :: origins
  | _ => origins

theorem projected_origins (op : GroundOp) (s t : VerifiedStateFlow.State)
    (h : VerifiedStateFlow.step (flowOp op) s = some t) :
    t.origins = originsAfter op s.origins := by
  cases op with
  | verify record => simp [flowOp, VerifiedStateFlow.step] at h; subst t; rfl
  | receive slot => simp [flowOp, VerifiedStateFlow.step] at h; subst t; rfl
  | enterRule => simp [flowOp, VerifiedStateFlow.step] at h; subst t; rfl
  | emit slot =>
      simp only [flowOp, VerifiedStateFlow.step] at h
      split at h
      next => cases Option.some.inj h; rfl
      next => contradiction

theorem historyStep_preserves (e : Env) (op : GroundOp) (s t : HistoryState)
    (valid : HistoryValid e s) (h : historyStep e op s = some t) : HistoryValid e t := by
  rcases historyStep_facts e op s t h with ⟨allowed, flowStep, records⟩
  have origins := projected_origins op s.flow t.flow flowStep
  refine ⟨VerifiedStateFlow.step_preserves_provenance (flowOp op) s.flow t.flow valid.1 flowStep, ?_, ?_⟩
  · rw [records]
    cases op with
    | verify record =>
        intro candidate member
        rcases List.mem_cons.mp member with rfl | old
        · exact recordOK_sound e candidate allowed
        · exact valid.2.1 candidate old
    | receive slot => exact valid.2.1
    | enterRule => exact valid.2.1
    | emit slot => exact valid.2.1
  · rw [origins, records]
    cases op with
    | verify record =>
        intro slot member
        rcases List.mem_cons.mp member with rfl | old
        · exact ⟨record, List.mem_cons_self, rfl⟩
        · rcases valid.2.2 slot old with ⟨source, member, same⟩
          exact ⟨source, List.mem_cons_of_mem record member, same⟩
    | receive slot => exact valid.2.2
    | enterRule => exact valid.2.2
    | emit slot => exact valid.2.2

theorem runHistory_preserves (e : Env) (ops : List GroundOp) (s t : HistoryState)
    (valid : HistoryValid e s) (h : runHistory e ops s = some t) : HistoryValid e t := by
  induction ops generalizing s with
  | nil => simp [runHistory] at h; subst t; exact valid
  | cons op rest ih =>
      cases first : historyStep e op s with
      | none => simp [runHistory, first] at h
      | some next =>
          simp [runHistory, first] at h
          exact ih next (historyStep_preserves e op s next valid first) h

-- Closed history theorem: each observed capability has a recorded successful
-- static check AND a successful ground signature equation under the same Env.
-- It does not prove protocol agreement, freshness, uncompromised keys, Python
-- refinement or that ground snapshots are the actual Tamarin substitutions.
theorem observed_evidence_has_checked_signature (e : Env) (ops : List GroundOp) (t : HistoryState)
    (h : runHistory e ops emptyHistory = some t) (slot : Nat) (observed : slot ∈ t.flow.observed) :
    ∃ record ∈ t.records, record.request.output = slot ∧ GoodRecord e record := by
  have valid := runHistory_preserves e ops emptyHistory t (empty_history_valid e) h
  rcases valid.2.2 slot (valid.1.2.2 slot observed) with ⟨record, member, same⟩
  exact ⟨record, member, same, valid.2.1 record member⟩

end SylphTRFormal.TypedSignatureConstruction

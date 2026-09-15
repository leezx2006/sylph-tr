import SignatureStateFrames

/-!
Matching extension to the existing typed-frame semantics. A message variable
already bound in this local scope must equal the incoming ground value; it
cannot be overwritten by another state premise. Duplicate slots are matched
sequentially, so conflicting occurrences fail. Message/verified kinds cannot
be converted by matching. This is ground constructor matching, NOT general
Tamarin E-unification, rule atomicity, source-scope inference or provenance of
the typed verified cells. The old restore operation remains plain transport.
-/
set_option autoImplicit false
namespace SylphTRFormal.SignatureStateMatching
open SignatureCryptoTerms SignatureBlock SignatureStateFrames

def bindMessage {α : Type} [DecidableEq α] (s : State α) (slot : Nat) (value : α) : Option (State α) :=
  if s.verified slot then none else
  match s.locals slot with
  | none => some (assign s slot value)
  | some previous => if previous = value then some s else none

def bindCell {α : Type} [DecidableEq α] : Field → Cell α → State α → Option (State α)
  | .message slot, .message value, s => bindMessage s slot value
  | .verified slot, .verified, s =>
      match s.locals slot with
      | none => some (markVerified s slot)
      | some _ => none
  | _, _, _ => none

def matchRestore {α : Type} [DecidableEq α] : List Field → List (Cell α) → State α → Option (State α)
  | [], [], s => some s
  | field :: fields, cell :: cells, s => (bindCell field cell s).bind (matchRestore fields cells)
  | _, _, _ => none

def matchFrame {α : Type} [DecidableEq α] (header : Header) (layout : List Field)
    (frame : Frame α) (s : State α) : Option (State α) :=
  if frame.header = header ∧ frame.layout = layout then matchRestore layout frame.cells s else none

theorem bindMessage_compilation (s : State Message) (slot : Nat) (value : Message) :
    bindMessage (encodeState s) slot (encode value) = (bindMessage s slot value).map encodeState := by
  cases hv : s.verified slot
  · cases hl : s.locals slot with
    | none =>
        simp [bindMessage, encodeState, hv, hl, assign]
        funext n
        by_cases h : n = slot <;> simp [h]
    | some previous =>
        by_cases equal : previous = value
        · simp [bindMessage, encodeState, hv, hl, equal]
        · simp [bindMessage, encodeState, hv, hl, equal, encode_injective.eq_iff]
  · simp [bindMessage, encodeState, hv]

theorem bindCell_compilation (field : Field) (cell : Cell Message) (s : State Message) :
    bindCell field (encodeCell cell) (encodeState s) = (bindCell field cell s).map encodeState := by
  cases field with
  | message slot =>
      cases cell with
      | message value => exact bindMessage_compilation s slot value
      | verified => rfl
  | verified slot =>
      cases cell with
      | message value => rfl
      | verified =>
          cases hl : s.locals slot with
          | none =>
              simp [bindCell, encodeCell, encodeState, hl, markVerified]
              funext n
              by_cases h : n = slot <;> simp [h]
          | some value => simp [bindCell, encodeCell, encodeState, hl]

theorem matchRestore_compilation (layout : List Field) (cells : List (Cell Message)) (s : State Message) :
    matchRestore layout (cells.map encodeCell) (encodeState s) =
      (matchRestore layout cells s).map encodeState := by
  induction layout generalizing cells s with
  | nil => cases cells <;> rfl
  | cons field fields ih =>
      cases cells with
      | nil => rfl
      | cons cell cells =>
          simp only [List.map_cons, matchRestore, bindCell_compilation]
          cases h : bindCell field cell s <;> simp [ih]

theorem matchFrame_compilation (header : Header) (layout : List Field) (frame : Frame Message) (s : State Message) :
    matchFrame header layout (encodeFrame frame) (encodeState s) =
      (matchFrame header layout frame s).map encodeState := by
  by_cases h : frame.header = header ∧ frame.layout = layout
  · simp [matchFrame, encodeFrame, h, matchRestore_compilation]
  · simp [matchFrame, encodeFrame, h]

theorem bindMessage_mismatch {α : Type} [DecidableEq α] (s : State α) (slot : Nat) (old value : α)
    (bound : s.locals slot = some old) (different : old ≠ value) : bindMessage s slot value = none := by
  cases hv : s.verified slot <;> simp [bindMessage, hv, bound, different]

theorem bindCell_preserves_bound {α : Type} [DecidableEq α] (field : Field) (cell : Cell α)
    (before after : State α) (success : bindCell field cell before = some after)
    (observed : Nat) (old : α) (bound : before.locals observed = some old) :
    after.locals observed = some old := by
  cases field with
  | message slot =>
      cases cell with
      | verified => cases success
      | message value =>
          cases hv : before.verified slot with
          | true => simp [bindCell, bindMessage, hv] at success
          | false =>
              cases hl : before.locals slot with
              | none =>
                  simp [bindCell, bindMessage, hv, hl] at success
                  subst after
                  have distinct : observed ≠ slot := by
                    intro h
                    subst observed
                    rw [hl] at bound
                    cases bound
                  simp [assign, distinct, bound]
              | some previous =>
                  by_cases equal : previous = value
                  · simp [bindCell, bindMessage, hv, hl, equal] at success
                    subst after
                    exact bound
                  · simp [bindCell, bindMessage, hv, hl, equal] at success
  | verified slot =>
      cases cell with
      | message value => cases success
      | verified =>
          cases hl : before.locals slot with
          | some value => simp [bindCell, hl] at success
          | none =>
              simp [bindCell, hl] at success
              subst after
              have distinct : observed ≠ slot := by
                intro h
                subst observed
                rw [hl] at bound
                cases bound
              simp [markVerified, distinct, bound]

theorem matchRestore_preserves_bound {α : Type} [DecidableEq α] (layout : List Field)
    (cells : List (Cell α)) (before after : State α)
    (success : matchRestore layout cells before = some after)
    (observed : Nat) (old : α) (bound : before.locals observed = some old) :
    after.locals observed = some old := by
  induction layout generalizing cells before after with
  | nil =>
      cases cells with
      | nil =>
          simp [matchRestore] at success
          subst after
          exact bound
      | cons cell cells => cases success
  | cons field fields ih =>
      cases cells with
      | nil => cases success
      | cons cell cells =>
          cases hb : bindCell field cell before with
          | none => simp [matchRestore, hb] at success
          | some middle =>
              simp [matchRestore, hb] at success
              exact ih cells middle after success (bindCell_preserves_bound field cell before middle hb observed old bound)

theorem matchFrame_preserves_bound {α : Type} [DecidableEq α] (header : Header) (layout : List Field)
    (frame : Frame α) (before after : State α)
    (success : matchFrame header layout frame before = some after)
    (observed : Nat) (old : α) (bound : before.locals observed = some old) :
    after.locals observed = some old := by
  by_cases h : frame.header = header ∧ frame.layout = layout
  · simp [matchFrame, h] at success
    exact matchRestore_preserves_bound layout frame.cells before after success observed old bound
  · simp [matchFrame, h] at success

end SylphTRFormal.SignatureStateMatching

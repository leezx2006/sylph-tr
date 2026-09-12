import SignatureBlock

/-!
Typed frame transport for the EXISTING SignatureBlock local-state semantics.
Messages and successful-verification cells remain distinct; capture checks
the live slot, restore checks position/type/length and clears the other kind.
The stable owner, state id, persistence and declared layout are not rewritten.

This is an intermediate representation proof, NOT the encoding of raw Tamarin
`true` / MAC marker terms. Cell.verified is an internal tagged cell, not a
secret or an unforgeable network value. Only capture checks its provenance;
restoring an arbitrary externally supplied Frame would be unsound. Connecting
frames to authenticated state-fact production, linear multiset consumption,
access roles, initial states, substitutions and MSR traces remains unproved.
No new production IR or certification path is introduced by this module.
-/
set_option autoImplicit false
namespace SylphTRFormal.SignatureStateFrames
open SignatureCryptoTerms SignatureBlock

inductive Field where
  | message : Nat → Field
  | verified : Nat → Field
  deriving DecidableEq

inductive Cell (α : Type) where
  | message : α → Cell α
  | verified : Cell α
  deriving DecidableEq

structure Header where
  stateId : Nat
  owner : Nat
  persistent : Bool
  deriving DecidableEq

structure Frame (α : Type) where
  header : Header
  layout : List Field
  cells : List (Cell α)
  deriving DecidableEq

def encodeCell : Cell Message → Cell Target
  | .message m => .message (encode m)
  | .verified => .verified

def encodeFrame (frame : Frame Message) : Frame Target :=
  ⟨frame.header, frame.layout, frame.cells.map encodeCell⟩

-- Meta-level recovery of a source representation. This grants no protocol
-- knowledge or provenance to an arbitrary external verified cell.
def decodeFrameCells : List Field → List (Cell Target) → Option (List (Cell Message))
  | [], [] => some []
  | .message _ :: layout, .message term :: cells => do
      let message ← decode term
      let rest ← decodeFrameCells layout cells
      pure (.message message :: rest)
  | .verified _ :: layout, .verified :: cells =>
      (decodeFrameCells layout cells).map (.verified :: ·)
  | _, _ => none

def checkedDecodeFrame (frame : Frame Target) : Option (Frame Message) := do
  let cells ← decodeFrameCells frame.layout frame.cells
  let source : Frame Message := ⟨frame.header, frame.layout, cells⟩
  if encodeFrame source = frame then some source else none

theorem checked_frame_roundtrip (frame : Frame Target) (source : Frame Message)
    (accepted : checkedDecodeFrame frame = some source) : encodeFrame source = frame := by
  unfold checkedDecodeFrame at accepted
  cases decoded : decodeFrameCells frame.layout frame.cells with
  | none => simp [decoded] at accepted
  | some cells =>
      simp only [decoded] at accepted
      change (if encodeFrame ⟨frame.header, frame.layout, cells⟩ = frame then
        some ⟨frame.header, frame.layout, cells⟩ else none) = some source at accepted
      split at accepted
      next roundtrip =>
        cases Option.some.inj accepted
        exact roundtrip
      next => contradiction

def checkedDecodePool : List (Frame Target) → Option (List (Frame Message))
  | [] => some []
  | frame :: frames => do
      let source ← checkedDecodeFrame frame
      let rest ← checkedDecodePool frames
      pure (source :: rest)

theorem checked_pool_roundtrip (frames : List (Frame Target)) (sources : List (Frame Message))
    (accepted : checkedDecodePool frames = some sources) : sources.map encodeFrame = frames := by
  induction frames generalizing sources with
  | nil => simpa [checkedDecodePool] using accepted.symm
  | cons frame frames ih =>
      cases head : checkedDecodeFrame frame with
      | none => simp [checkedDecodePool, head] at accepted
      | some source =>
          cases tail : checkedDecodePool frames with
          | none => simp [checkedDecodePool, head, tail] at accepted
          | some rest =>
              simp [checkedDecodePool, head, tail] at accepted
              subst sources
              simp [checked_frame_roundtrip frame source head, ih rest tail]

def capture {α : Type} : List Field → State α → Option (List (Cell α))
  | [], _ => some []
  | .message n :: rest, s => do
      let m ← s.locals n
      let cells ← capture rest s
      pure (.message m :: cells)
  | .verified n :: rest, s =>
      if s.verified n then (capture rest s).map (.verified :: ·) else none

def restore {α : Type} : List Field → List (Cell α) → State α → Option (State α)
  | [], [], s => some s
  | .message n :: rest, .message m :: cells, s => restore rest cells (assign s n m)
  | .verified n :: rest, .verified :: cells, s => restore rest cells (markVerified s n)
  | _, _, _ => none

def captureFrame {α : Type} (header : Header) (layout : List Field) (s : State α) :
    Option (Frame α) := (capture layout s).map (fun cells => ⟨header, layout, cells⟩)

def restoreFrame {α : Type} (header : Header) (layout : List Field) (frame : Frame α)
    (s : State α) : Option (State α) :=
  if frame.header = header ∧ frame.layout = layout then restore layout frame.cells s else none

theorem encodeCell_injective : Function.Injective encodeCell := by
  intro a b h
  cases a <;> cases b <;> simp_all [encodeCell, encode_injective.eq_iff]

theorem capture_compilation (layout : List Field) (s : State Message) :
    capture layout (encodeState s) = (capture layout s).map (List.map encodeCell) := by
  induction layout with
  | nil => rfl
  | cons field rest ih =>
      cases field with
      | message n =>
          simp only [capture, ih]
          cases h : s.locals n <;> cases capture rest s <;>
            simp [encodeState, h, encodeCell]
      | verified n =>
          simp only [capture, ih]
          cases h : s.verified n <;> cases capture rest s <;>
            simp [encodeState, h, encodeCell]

theorem restore_compilation (layout : List Field) (cells : List (Cell Message)) (s : State Message) :
    restore layout (cells.map encodeCell) (encodeState s) =
      (restore layout cells s).map encodeState := by
  induction layout generalizing cells s with
  | nil => cases cells <;> rfl
  | cons field rest ih =>
      cases cells with
      | nil => cases field <;> rfl
      | cons cell cells =>
          cases field <;> cases cell <;>
            simp [restore, encodeCell, ← encode_assign, ← encode_markVerified, ih]

theorem captureFrame_compilation (header : Header) (layout : List Field) (s : State Message) :
    captureFrame header layout (encodeState s) =
      (captureFrame header layout s).map encodeFrame := by
  simp only [captureFrame, capture_compilation]
  cases capture layout s <;> rfl

theorem restoreFrame_compilation (header : Header) (layout : List Field)
    (frame : Frame Message) (s : State Message) :
    restoreFrame header layout (encodeFrame frame) (encodeState s) =
      (restoreFrame header layout frame s).map encodeState := by
  by_cases h : frame.header = header ∧ frame.layout = layout
  · simp [restoreFrame, encodeFrame, h, restore_compilation]
  · simp [restoreFrame, encodeFrame, h]

theorem capture_failure_iff (layout : List Field) (s : State Message) :
    capture layout (encodeState s) = none ↔ capture layout s = none := by
  rw [capture_compilation]
  cases capture layout s <;> simp

theorem restore_failure_iff (layout : List Field) (cells : List (Cell Message)) (s : State Message) :
    restore layout (cells.map encodeCell) (encodeState s) = none ↔
      restore layout cells s = none := by
  rw [restore_compilation]
  cases restore layout cells s <;> simp

theorem unverified_capture_rejected {α : Type} (s : State α) (n : Nat) (rest : List Field)
    (unverified : s.verified n = false) : capture (.verified n :: rest) s = none := by
  simp [capture, unverified]

-- Compose actual block evaluation with typed frame capture and restoration.
-- No compiler-simulation hypothesis is passed in: the concrete block and
-- frame correspondence lemmas discharge every step of this finite chain.
theorem two_blocks_frame_compilation (ctx : KeyContext)
    (before after : List SourceInstruction) (header : Header) (layout : List Field)
    (initial next : State Message) :
    ((runTarget ctx (before.map compileInstruction) (encodeState initial)).bind fun middle =>
      (captureFrame header layout middle).bind fun frame =>
      (restoreFrame header layout frame (encodeState next)).bind
        (runTarget ctx (after.map compileInstruction))) =
    ((runSource ctx before initial).bind fun middle =>
      (captureFrame header layout middle).bind fun frame =>
      (restoreFrame header layout frame next).bind (runSource ctx after)).map encodeState := by
  rw [run_compilation]
  cases hb : runSource ctx before initial with
  | none => rfl
  | some middle =>
      simp only [Option.map_some, Option.bind_some]
      rw [captureFrame_compilation]
      cases hc : captureFrame header layout middle with
      | none => rfl
      | some frame =>
          simp only [Option.map_some, Option.bind_some]
          rw [restoreFrame_compilation]
          cases hr : restoreFrame header layout frame next with
          | none => rfl
          | some restored =>
              simp only [Option.map_some, Option.bind_some]
              exact run_compilation ctx after restored

end SylphTRFormal.SignatureStateFrames

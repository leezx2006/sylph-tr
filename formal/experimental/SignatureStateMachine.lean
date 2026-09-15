import SignatureStateMatching

/-!
Concrete finite machine COMPOSING the existing block and typed-frame semantics.
Each load chooses one indexed stored instance; linear loads remove that one
instance, persistent loads keep it. Duplicate frame instances are permitted.
Access roles are an explicit immutable policy; owner remains part of the frame.
Entering a new local rule clears verification flags but preserves observations.
Loads match existing ground bindings; they cannot overwrite an already bound
message with a different one. This is not general equational unification.

This is not the Python elaborator or raw Tamarin MSR: inputs/key contexts are
explicit external snapshots, scheduling is a supplied finite operation list,
and typed verified cells still abstract raw marker terms. Rule atomicity,
network deduction, freshness, variable substitution, initial-state admission
and the global provenance invariant remain separate proof obligations.
This experimental specification does not introduce a production pipeline.
-/
set_option autoImplicit false
namespace SylphTRFormal.SignatureStateMachine
open SignatureCryptoTerms SignatureBlock SignatureStateFrames SignatureStateMatching

abbrev AccessPolicy := Nat → List Nat

structure Machine (α : Type) where
  runtime : State α
  pool : List (Frame α)
  actor : Nat

def encodeMachine (m : Machine Message) : Machine Target :=
  ⟨encodeState m.runtime, m.pool.map encodeFrame, m.actor⟩

def selectFrame {α : Type} : Nat → List α → Option (α × List α)
  | _, [] => none
  | 0, a :: rest => some (a, rest)
  | n + 1, a :: rest => (selectFrame n rest).map (fun (selected, others) => (selected, a :: others))

theorem selectFrame_map {α β : Type} (f : α → β) (n : Nat) (items : List α) :
    selectFrame n (items.map f) = (selectFrame n items).map (fun (a, rest) => (f a, rest.map f)) := by
  induction n generalizing items with
  | zero => cases items <;> rfl
  | succ n ih =>
      cases items with
      | nil => rfl
      | cons a rest =>
          simp only [List.map_cons, selectFrame, ih]
          cases selectFrame n rest with
          | none => rfl
          | some pair => cases pair; rfl

theorem selectFrame_length {α : Type} (n : Nat) (items : List α) (a : α) (rest : List α)
    (selected : selectFrame n items = some (a, rest)) : rest.length + 1 = items.length := by
  induction n generalizing items rest with
  | zero =>
      cases items with
      | nil => cases selected
      | cons first tail => simp [selectFrame] at selected; rcases selected with ⟨rfl, rfl⟩; rfl
  | succ n ih =>
      cases items with
      | nil => cases selected
      | cons first tail =>
          cases h : selectFrame n tail with
          | none => simp [selectFrame, h] at selected
          | some pair =>
              rcases pair with ⟨chosen, others⟩
              simp [selectFrame, h] at selected
              rcases selected with ⟨rfl, rfl⟩
              simpa only [List.length_cons, Nat.add_assoc, Nat.add_comm 1] using congrArg Nat.succ (ih tail others h)

def enterRule {α : Type} (actor : Nat) (input : Nat → Option α) (m : Machine α) : Machine α :=
  ⟨⟨input, m.runtime.events, fun _ => false⟩, m.pool, actor⟩

def save {α : Type} (policy : AccessPolicy) (header : Header) (layout : List Field)
    (m : Machine α) : Option (Machine α) :=
  if m.actor ∈ policy header.stateId then
    (captureFrame header layout m.runtime).map (fun frame => {m with pool := frame :: m.pool})
  else none

def load {α : Type} [DecidableEq α] (policy : AccessPolicy) (index : Nat) (header : Header) (layout : List Field)
    (m : Machine α) : Option (Machine α) := do
  if m.actor ∈ policy header.stateId then
    let (frame, rest) ← selectFrame index m.pool
    let runtime ← matchFrame header layout frame m.runtime
    pure ⟨runtime, if header.persistent then m.pool else rest, m.actor⟩
  else none

theorem load_linear_length {α : Type} [DecidableEq α] (policy : AccessPolicy) (index : Nat) (header : Header)
    (layout : List Field) (before after : Machine α)
    (linear : header.persistent = false)
    (success : load policy index header layout before = some after) :
    after.pool.length + 1 = before.pool.length := by
  by_cases permit : before.actor ∈ policy header.stateId
  · cases hs : selectFrame index before.pool with
    | none => simp [load, permit, hs] at success
    | some pair =>
        rcases pair with ⟨frame, rest⟩
        cases hr : matchFrame header layout frame before.runtime with
        | none => simp [load, permit, hs, hr] at success
        | some runtime =>
            simp [load, permit, hs, hr, linear] at success
            subst after
            exact selectFrame_length index before.pool frame rest hs
  · simp [load, permit] at success

theorem load_persistent_pool {α : Type} [DecidableEq α] (policy : AccessPolicy) (index : Nat) (header : Header)
    (layout : List Field) (before after : Machine α)
    (persistent : header.persistent = true)
    (success : load policy index header layout before = some after) :
    after.pool = before.pool := by
  by_cases permit : before.actor ∈ policy header.stateId
  · cases hs : selectFrame index before.pool with
    | none => simp [load, permit, hs] at success
    | some pair =>
        rcases pair with ⟨frame, rest⟩
        cases hr : matchFrame header layout frame before.runtime with
        | none => simp [load, permit, hs, hr] at success
        | some runtime =>
            simp [load, permit, hs, hr, persistent] at success
            subst after
            rfl
  · simp [load, permit] at success

theorem load_preserves_bound {α : Type} [DecidableEq α] (policy : AccessPolicy) (index : Nat) (header : Header)
    (layout : List Field) (before after : Machine α)
    (success : load policy index header layout before = some after)
    (slot : Nat) (value : α) (bound : before.runtime.locals slot = some value) :
    after.runtime.locals slot = some value := by
  by_cases permit : before.actor ∈ policy header.stateId
  · cases hs : selectFrame index before.pool with
    | none => simp [load, permit, hs] at success
    | some pair =>
        rcases pair with ⟨frame, rest⟩
        cases hr : matchFrame header layout frame before.runtime with
        | none => simp [load, permit, hs, hr] at success
        | some runtime =>
            simp [load, permit, hs, hr] at success
            subst after
            exact matchFrame_preserves_bound header layout frame before.runtime runtime hr slot value bound
  · simp [load, permit] at success

inductive SourceOp where
  | block : List SourceInstruction → SourceOp
  | enterRule : Nat → (Nat → Option Message) → SourceOp
  | fresh : Nat → Message → SourceOp
  | save : Header → List Field → SourceOp
  | load : Nat → Header → List Field → SourceOp

inductive TargetOp where
  | block : List TargetInstruction → TargetOp
  | enterRule : Nat → (Nat → Option Target) → TargetOp
  | fresh : Nat → Target → TargetOp
  | save : Header → List Field → TargetOp
  | load : Nat → Header → List Field → TargetOp

def compileOp : SourceOp → TargetOp
  | .block code => .block (code.map compileInstruction)
  | .enterRule actor input => .enterRule actor (fun n => (input n).map encode)
  | .fresh slot value => .fresh slot (encode value)
  | .save header layout => .save header layout
  | .load index header layout => .load index header layout

def stepSourceMachine (policy : AccessPolicy) (contexts : Nat → KeyContext) : SourceOp → Machine Message → Option (Machine Message)
  | .block code, m => (runSource (contexts m.actor) code m.runtime).map (fun runtime => {m with runtime})
  | .enterRule actor input, m => some (enterRule actor input m)
  | .fresh slot value, m => some {m with runtime := assign m.runtime slot value}
  | .save header layout, m => save policy header layout m
  | .load index header layout, m => load policy index header layout m

def stepTargetMachine (policy : AccessPolicy) (contexts : Nat → KeyContext) : TargetOp → Machine Target → Option (Machine Target)
  | .block code, m => (runTarget (contexts m.actor) code m.runtime).map (fun runtime => {m with runtime})
  | .enterRule actor input, m => some (enterRule actor input m)
  | .fresh slot value, m => some {m with runtime := assign m.runtime slot value}
  | .save header layout, m => save policy header layout m
  | .load index header layout, m => load policy index header layout m

theorem save_compilation (policy : AccessPolicy) (header : Header) (layout : List Field) (m : Machine Message) :
    save policy header layout (encodeMachine m) = (save policy header layout m).map encodeMachine := by
  by_cases h : m.actor ∈ policy header.stateId
  · simp only [save, encodeMachine, h, if_true, captureFrame_compilation]
    cases captureFrame header layout m.runtime <;> rfl
  · simp [save, encodeMachine, h]

theorem load_compilation (policy : AccessPolicy) (index : Nat) (header : Header) (layout : List Field) (m : Machine Message) :
    load policy index header layout (encodeMachine m) = (load policy index header layout m).map encodeMachine := by
  by_cases h : m.actor ∈ policy header.stateId
  · simp only [load, encodeMachine, h, if_true, selectFrame_map]
    cases hs : selectFrame index m.pool with
    | none => rfl
    | some pair =>
        rcases pair with ⟨frame, rest⟩
        simp only [Option.map_some]
        dsimp only [Bind.bind, Option.bind]
        rw [matchFrame_compilation]
        cases matchFrame header layout frame m.runtime <;> cases header.persistent <;> rfl
  · simp [load, encodeMachine, h]

theorem fresh_compilation (slot : Nat) (value : Message) (m : Machine Message) :
    encodeMachine ({m with runtime := assign m.runtime slot value} : Machine Message) =
      {encodeMachine m with runtime := assign (encodeMachine m).runtime slot (encode value)} := by
  cases m
  simp only [encodeMachine]
  rw [encode_assign]

theorem step_machine_compilation (policy : AccessPolicy) (contexts : Nat → KeyContext)
    (op : SourceOp) (m : Machine Message) :
    stepTargetMachine policy contexts (compileOp op) (encodeMachine m) =
      (stepSourceMachine policy contexts op m).map encodeMachine := by
  cases op with
  | block code =>
      simp only [compileOp, stepSourceMachine, stepTargetMachine, encodeMachine, run_compilation]
      cases runSource (contexts m.actor) code m.runtime <;> rfl
  | enterRule actor input => rfl
  | fresh slot value =>
      simp only [compileOp, stepSourceMachine, stepTargetMachine, Option.map_some]
      exact congrArg some (fresh_compilation slot value m).symm
  | save header layout => exact save_compilation policy header layout m
  | load index header layout => exact load_compilation policy index header layout m

def runSourceMachine (policy : AccessPolicy) (contexts : Nat → KeyContext) : List SourceOp → Machine Message → Option (Machine Message)
  | [], m => some m
  | op :: rest, m => (stepSourceMachine policy contexts op m).bind (runSourceMachine policy contexts rest)

def runTargetMachine (policy : AccessPolicy) (contexts : Nat → KeyContext) : List TargetOp → Machine Target → Option (Machine Target)
  | [], m => some m
  | op :: rest, m => (stepTargetMachine policy contexts op m).bind (runTargetMachine policy contexts rest)

theorem run_machine_compilation (policy : AccessPolicy) (contexts : Nat → KeyContext)
    (program : List SourceOp) (m : Machine Message) :
    runTargetMachine policy contexts (program.map compileOp) (encodeMachine m) =
      (runSourceMachine policy contexts program m).map encodeMachine := by
  induction program generalizing m with
  | nil => rfl
  | cons op rest ih =>
      simp only [List.map_cons, runSourceMachine, runTargetMachine, step_machine_compilation]
      cases stepSourceMachine policy contexts op m <;> simp [ih]

-- A checked frame snapshot can enter the already proved concrete machine
-- correspondence. Reachability and authorization of the snapshot are separate.
theorem resume_checked_pool_compilation (policy : AccessPolicy) (contexts : Nat → KeyContext)
    (program : List SourceOp) (runtime : State Message) (actor : Nat)
    (frames : List (Frame Target)) (sources : List (Frame Message))
    (checked : checkedDecodePool frames = some sources) :
    runTargetMachine policy contexts (program.map compileOp) ⟨encodeState runtime, frames, actor⟩ =
      (runSourceMachine policy contexts program ⟨runtime, sources, actor⟩).map encodeMachine := by
  rw [← checked_pool_roundtrip frames sources checked]
  exact run_machine_compilation policy contexts program ⟨runtime, sources, actor⟩

theorem machine_failure_iff (policy : AccessPolicy) (contexts : Nat → KeyContext)
    (program : List SourceOp) (m : Machine Message) :
    runTargetMachine policy contexts (program.map compileOp) (encodeMachine m) = none ↔
      runSourceMachine policy contexts program m = none := by
  rw [run_machine_compilation]
  simp

theorem machine_target_reflected (policy : AccessPolicy) (contexts : Nat → KeyContext)
    (program : List SourceOp) (m : Machine Message) (target : Machine Target)
    (success : runTargetMachine policy contexts (program.map compileOp) (encodeMachine m) = some target) :
    ∃ final, runSourceMachine policy contexts program m = some final ∧ encodeMachine final = target := by
  rw [run_machine_compilation] at success
  cases h : runSourceMachine policy contexts program m with
  | none => simp [h] at success
  | some final =>
      simp only [h, Option.map_some, Option.some.injEq] at success
      exact ⟨final, rfl, success⟩

theorem enterRule_clears_verification {α : Type} (actor : Nat) (input : Nat → Option α) (m : Machine α) (slot : Nat) :
    (enterRule actor input m).runtime.verified slot = false := rfl

end SylphTRFormal.SignatureStateMachine

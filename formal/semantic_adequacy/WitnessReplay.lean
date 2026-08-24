import TamarinCore

/-!
# Independently replayable positive witnesses
-/

namespace SemanticAdequacy.NativeTamarin

def replayFrom
    (model : Model) : State → List WitnessStep → Option StepResult
  | state, [] => some { state := state, actions := [] }
  | state, witness :: rest =>
      match performStep model state witness with
      | none => none
      | some first =>
          match replayFrom model first.state rest with
          | none => none
          | some suffix =>
              some {
                state := suffix.state
                actions := first.actions ++ suffix.actions
              }

inductive ValidExecution (model : Model) :
    State → List WitnessStep → State → Trace → Prop where
  | nil (state : State) : ValidExecution model state [] state []
  | cons
      {before middle after : State}
      {witness : WitnessStep} {rest : List WitnessStep}
      {firstTrace restTrace : Trace}
      (first : ValidStep model before witness middle firstTrace)
      (suffix : ValidExecution model middle rest after restTrace) :
      ValidExecution model before (witness :: rest) after
        (firstTrace ++ restTrace)

/-- T6: every accepted replay denotes a legal execution in the declared
reference fragment. -/
theorem replay_sound (model : Model) :
    ∀ (initial : State) (steps : List WitnessStep) (result : StepResult),
      replayFrom model initial steps = some result →
      ValidExecution model initial steps result.state result.actions := by
  intro initial steps
  induction steps generalizing initial with
  | nil =>
      intro result hReplay
      unfold replayFrom at hReplay
      cases hReplay
      exact .nil initial
  | cons witness rest ih =>
      intro result hReplay
      unfold replayFrom at hReplay
      cases hFirst : performStep model initial witness with
      | none =>
          rw [hFirst] at hReplay
          dsimp at hReplay
          cases hReplay
      | some first =>
          rw [hFirst] at hReplay
          dsimp at hReplay
          cases hSuffix : replayFrom model first.state rest with
          | none =>
              rw [hSuffix] at hReplay
              cases hReplay
          | some suffix =>
              rw [hSuffix] at hReplay
              cases hReplay
              exact .cons (perform_step_sound hFirst) (ih first.state suffix hSuffix)

/-- An executable positive predicate checked on the independently replayed
trace is a sound existential witness for the reference execution relation. -/
theorem positive_witness_sound
    (model : Model) (initial : State) (steps : List WitnessStep)
    (predicate : Trace → Bool) (result : StepResult)
    (hReplay : replayFrom model initial steps = some result)
    (hPredicate : predicate result.actions = true) :
    ∃ final trace,
      ValidExecution model initial steps final trace ∧
      predicate trace = true := by
  exact ⟨result.state, result.actions, replay_sound model initial steps result hReplay,
    hPredicate⟩

end SemanticAdequacy.NativeTamarin

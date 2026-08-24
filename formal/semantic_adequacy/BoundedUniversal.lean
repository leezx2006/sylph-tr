import WitnessReplay

/-!
# Complete bounded universal checking

For a finite, candidate-independent witness alphabet and a declared step bound,
the checker enumerates every witness sequence in that bounded universe.  Failed
replays are not executions; every successful replay must satisfy the supplied
Boolean trace predicate.  Soundness is unconditional for this bounded
reference semantics.
-/

namespace SemanticAdequacy.NativeTamarin

theorem perform_rule_complete
    {rule : Rule} {before after : State} {witness : WitnessStep}
    {emitted : Trace}
    (hValid : ValidRuleStep rule before witness after emitted) :
    performRule rule before witness =
      some { state := after, actions := emitted } := by
  rcases hValid with ⟨remainder, hConsume, hAfter, hEmitted⟩
  unfold performRule
  simp only [hConsume]
  cases hAfter
  cases hEmitted
  rfl

theorem perform_step_complete
    {model : Model} {before after : State} {witness : WitnessStep}
    {emitted : Trace}
    (hValid : ValidStep model before witness after emitted) :
    performStep model before witness =
      some { state := after, actions := emitted } := by
  rcases hValid with ⟨rule, hRule, hRuleValid⟩
  unfold performStep
  rw [hRule]
  exact perform_rule_complete hRuleValid

/-- The executable replay and relational execution semantics coincide on every
relationally valid execution. -/
theorem replay_complete
    {model : Model} {initial final : State} {steps : List WitnessStep}
    {trace : Trace}
    (hValid : ValidExecution model initial steps final trace) :
    replayFrom model initial steps =
      some { state := final, actions := trace } := by
  induction hValid with
  | nil state => rfl
  | @cons before middle after witness rest firstTrace restTrace first suffix ih =>
      unfold replayFrom
      rw [perform_step_complete first]
      dsimp
      rw [ih]

def wordsExact {α : Type} (alphabet : List α) : Nat → List (List α)
  | 0 => [[]]
  | bound + 1 =>
      alphabet.flatMap
        (fun head => (wordsExact alphabet bound).map (fun tail => head :: tail))

def wordsUpTo {α : Type} (alphabet : List α) : Nat → List (List α)
  | 0 => [[]]
  | bound + 1 => wordsUpTo alphabet bound ++ wordsExact alphabet (bound + 1)

theorem word_over_alphabet_mem_exact
    {α : Type} (alphabet : List α) :
    ∀ (word : List α),
      (∀ symbol, symbol ∈ word → symbol ∈ alphabet) →
      word ∈ wordsExact alphabet word.length := by
  intro word
  induction word with
  | nil =>
      intro hSymbols
      exact .head []
  | cons head tail ih =>
      intro hSymbols
      unfold wordsExact
      apply List.mem_flatMap.mpr
      refine ⟨head, hSymbols head (.head tail), ?_⟩
      apply List.mem_map.mpr
      refine ⟨tail, ih ?_, rfl⟩
      intro symbol hMember
      exact hSymbols symbol (.tail head hMember)

/-- The generated word list covers every sequence of at most `bound` symbols
drawn from the declared alphabet. -/
theorem word_over_alphabet_mem_up_to
    {α : Type} (alphabet : List α) :
    ∀ (bound : Nat) (word : List α),
      word.length ≤ bound →
      (∀ symbol, symbol ∈ word → symbol ∈ alphabet) →
      word ∈ wordsUpTo alphabet bound := by
  intro bound
  induction bound with
  | zero =>
      intro word hLength hSymbols
      cases word with
      | nil => exact .head []
      | cons head tail => simp at hLength
  | succ bound ih =>
      intro word hLength hSymbols
      unfold wordsUpTo
      apply List.mem_append.mpr
      cases Nat.eq_or_lt_of_le hLength with
      | inl hExact =>
          right
          rw [← hExact]
          exact word_over_alphabet_mem_exact alphabet word hSymbols
      | inr hShort =>
          left
          exact ih word (Nat.lt_succ_iff.mp hShort) hSymbols

private theorem bounded_and_left {left right : Bool}
    (hBoth : (left && right) = true) : left = true := by
  cases left <;> cases right <;> cases hBoth <;> rfl

private theorem bounded_and_right {left right : Bool}
    (hBoth : (left && right) = true) : right = true := by
  cases left <;> cases right <;> cases hBoth <;> rfl

theorem list_all_true_of_mem
    {α : Type} (predicate : α → Bool) :
    ∀ (values : List α), values.all predicate = true →
      ∀ value, value ∈ values → predicate value = true := by
  intro values
  induction values with
  | nil =>
      intro hAll value hMember
      cases hMember
  | cons head tail ih =>
      intro hAll value hMember
      change (predicate head && tail.all predicate) = true at hAll
      have hHead := bounded_and_left hAll
      have hTail := bounded_and_right hAll
      cases hMember with
      | head => exact hHead
      | tail _ hMemberTail => exact ih hTail value hMemberTail

def safeReplayCheck
    (model : Model) (initial : State) (safe : Trace → Bool)
    (steps : List WitnessStep) : Bool :=
  match replayFrom model initial steps with
  | none => true
  | some result => safe result.actions

def boundedUniversalCheck
    (model : Model) (initial : State)
    (witnessAlphabet : List WitnessStep) (bound : Nat)
    (safe : Trace → Bool) : Bool :=
  (wordsUpTo witnessAlphabet bound).all
    (safeReplayCheck model initial safe)

def BoundedExecution
    (model : Model) (initial : State)
    (witnessAlphabet : List WitnessStep) (bound : Nat)
    (final : State) (trace : Trace) : Prop :=
  ∃ steps,
    steps.length ≤ bound ∧
      (∀ witness, witness ∈ steps → witness ∈ witnessAlphabet) ∧
      ValidExecution model initial steps final trace

/-- T8u: no external verifier premise is needed for the finite enumerated
reference semantics. -/
theorem bounded_universal_check_sound
    {model : Model} {initial : State}
    {witnessAlphabet : List WitnessStep} {bound : Nat}
    {safe : Trace → Bool}
    (hCheck : boundedUniversalCheck model initial witnessAlphabet bound safe =
      true) :
    ∀ final trace,
      BoundedExecution model initial witnessAlphabet bound final trace →
        safe trace = true := by
  intro final trace hBounded
  rcases hBounded with ⟨steps, hLength, hAlphabet, hValid⟩
  have hMember : steps ∈ wordsUpTo witnessAlphabet bound :=
    word_over_alphabet_mem_up_to witnessAlphabet bound steps hLength hAlphabet
  unfold boundedUniversalCheck at hCheck
  have hSafeReplay := list_all_true_of_mem
    (safeReplayCheck model initial safe)
    (wordsUpTo witnessAlphabet bound) hCheck steps hMember
  unfold safeReplayCheck at hSafeReplay
  rw [replay_complete hValid] at hSafeReplay
  exact hSafeReplay

end SemanticAdequacy.NativeTamarin

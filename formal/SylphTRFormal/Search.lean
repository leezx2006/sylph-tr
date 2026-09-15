namespace SylphTRFormal

def Viable (wellFormed : List Action → Prop) (pref : List Action) : Prop :=
  ∃ suffix, wellFormed (pref ++ suffix)

inductive AllowedExtension
    (allowed : List Action → Action → Prop) :
    List Action → List Action → Prop where
  | nil (pref : List Action) : AllowedExtension allowed pref []
  | cons
      {pref : List Action}
      (headAllowed : allowed pref action)
      (tailAllowed : AllowedExtension allowed (pref ++ [action]) rest) :
      AllowedExtension allowed pref (action :: rest)

theorem bounded_prefix_tolerance_with_fuel
    (wellFormed : List Action → Prop)
    [DecidablePred wellFormed]
    (allowed : List Action → Action → Prop)
    (rank : List Action → Nat)
    (progress : ∀ pref,
      Viable wellFormed pref →
      ¬ wellFormed pref →
      ∃ action,
        allowed pref action ∧
        Viable wellFormed (pref ++ [action]) ∧
        rank (pref ++ [action]) < rank pref) :
    ∀ fuel pref,
      rank pref ≤ fuel →
      Viable wellFormed pref →
      ∃ suffix,
        AllowedExtension allowed pref suffix ∧
        wellFormed (pref ++ suffix) := by
  intro fuel
  induction fuel with
  | zero =>
      intro pref rankBound viable
      by_cases done : wellFormed pref
      · exact ⟨[], AllowedExtension.nil pref, by simpa using done⟩
      · obtain ⟨action, actionAllowed, nextViable, decreases⟩ :=
          progress pref viable done
        have rankZero : rank pref = 0 := Nat.eq_zero_of_le_zero rankBound
        rw [rankZero] at decreases
        exact False.elim (Nat.not_lt_zero _ decreases)
  | succ fuel ih =>
      intro pref rankBound viable
      by_cases done : wellFormed pref
      · exact ⟨[], AllowedExtension.nil pref, by simpa using done⟩
      · obtain ⟨action, actionAllowed, nextViable, decreases⟩ :=
          progress pref viable done
        have nextLt : rank (pref ++ [action]) < Nat.succ fuel :=
          Nat.lt_of_lt_of_le decreases rankBound
        have nextBound : rank (pref ++ [action]) ≤ fuel :=
          Nat.le_of_lt_succ nextLt
        have nextResult := ih (pref ++ [action]) nextBound nextViable
        obtain ⟨rest, restAllowed, restDone⟩ := nextResult
        refine ⟨action :: rest, ?_, ?_⟩
        · exact AllowedExtension.cons actionAllowed restAllowed
        · simpa [List.append_assoc] using restDone

theorem bounded_prefix_tolerance
    (wellFormed : List Action → Prop)
    [DecidablePred wellFormed]
    (allowed : List Action → Action → Prop)
    (rank : List Action → Nat)
    (progress : ∀ pref,
      Viable wellFormed pref →
      ¬ wellFormed pref →
      ∃ action,
        allowed pref action ∧
        Viable wellFormed (pref ++ [action]) ∧
        rank (pref ++ [action]) < rank pref)
    (viable : Viable wellFormed pref) :
    ∃ suffix,
      AllowedExtension allowed pref suffix ∧
      wellFormed (pref ++ suffix) := by
  exact bounded_prefix_tolerance_with_fuel
    wellFormed allowed rank progress (rank pref) pref (Nat.le_refl _) viable

def HoleSolution
    (domain : Value → Prop)
    (constraint : Value → Remainder → Prop)
    (value : Value) (remainder : Remainder) : Prop :=
  domain value ∧ constraint value remainder

def PrunedHoleSolution
    (domain keep : Value → Prop)
    (constraint : Value → Remainder → Prop)
    (value : Value) (remainder : Remainder) : Prop :=
  domain value ∧ keep value ∧ constraint value remainder

theorem safe_forward_pruning_preserves_solutions
    [DecidablePred keep]
    (safeDelete : ∀ value,
      ¬ keep value → ∀ remainder, ¬ constraint value remainder) :
    HoleSolution domain constraint value remainder ↔
      PrunedHoleSolution domain keep constraint value remainder := by
  simp only [HoleSolution, PrunedHoleSolution]
  constructor
  · intro solution
    rcases solution with ⟨inDomain, satisfies⟩
    have kept : keep value := by
      by_cases candidateKept : keep value
      · exact candidateKept
      · exact False.elim (safeDelete value candidateKept remainder satisfies)
    exact ⟨inDomain, kept, satisfies⟩
  · intro solution
    exact ⟨solution.1, solution.2.2⟩

theorem hole_completion_sound
    (inDomain : domain value)
    (satisfies : constraint value remainder) :
    HoleSolution domain constraint value remainder :=
  ⟨inDomain, satisfies⟩

def beamKeeps (width : Nat) : List Nat := List.range width

def branchSucceeds (winner branch : Nat) : Prop := branch = winner

theorem finite_beam_incomplete_counterexample (width : Nat) :
    (∀ branch, branch ∈ beamKeeps width →
      ¬ branchSucceeds width branch) ∧
    branchSucceeds width width := by
  constructor
  · intro branch selected succeeds
    have below : branch < width := by
      simpa [beamKeeps] using selected
    have equalWinner : branch = width := succeeds
    exact (Nat.ne_of_lt below) equalWinner
  · rfl

end SylphTRFormal

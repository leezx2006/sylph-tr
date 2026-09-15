namespace SylphTRFormal

def CertificateAccept
    (evaluate : Obligation → Artifact → Bool)
    (artifact : Artifact) : Prop :=
  ∀ obligation, evaluate obligation artifact = true

def ContractAdequate
    (meaning : Obligation → Artifact → Prop)
    (artifact : Artifact) : Prop :=
  ∀ obligation, meaning obligation artifact

theorem bounded_certificate_soundness
    (evaluatorSound : ∀ obligation artifact,
      evaluate obligation artifact = true → meaning obligation artifact)
    (accepted : CertificateAccept evaluate artifact) :
    ContractAdequate meaning artifact := by
  intro obligation
  exact evaluatorSound obligation artifact (accepted obligation)

theorem requirement_blind_gate_insufficiency
    (observation : Artifact → Observation)
    (gate : Observation → Bool)
    (adequate : Requirement → Artifact → Bool)
    (differentLabels : adequate requirementOne artifact ≠ adequate requirementTwo artifact) :
    ¬ (
      gate (observation artifact) = adequate requirementOne artifact ∧
      gate (observation artifact) = adequate requirementTwo artifact) := by
  intro bothCorrect
  apply differentLabels
  exact bothCorrect.1.symm.trans bothCorrect.2

abbrev Event := Nat
abbrev Trace := List Event

structure Rule where
  emitted : List Event

def execute : List Rule → Trace
  | [] => []
  | rule :: rules => rule.emitted ++ execute rules

theorem unproduced_event_absent
    (notProduced : ∀ rule, rule ∈ rules → event ∉ rule.emitted) :
    event ∉ execute rules := by
  induction rules with
  | nil => simp [execute]
  | cons rule rules ih =>
      simp only [execute, List.mem_append, not_or]
      constructor
      · exact notProduced rule (by simp)
      · apply ih
        intro later hlater
        exact notProduced later (by simp [hlater])

theorem unproduced_action_vacuity
    (property : Prop)
    (notProduced : ∀ rule, rule ∈ rules → event ∉ rule.emitted) :
    event ∈ execute rules → property := by
  intro appears
  exact False.elim ((unproduced_event_absent notProduced) appears)

end SylphTRFormal

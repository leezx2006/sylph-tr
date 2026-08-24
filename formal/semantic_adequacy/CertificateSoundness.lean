import SemanticAdequacy
import ContractSemantics
import Renaming

/-!
# Executable bounded certificate soundness and drift rejection

All locally checkable components are discharged in Lean.  The single
`universalSound` premise represents the explicit Tamarin trusted-computing-base
boundary for an unbounded universal trace result.
-/

namespace SemanticAdequacy.NativeTamarin

def positiveCheck
    (model : Model) (initial : State) (steps : List WitnessStep)
    (predicate : Trace → Bool) : Bool :=
  match replayFrom model initial steps with
  | none => false
  | some result => predicate result.actions

theorem positive_check_sound
    {model : Model} {initial : State} {steps : List WitnessStep}
    {predicate : Trace → Bool}
    (hCheck : positiveCheck model initial steps predicate = true) :
    ∃ final trace,
      ValidExecution model initial steps final trace ∧ predicate trace = true := by
  unfold positiveCheck at hCheck
  cases hReplay : replayFrom model initial steps with
  | none =>
      rw [hReplay] at hCheck
      cases hCheck
  | some result =>
      rw [hReplay] at hCheck
      exact positive_witness_sound model initial steps predicate result hReplay hCheck

theorem bool_and_left {left right : Bool}
    (hBoth : (left && right) = true) : left = true := by
  cases left <;> cases right <;> cases hBoth <;> rfl

theorem bool_and_right {left right : Bool}
    (hBoth : (left && right) = true) : right = true := by
  cases left <;> cases right <;> cases hBoth <;> rfl

def certificateCheck
    {Atom Hash : Type}
    [BEq Atom] [DecidableEq Hash]
    (model : Model) (initial : State) (steps : List WitnessStep)
    (positivePredicate : Trace → Bool)
    (bridge : PayloadBridge)
    (candidateExceptions allowedExceptions : ExceptionDNF Atom)
    (universalVerified : Bool)
    (expectedHash actualHash : Hash) : Bool :=
  positiveCheck model initial steps positivePredicate &&
    (payloadBridgeCheck model bridge &&
      (exceptionCheck allowedExceptions candidateExceptions &&
        (universalVerified && decide (expectedHash = actualHash))))

structure CertifiedAdequacy
    {Atom Hash : Type}
    (model : Model) (initial : State) (steps : List WitnessStep)
    (positivePredicate : Trace → Bool)
    (bridge : PayloadBridge)
    (candidateExceptions allowedExceptions : ExceptionDNF Atom)
    (forbiddenTracesExcluded : Prop)
    (expectedHash actualHash : Hash) : Prop where
  positive : ∃ final trace,
    ValidExecution model initial steps final trace ∧
      positivePredicate trace = true
  binding : PayloadBridgeValid model bridge
  exceptions : ∀ valuation,
    DNFHolds valuation candidateExceptions →
      DNFHolds valuation allowedExceptions
  forbidden : forbiddenTracesExcluded
  artifactBound : expectedHash = actualHash

/-- T8: executable certificate acceptance implies all bounded contract
obligations.  Only universal Tamarin soundness is supplied externally. -/
theorem executable_certificate_sound
    {Atom Hash : Type}
    [BEq Atom] [LawfulBEq Atom] [DecidableEq Hash]
    {model : Model} {initial : State} {steps : List WitnessStep}
    {positivePredicate : Trace → Bool}
    {bridge : PayloadBridge}
    {candidateExceptions allowedExceptions : ExceptionDNF Atom}
    {universalVerified : Bool}
    {forbiddenTracesExcluded : Prop}
    {expectedHash actualHash : Hash}
    (universalSound : universalVerified = true → forbiddenTracesExcluded)
    (hAccept : certificateCheck model initial steps positivePredicate bridge
      candidateExceptions allowedExceptions universalVerified
      expectedHash actualHash = true) :
    CertifiedAdequacy model initial steps positivePredicate bridge
      candidateExceptions allowedExceptions forbiddenTracesExcluded
      expectedHash actualHash := by
  unfold certificateCheck at hAccept
  have hPositive := bool_and_left hAccept
  have hRest := bool_and_right hAccept
  have hBinding := bool_and_left hRest
  have hRest₂ := bool_and_right hRest
  have hExceptions := bool_and_left hRest₂
  have hRest₃ := bool_and_right hRest₂
  have hUniversal := bool_and_left hRest₃
  have hHash := bool_and_right hRest₃
  exact {
    positive := positive_check_sound hPositive
    binding := payload_bridge_check_sound hBinding
    exceptions := exception_check_sound candidateExceptions allowedExceptions hExceptions
    forbidden := universalSound hUniversal
    artifactBound := of_decide_eq_true hHash
  }

end SemanticAdequacy.NativeTamarin

namespace SemanticAdequacy

/-- A checker is sound for its explicitly declared adequacy predicate. -/
def CheckerSound {A : Type}
    (adequate : A → Prop) (accept : A → Bool) : Prop :=
  ∀ artifact, accept artifact = true → adequate artifact

theorem sound_checker_rejects_inadequate
    {A : Type} {adequate : A → Prop} {accept : A → Bool}
    {artifact : A}
    (hSound : CheckerSound adequate accept)
    (hInadequate : ¬ adequate artifact) :
    accept artifact ≠ true := by
  intro hAccept
  exact hInadequate (hSound artifact hAccept)

/-- T9: every applicable requirement-breaking member of a declared
correlated-drift family is rejected by a sound adequacy checker, even though
the mutation may preserve the endogenous observation and verifier result. -/
theorem covered_correlated_drift_rejected
    {A : Type} {O : Type} {V : Type}
    {mutation : Mutation A} {observe : A → O} {verify : A → V}
    {adequate : A → Prop} {accept : A → Bool}
    {source mutant : A}
    (hSound : CheckerSound adequate accept)
    (hDrift : CorrelatedDrift mutation observe verify adequate)
    (hApplies : Applies mutation source mutant)
    (hSourceAdequate : adequate source) :
    accept mutant ≠ true := by
  have hMutantInadequate : ¬ adequate mutant :=
    hDrift.2.2.2 hApplies hSourceAdequate
  exact sound_checker_rejects_inadequate hSound hMutantInadequate

end SemanticAdequacy

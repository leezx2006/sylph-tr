import CertificateSoundness
import SemanticSlots
import BoundedUniversal

/-!
# T8: closed bounded certificate theorem

Unlike `executable_certificate_sound`, this certificate does not trust an
external universal-verifier bit.  It exhaustively checks the declared finite
witness alphabet up to the declared bound, and is therefore unconditional for
the bounded native-Tamarin reference semantics.
-/

namespace SemanticAdequacy.NativeTamarin

def completeBoundedCertificateCheck
    {Atom Hash : Type}
    [BEq Atom] [DecidableEq Hash]
    (model : Model) (initial : State)
    (positiveSteps : List WitnessStep) (positivePredicate : Trace → Bool)
    (bindings : FourSlotBindings)
    (candidateExceptions allowedExceptions : ExceptionDNF Atom)
    (witnessAlphabet : List WitnessStep) (bound : Nat)
    (safe : Trace → Bool)
    (expectedHash actualHash : Hash) : Bool :=
  positiveCheck model initial positiveSteps positivePredicate &&
    (semanticBindingsCheck model bindings &&
      (exceptionCheck allowedExceptions candidateExceptions &&
        (boundedUniversalCheck model initial witnessAlphabet bound safe &&
          decide (expectedHash = actualHash))))

structure CompleteBoundedAdequacy
    {Atom Hash : Type}
    (model : Model) (initial : State)
    (positiveSteps : List WitnessStep) (positivePredicate : Trace → Bool)
    (bindings : FourSlotBindings)
    (candidateExceptions allowedExceptions : ExceptionDNF Atom)
    (witnessAlphabet : List WitnessStep) (bound : Nat)
    (safe : Trace → Bool)
    (expectedHash actualHash : Hash) : Prop where
  positive : ∃ final trace,
    ValidExecution model initial positiveSteps final trace ∧
      positivePredicate trace = true
  bindings : SemanticBindingsValid model bindings
  exceptions : ∀ valuation,
    DNFHolds valuation candidateExceptions →
      DNFHolds valuation allowedExceptions
  boundedSafe : ∀ final trace,
    BoundedExecution model initial witnessAlphabet bound final trace →
      safe trace = true
  artifactBound : expectedHash = actualHash

/-- T8b: acceptance is sound without an external verifier premise for the
declared finite witness alphabet and step bound. -/
theorem complete_bounded_certificate_sound
    {Atom Hash : Type}
    [BEq Atom] [LawfulBEq Atom] [DecidableEq Hash]
    {model : Model} {initial : State}
    {positiveSteps : List WitnessStep} {positivePredicate : Trace → Bool}
    {bindings : FourSlotBindings}
    {candidateExceptions allowedExceptions : ExceptionDNF Atom}
    {witnessAlphabet : List WitnessStep} {bound : Nat}
    {safe : Trace → Bool}
    {expectedHash actualHash : Hash}
    (hAccept : completeBoundedCertificateCheck model initial positiveSteps
      positivePredicate bindings candidateExceptions allowedExceptions
      witnessAlphabet bound safe expectedHash actualHash = true) :
    CompleteBoundedAdequacy model initial positiveSteps positivePredicate
      bindings candidateExceptions allowedExceptions witnessAlphabet bound safe
      expectedHash actualHash := by
  unfold completeBoundedCertificateCheck at hAccept
  have hPositive := bool_and_left hAccept
  have hRest := bool_and_right hAccept
  have hBindings := bool_and_left hRest
  have hRest₂ := bool_and_right hRest
  have hExceptions := bool_and_left hRest₂
  have hRest₃ := bool_and_right hRest₂
  have hUniversal := bool_and_left hRest₃
  have hHash := bool_and_right hRest₃
  exact {
    positive := positive_check_sound hPositive
    bindings := semantic_bindings_check_sound hBindings
    exceptions := exception_check_sound candidateExceptions allowedExceptions
      hExceptions
    boundedSafe := bounded_universal_check_sound hUniversal
    artifactBound := of_decide_eq_true hHash
  }

end SemanticAdequacy.NativeTamarin

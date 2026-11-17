import CertificateSoundness

/-!
# Temporal semantics for compromise exceptions
-/

namespace SemanticAdequacy.NativeTamarin

structure TimedEvent where
  event : Event
  time : Nat

abbrev TimedTrace := List TimedEvent

inductive TraceExceptionAtom where
  | revealBefore
      (revealTag commitTag : Nat) (principal key : Term)
  | corruptBefore
      (corruptTag commitTag : Nat) (principal : Term)
  deriving BEq, ReflBEq, LawfulBEq, DecidableEq, Repr

def TraceExceptionAtom.Holds
    (trace : TimedTrace) : TraceExceptionAtom → Prop
  | .revealBefore revealTag commitTag principal key =>
      ∃ reveal commit,
        reveal ∈ trace ∧ commit ∈ trace ∧
        reveal.event.tag = revealTag ∧ commit.event.tag = commitTag ∧
        lookup reveal.event.arguments 0 = some principal ∧
        lookup reveal.event.arguments 1 = some key ∧
        reveal.time < commit.time
  | .corruptBefore corruptTag commitTag principal =>
      ∃ corrupt commit,
        corrupt ∈ trace ∧ commit ∈ trace ∧
        corrupt.event.tag = corruptTag ∧ commit.event.tag = commitTag ∧
        lookup corrupt.event.arguments 0 = some principal ∧
        corrupt.time < commit.time

def TraceExceptionDNFHolds
    (trace : TimedTrace) (dnf : ExceptionDNF TraceExceptionAtom) : Prop :=
  DNFHolds (TraceExceptionAtom.Holds trace) dnf

/-- T5 specialized to temporal protocol traces: an accepted candidate
exception cannot denote more timed traces than the contract allows. -/
theorem trace_exception_containment_sound
    (candidate allowed : ExceptionDNF TraceExceptionAtom)
    (hCheck : exceptionCheck allowed candidate = true) :
    ∀ trace,
      TraceExceptionDNFHolds trace candidate →
        TraceExceptionDNFHolds trace allowed := by
  intro trace
  exact exception_check_sound candidate allowed hCheck
    (TraceExceptionAtom.Holds trace)

end SemanticAdequacy.NativeTamarin

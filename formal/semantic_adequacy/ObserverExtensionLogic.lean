import NativeObserverCertificate
import TraceExceptionSemantics

/-!
# Soundness conditions for extending the native Tamarin observer

This file validates the architecture used to replace case-specific regex
matching with a typed IR, component-scoped support decisions, complete action
producer coverage, and contract-relative exception containment.  It does not
claim that a concrete raw-source parser satisfies the stated refinement
relations; that remains a translation-validation obligation.
-/

namespace SemanticAdequacy.ObserverExtension

universe u v

/-! ## Directional trace refinement -/

def TraceIncluded {Trace : Type u}
    (left right : Trace → Prop) : Prop :=
  ∀ trace, left trace → right trace

def TraceEquivalent {Trace : Type u}
    (left right : Trace → Prop) : Prop :=
  ∀ trace, left trace ↔ right trace

/-- A positive witness checked in the IR transfers to the source semantics
when every IR execution denotes a real source execution. -/
theorem positive_refinement_lift
    {Trace : Type u} {source ir required : Trace → Prop}
    (hSound : TraceIncluded ir source)
    (hPositive : ∃ trace, ir trace ∧ required trace) :
    ∃ trace, source trace ∧ required trace := by
  rcases hPositive with ⟨trace, hIR, hRequired⟩
  exact ⟨trace, hSound trace hIR, hRequired⟩

/-- A universal safety result checked in the IR transfers to the source only
when the IR covers every source execution relevant to the claim. -/
theorem universal_refinement_lift
    {Trace : Type u} {source ir safe : Trace → Prop}
    (hCover : TraceIncluded source ir)
    (hUniversal : ∀ trace, ir trace → safe trace) :
    ∀ trace, source trace → safe trace := by
  intro trace hSource
  exact hUniversal trace (hCover trace hSource)

/-- Exact trace preservation is sufficient for both the existential and
universal refinement directions, but is stronger than either one alone. -/
theorem trace_equivalence_supplies_both_directions
    {Trace : Type u} {source ir : Trace → Prop}
    (hEquivalent : TraceEquivalent source ir) :
    TraceIncluded ir source ∧ TraceIncluded source ir := by
  constructor
  · intro trace hIR
    exact (hEquivalent trace).2 hIR
  · intro trace hSource
    exact (hEquivalent trace).1 hSource

/-! ## Component-scoped fail-closed support -/

inductive SupportStatus where
  | supported
  | notRequired
  | unknown
  | provenanceError
  deriving DecidableEq, Repr

def supportCheck : SupportStatus → Bool
  | .supported => true
  | .notRequired | .unknown | .provenanceError => false

def componentDecision
    (required : Bool) (support : SupportStatus) (passed : Bool) : Bool :=
  if required then supportCheck support && passed else true

theorem required_unknown_rejected (passed : Bool) :
    componentDecision true .unknown passed = false := by
  cases passed <;> rfl

theorem required_provenance_error_rejected (passed : Bool) :
    componentDecision true .provenanceError passed = false := by
  cases passed <;> rfl

theorem required_notRequired_rejected (passed : Bool) :
    componentDecision true .notRequired passed = false := by
  cases passed <;> rfl

theorem unrequired_component_is_irrelevant
    (support : SupportStatus) (passed : Bool) :
    componentDecision false support passed = true := rfl

theorem support_check_sound {support : SupportStatus}
    (hCheck : supportCheck support = true) :
    support = .supported := by
  cases support <;> cases hCheck <;> rfl

structure ComponentSpec where
  required : Bool
  support : SupportStatus
  passed : Bool
  predicate : Prop
  passSound : passed = true → predicate

def componentSpecCheck (spec : ComponentSpec) : Bool :=
  componentDecision spec.required spec.support spec.passed

def modularCertificateCheck (specs : List ComponentSpec) : Bool :=
  specs.all componentSpecCheck

/-- Every required predicate follows from modular certificate acceptance.
Unsupported or provenance-invalid required components cannot be hidden by an
unrelated component being marked not required. -/
theorem modular_certificate_sound
    {specs : List ComponentSpec}
    (hAccept : modularCertificateCheck specs = true) :
    ∀ spec, spec ∈ specs → spec.required = true →
      spec.support = .supported ∧ spec.predicate := by
  intro spec hMember hRequired
  have hComponent :=
    SemanticAdequacy.NativeTamarin.list_all_true_of_mem
      componentSpecCheck specs hAccept spec hMember
  unfold componentSpecCheck componentDecision at hComponent
  rw [hRequired] at hComponent
  have hSupport :=
    SemanticAdequacy.NativeTamarin.bool_and_left hComponent
  have hPassed :=
    SemanticAdequacy.NativeTamarin.bool_and_right hComponent
  exact ⟨support_check_sound hSupport, spec.passSound hPassed⟩

/-! ## Complete acceptance-producer coverage -/

def producerCoverageCheck {Producer : Type u}
    (producers : List Producer) (check : Producer → Bool) : Bool :=
  producers.all check

def AllProducersBound {Producer : Type u}
    (producers : List Producer) (binding : Producer → Prop) : Prop :=
  ∀ producer, producer ∈ producers → binding producer

private theorem list_all_true_of_mem_ext
    {Producer : Type u} (check : Producer → Bool) :
    ∀ producers : List Producer, producers.all check = true →
      ∀ producer, producer ∈ producers → check producer = true := by
  intro producers
  induction producers with
  | nil =>
      intro hAll producer hMember
      cases hMember
  | cons head tail ih =>
      intro hAll producer hMember
      change (check head && tail.all check) = true at hAll
      have hHead := SemanticAdequacy.NativeTamarin.bool_and_left hAll
      have hTail := SemanticAdequacy.NativeTamarin.bool_and_right hAll
      cases hMember with
      | head => exact hHead
      | tail _ hMemberTail => exact ih hTail producer hMemberTail

theorem producer_coverage_check_sound
    {Producer : Type u} {producers : List Producer}
    {check : Producer → Bool} {binding : Producer → Prop}
    (hLocal : ∀ producer, check producer = true → binding producer)
    (hCheck : producerCoverageCheck producers check = true) :
    AllProducersBound producers binding := by
  unfold producerCoverageCheck at hCheck
  intro producer hMember
  have hPassed :=
    list_all_true_of_mem_ext check producers hCheck producer hMember
  exact hLocal producer hPassed

/-- An over-approximate producer enumeration is sufficient: unreachable
syntactic producers may cause false rejection, but omitting a real producer
would invalidate the universal binding claim. -/
theorem complete_producer_enumeration_lifts
    {Producer : Type u} {actual observed : List Producer}
    {binding : Producer → Prop}
    (hComplete : ∀ producer, producer ∈ actual → producer ∈ observed)
    (hObserved : AllProducersBound observed binding) :
    AllProducersBound actual binding := by
  intro producer hActual
  exact hObserved producer (hComplete producer hActual)

def twoProducerCounterexample : List Bool := [true, false]

/-- Inspecting only the first acceptance producer can pass while universal
producer coverage fails. -/
theorem first_producer_is_not_complete :
    twoProducerCounterexample.head? = some true ∧
      producerCoverageCheck twoProducerCounterexample id = false := by
  decide

/-! ## Exception-containment direction -/

def ExceptionContained {Trace : Type u}
    (candidate allowed : Trace → Prop) : Prop :=
  ∀ trace, candidate trace → allowed trace

/-- A concrete trace admitted only by the candidate is a widening witness and
therefore refutes the required candidate-subset-of-contract direction. -/
theorem widened_exception_refutes_containment
    {Trace : Type u} {candidate allowed : Trace → Prop} {witness : Trace}
    (hCandidate : candidate witness)
    (hNotAllowed : ¬ allowed witness) :
    ¬ ExceptionContained candidate allowed := by
  intro hContained
  exact hNotAllowed (hContained witness hCandidate)

/-! ## Equational normalization and closure binding -/

def NormalizerSound {Term : Type u} {Normal : Type v}
    (normalize : Term → Normal) (sourceEqual : Term → Term → Prop) : Prop :=
  ∀ left right, normalize left = normalize right → sourceEqual left right

/-- Equality of normal forms may be used for acceptance only with a sound
normalizer for the exact Tamarin equational profile.  Completeness is not
needed for sound acceptance, but its absence may increase false rejection. -/
theorem normalized_equality_sound
    {Term : Type u} {Normal : Type v} [DecidableEq Normal]
    {normalize : Term → Normal} {sourceEqual : Term → Term → Prop}
    (hNormalizer : NormalizerSound normalize sourceEqual)
    {left right : Term}
    (hCheck : decide (normalize left = normalize right) = true) :
    sourceEqual left right := by
  exact hNormalizer left right (of_decide_eq_true hCheck)

def closureBindingCheck {ClosureHash : Type u} [DecidableEq ClosureHash]
    (expected actual : ClosureHash) : Bool :=
  decide (expected = actual)

theorem closure_binding_check_sound
    {ClosureHash : Type u} [DecidableEq ClosureHash]
    {expected actual : ClosureHash}
    (hCheck : closureBindingCheck expected actual = true) :
    expected = actual := by
  exact of_decide_eq_true hCheck

/-! ## Forbidden property-alternative exclusion -/

def forbiddenActionAbsentCheck {Action : Type u} [DecidableEq Action]
    (forbidden : Action) (references : List Action) : Bool :=
  decide (forbidden ∉ references)

/-- A passing absence check establishes that the selected property does not
mention the externally forbidden alternative action.  The concrete observer
must still enumerate every action reference in the selected formula. -/
theorem forbidden_action_absent_check_sound
    {Action : Type u} [DecidableEq Action]
    {forbidden : Action} {references : List Action}
    (hCheck : forbiddenActionAbsentCheck forbidden references = true) :
    forbidden ∉ references := by
  exact of_decide_eq_true hCheck

end SemanticAdequacy.ObserverExtension

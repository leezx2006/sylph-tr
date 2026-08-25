import CompleteCertificate

/-!
# Engineering bridge for the fail-closed native observer

This theorem deliberately does not formalize the Python parser.  Instead it
states the exact refinement obligations that the translation validator must
discharge for each accepted raw `.spthy` artifact.  The conclusion is therefore
conditional on those per-evaluator refinement hypotheses and evidence validity.
-/

namespace SemanticAdequacy.NativeObserver

inductive Verdict where
  | pass
  | fail
  | unknown
  | provenanceError
  deriving DecidableEq, Repr

def accepts : Verdict → Bool
  | .pass => true
  | .fail | .unknown | .provenanceError => false

theorem fail_closed_unknown : accepts .unknown = false := rfl
theorem fail_closed_provenance_error : accepts .provenanceError = false := rfl
theorem fail_closed_failure : accepts .fail = false := rfl

structure EvaluatorBits where
  positive : Bool
  forbidden : Bool
  identity : Bool
  session : Bool
  payload : Bool
  freshness : Bool
  exceptions : Bool
  deriving Repr

def allPass (bits : EvaluatorBits) : Bool :=
  bits.positive &&
    (bits.forbidden &&
      (bits.identity &&
        (bits.session &&
          (bits.payload && (bits.freshness && bits.exceptions)))))

structure ContractPredicates where
  positive : Prop
  forbidden : Prop
  identity : Prop
  session : Prop
  payload : Prop
  freshness : Prop
  exceptions : Prop

structure RefinementSound
    (bits : EvaluatorBits) (predicates : ContractPredicates) : Prop where
  positive : bits.positive = true → predicates.positive
  forbidden : bits.forbidden = true → predicates.forbidden
  identity : bits.identity = true → predicates.identity
  session : bits.session = true → predicates.session
  payload : bits.payload = true → predicates.payload
  freshness : bits.freshness = true → predicates.freshness
  exceptions : bits.exceptions = true → predicates.exceptions

structure BoundedContractAdequacy (predicates : ContractPredicates) : Prop where
  positive : predicates.positive
  forbidden : predicates.forbidden
  identity : predicates.identity
  session : predicates.session
  payload : predicates.payload
  freshness : predicates.freshness
  exceptions : predicates.exceptions

def certificateAccepts
    (supported validEvidence : Bool) (bits : EvaluatorBits) : Bool :=
  supported && (validEvidence && allPass bits)

private theorem native_and_left {left right : Bool}
    (both : (left && right) = true) : left = true := by
  cases left <;> cases right <;> cases both <;> rfl

private theorem native_and_right {left right : Bool}
    (both : (left && right) = true) : right = true := by
  cases left <;> cases right <;> cases both <;> rfl

/-- If raw-source translation is supported, evidence is valid, and every
native evaluator passes, acceptance implies all declared bounded contract
predicates.  Parser refinement and the seven evaluator soundness implications
are explicit hypotheses rather than hidden assumptions. -/
theorem native_observer_acceptance_sound
    {bits : EvaluatorBits} {predicates : ContractPredicates}
    {supported validEvidence : Bool}
    (hRefinement : RefinementSound bits predicates)
    (hAccept : certificateAccepts supported validEvidence bits = true) :
    supported = true ∧ validEvidence = true ∧
      BoundedContractAdequacy predicates := by
  unfold certificateAccepts at hAccept
  have hSupported := native_and_left hAccept
  have hRemainder := native_and_right hAccept
  have hEvidence := native_and_left hRemainder
  have hAll := native_and_right hRemainder
  unfold allPass at hAll
  have hPositive := native_and_left hAll
  have hRest₁ := native_and_right hAll
  have hForbidden := native_and_left hRest₁
  have hRest₂ := native_and_right hRest₁
  have hIdentity := native_and_left hRest₂
  have hRest₃ := native_and_right hRest₂
  have hSession := native_and_left hRest₃
  have hRest₄ := native_and_right hRest₃
  have hPayload := native_and_left hRest₄
  have hRest₅ := native_and_right hRest₄
  have hFreshness := native_and_left hRest₅
  have hExceptions := native_and_right hRest₅
  exact ⟨hSupported, hEvidence, {
    positive := hRefinement.positive hPositive
    forbidden := hRefinement.forbidden hForbidden
    identity := hRefinement.identity hIdentity
    session := hRefinement.session hSession
    payload := hRefinement.payload hPayload
    freshness := hRefinement.freshness hFreshness
    exceptions := hRefinement.exceptions hExceptions
  }⟩

/-- Paper-A's final guarantee in its non-compressed form.  Each antecedent is
visible: fragment support, evidence validity, and all required evaluator
passes.  The conclusion is only contract-relative bounded adequacy. -/
theorem supported_valid_accept_implies_bounded_adequacy
    {bits : EvaluatorBits} {predicates : ContractPredicates}
    {supported validEvidence : Bool}
    (hRefinement : RefinementSound bits predicates)
    (hSupported : supported = true)
    (hValidEvidence : validEvidence = true)
    (hAcceptCert : allPass bits = true) :
    BoundedContractAdequacy predicates := by
  have hAccept : certificateAccepts supported validEvidence bits = true := by
    simp [certificateAccepts, hSupported, hValidEvidence, hAcceptCert]
  exact (native_observer_acceptance_sound hRefinement hAccept).2.2

end SemanticAdequacy.NativeObserver

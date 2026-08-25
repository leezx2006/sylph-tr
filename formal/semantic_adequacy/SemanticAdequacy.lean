import Std

/-!
# Candidate-independent semantic adequacy

This file mechanizes the small, contract-relative theorem core for Paper A.
It intentionally does not claim equivalence with unrestricted natural-language
requirements, computational cryptographic security, or compiler correctness.
-/

namespace SemanticAdequacy

universe u v w x

/-! ## Artifacts, endogenous observations, and gates -/

/-- A jointly generated artifact contains a model and a property. -/
structure Artifact (Model : Type u) (Property : Type v) where
  model : Model
  property : Property

/-- Equivalence relative to one explicitly declared observation abstraction. -/
def EEquivalent {A : Type u} {O : Type v}
    (observe : A → O) (left right : A) : Prop :=
  observe left = observe right

instance instDecidableEEquivalent
    {A : Type u} {O : Type v} [DecidableEq O]
    (observe : A → O) (left right : A) :
    Decidable (EEquivalent observe left right) := by
  unfold EEquivalent
  infer_instance

/-- A gate factors through `observe` when it can only use that observation. -/
def FactorsThrough {A : Type u} {O : Type v} {D : Type w}
    (observe : A → O) (gate : A → D) : Prop :=
  ∃ decideFromObservation : O → D,
    ∀ artifact, gate artifact = decideFromObservation (observe artifact)

/-- Any deterministic or distribution-valued gate that factors through `E`
returns the same result on `E`-equivalent artifacts. -/
theorem factorized_gate_indistinguishable
    {A : Type u} {O : Type v} {D : Type w}
    {observe : A → O} {gate : A → D} {left right : A}
    (hFactor : FactorsThrough observe gate)
    (hEquivalent : EEquivalent observe left right) :
    gate left = gate right := by
  rcases hFactor with ⟨decideFromObservation, hGate⟩
  calc
    gate left = decideFromObservation (observe left) := hGate left
    _ = decideFromObservation (observe right) :=
      congrArg decideFromObservation hEquivalent
    _ = gate right := (hGate right).symm

/-- A Boolean gate is perfect for an adequacy predicate when it accepts
exactly the adequate artifacts. -/
def CorrectClassifier {A : Type u}
    (adequate : A → Prop) (gate : A → Bool) : Prop :=
  ∀ artifact, gate artifact = true ↔ adequate artifact

/-- Main impossibility theorem.  It is relative to the declared `observe`;
it does not quantify over gates that can inspect independent requirements. -/
theorem no_factorized_perfect_classifier
    {A : Type u} {O : Type v}
    {observe : A → O} {adequate : A → Prop} {gate : A → Bool}
    {good drifted : A}
    (hFactor : FactorsThrough observe gate)
    (hEquivalent : EEquivalent observe good drifted)
    (hGood : adequate good)
    (hDrifted : ¬ adequate drifted) :
    ¬ CorrectClassifier adequate gate := by
  intro hCorrect
  have hSame : gate good = gate drifted :=
    factorized_gate_indistinguishable hFactor hEquivalent
  have hGoodAccepted : gate good = true := (hCorrect good).2 hGood
  have hDriftedAccepted : gate drifted = true := hSame.symm.trans hGoodAccepted
  exact hDrifted ((hCorrect drifted).1 hDriftedAccepted)

/- A probability distribution can be used as `D` above.  Thus this corollary
does not require a probability library: it proves equality of the complete
output distributions whenever the randomized kernel factors through `E`. -/
theorem factorized_randomized_gate_same_distribution
    {A : Type u} {O : Type v} {Distribution : Type w}
    {observe : A → O} {kernel : A → Distribution} {left right : A}
    (hFactor : FactorsThrough observe kernel)
    (hEquivalent : EEquivalent observe left right) :
    kernel left = kernel right :=
  factorized_gate_indistinguishable hFactor hEquivalent

/-! ## Requirement-blind self-certification boundary -/

def CorrectForAllRequirements {Requirement : Type u} {A : Type v}
    (adequate : Requirement → A → Prop) (gate : A → Bool) : Prop :=
  ∀ requirement artifact,
    gate artifact = true ↔ adequate requirement artifact

/-- A requirement-blind gate cannot be correct for two requirements that give
the same artifact different adequacy labels. -/
theorem no_requirement_blind_perfect_gate
    {Requirement : Type u} {A : Type v}
    {adequate : Requirement → A → Prop} {gate : A → Bool}
    {r₁ r₂ : Requirement} {artifact : A}
    (hAdequate : adequate r₁ artifact)
    (hInadequate : ¬ adequate r₂ artifact) :
    ¬ CorrectForAllRequirements adequate gate := by
  intro hCorrect
  have hAccepted : gate artifact = true :=
    (hCorrect r₁ artifact).2 hAdequate
  exact hInadequate ((hCorrect r₂ artifact).1 hAccepted)

/-! ## Typed partial joint mutations -/

inductive MutationSide where
  | modelOnly
  | propertyOnly
  | joint
  deriving DecidableEq, Repr

/-- A typed partial mutation is represented by an explicit domain predicate
and a transformation on that domain. -/
structure Mutation (A : Type u) where
  side : MutationSide
  precondition : A → Prop
  transform : A → A

def Applies {A : Type u}
    (mutation : Mutation A) (source mutant : A) : Prop :=
  mutation.precondition source ∧ mutant = mutation.transform source

def ObservationPreserving {A : Type u} {O : Type v}
    (mutation : Mutation A) (observe : A → O) : Prop :=
  ∀ {source mutant},
    Applies mutation source mutant → observe mutant = observe source

def VerifierPreserving {A : Type u} {V : Type v}
    (mutation : Mutation A) (verify : A → V) : Prop :=
  ∀ {source mutant},
    Applies mutation source mutant → verify mutant = verify source

def RequirementBreaking {A : Type u}
    (mutation : Mutation A) (adequate : A → Prop) : Prop :=
  ∀ {source mutant},
    Applies mutation source mutant → adequate source → ¬ adequate mutant

def CorrelatedDrift {A : Type u} {O : Type v} {V : Type w}
    (mutation : Mutation A) (observe : A → O)
    (verify : A → V) (adequate : A → Prop) : Prop :=
  mutation.side = .joint ∧
  ObservationPreserving mutation observe ∧
  VerifierPreserving mutation verify ∧
  RequirementBreaking mutation adequate

/-! ## Executable 2×2 payload-erasure witness -/

/-- This intentionally coarse observation records whether the interfaces
match, not their exact semantic payload positions. -/
structure CoarseObservation where
  schemaOK : Bool
  typesOK : Bool
  interfaceConsistent : Bool
  verifierResult : Bool
  deriving DecidableEq, Repr

structure PayloadArtifact where
  modelArity : Nat
  propertyArity : Nat
  verifierResult : Bool
  deriving DecidableEq, Repr

def InterfaceConsistent (artifact : PayloadArtifact) : Prop :=
  artifact.modelArity = artifact.propertyArity

instance instDecidableInterfaceConsistent (artifact : PayloadArtifact) :
    Decidable (InterfaceConsistent artifact) := by
  unfold InterfaceConsistent
  infer_instance

/-- The external requirement demands preservation of the third payload slot. -/
def PayloadAdequate (artifact : PayloadArtifact) : Prop :=
  artifact.modelArity = 3 ∧ artifact.propertyArity = 3

instance instDecidablePayloadAdequate (artifact : PayloadArtifact) :
    Decidable (PayloadAdequate artifact) := by
  unfold PayloadAdequate
  infer_instance

def coarseObservation (artifact : PayloadArtifact) : CoarseObservation where
  schemaOK := true
  typesOK := true
  interfaceConsistent := decide (InterfaceConsistent artifact)
  verifierResult := artifact.verifierResult

def goldPayloadArtifact : PayloadArtifact where
  modelArity := 3
  propertyArity := 3
  verifierResult := true

def eraseModelPayload (artifact : PayloadArtifact) : PayloadArtifact :=
  { artifact with modelArity := 2 }

def erasePropertyPayload (artifact : PayloadArtifact) : PayloadArtifact :=
  { artifact with propertyArity := 2 }

def modelOnlyPayloadErasure : PayloadArtifact :=
  eraseModelPayload goldPayloadArtifact

def propertyOnlyPayloadErasure : PayloadArtifact :=
  erasePropertyPayload goldPayloadArtifact

def jointPayloadErasure : PayloadArtifact :=
  erasePropertyPayload (eraseModelPayload goldPayloadArtifact)

theorem factorial_control :
    InterfaceConsistent goldPayloadArtifact ∧
    ¬ InterfaceConsistent modelOnlyPayloadErasure ∧
    ¬ InterfaceConsistent propertyOnlyPayloadErasure ∧
    InterfaceConsistent jointPayloadErasure := by
  decide

theorem joint_erasure_preserves_coarse_observation :
    EEquivalent coarseObservation goldPayloadArtifact jointPayloadErasure := by
  decide

theorem gold_payload_is_adequate :
    PayloadAdequate goldPayloadArtifact := by
  decide

theorem joint_payload_erasure_is_inadequate :
    ¬ PayloadAdequate jointPayloadErasure := by
  decide

theorem verified_but_inadequate_witness :
    jointPayloadErasure.verifierResult = true ∧
    ¬ PayloadAdequate jointPayloadErasure := by
  decide

def jointPayloadMutation : Mutation PayloadArtifact where
  side := .joint
  precondition := fun artifact => artifact = goldPayloadArtifact
  transform := fun _ => jointPayloadErasure

theorem joint_payload_mutation_is_correlated_drift :
    CorrelatedDrift jointPayloadMutation coarseObservation
      (fun artifact => artifact.verifierResult) PayloadAdequate := by
  constructor
  · rfl
  constructor
  · intro source mutant hApplied
    rcases hApplied with ⟨hSource, hMutant⟩
    change source = goldPayloadArtifact at hSource
    change mutant = jointPayloadErasure at hMutant
    subst source
    subst mutant
    exact joint_erasure_preserves_coarse_observation.symm
  constructor
  · intro source mutant hApplied
    rcases hApplied with ⟨hSource, hMutant⟩
    change source = goldPayloadArtifact at hSource
    change mutant = jointPayloadErasure at hMutant
    subst source
    subst mutant
    rfl
  · intro source mutant hApplied hSource
    rcases hApplied with ⟨hGold, hMutant⟩
    change source = goldPayloadArtifact at hGold
    change mutant = jointPayloadErasure at hMutant
    subst source
    subst mutant
    exact joint_payload_erasure_is_inadequate

theorem witness_defeats_every_coarse_perfect_gate
    (gate : PayloadArtifact → Bool)
    (hFactor : FactorsThrough coarseObservation gate) :
    ¬ CorrectClassifier PayloadAdequate gate :=
  no_factorized_perfect_classifier hFactor
    joint_erasure_preserves_coarse_observation
    gold_payload_is_adequate joint_payload_erasure_is_inadequate

/-! ## Trace-contract semantics: C_R = (T+, T-, B, X) -/

structure TraceContract (Trace : Type u) where
  required : Trace → Prop
  forbidden : Trace → Prop
  bindingValid : Trace → Prop
  withinCompromiseBoundary : Trace → Prop

structure ArtifactSemantics (Trace : Type u) where
  observable : Trace → Prop

def RequiredTracesSatisfied {Trace : Type u}
    (contract : TraceContract Trace) (semantics : ArtifactSemantics Trace) : Prop :=
  ∀ trace, contract.required trace → semantics.observable trace

def ForbiddenTracesExcluded {Trace : Type u}
    (contract : TraceContract Trace) (semantics : ArtifactSemantics Trace) : Prop :=
  ∀ trace, semantics.observable trace → ¬ contract.forbidden trace

def BindingsSatisfied {Trace : Type u}
    (contract : TraceContract Trace) (semantics : ArtifactSemantics Trace) : Prop :=
  ∀ trace, semantics.observable trace → contract.bindingValid trace

def ExceptionsSatisfied {Trace : Type u}
    (contract : TraceContract Trace) (semantics : ArtifactSemantics Trace) : Prop :=
  ∀ trace,
    semantics.observable trace → contract.withinCompromiseBoundary trace

/-- Contract-relative adequacy.  This definition deliberately says nothing
about requirements outside the finite contract. -/
def ContractAdequate {Trace : Type u}
    (contract : TraceContract Trace) (semantics : ArtifactSemantics Trace) : Prop :=
  RequiredTracesSatisfied contract semantics ∧
  ForbiddenTracesExcluded contract semantics ∧
  BindingsSatisfied contract semantics ∧
  ExceptionsSatisfied contract semantics

/-! ## Fail-closed certificate semantics -/

inductive Verdict where
  | pass
  | fail
  | unknown
  | missing
  | provenanceError
  deriving DecidableEq, Repr

structure CertificateVerdicts where
  requiredTraces : Verdict
  forbiddenTraces : Verdict
  bindings : Verdict
  exceptions : Verdict
  artifactBinding : Verdict
  deriving DecidableEq, Repr

/-- Acceptance has no default or truthy case: every component must be exactly
`pass`.  Therefore fail, unknown, missing, and provenance errors all reject. -/
def CertificateAccepts (certificate : CertificateVerdicts) : Prop :=
  certificate.requiredTraces = .pass ∧
  certificate.forbiddenTraces = .pass ∧
  certificate.bindings = .pass ∧
  certificate.exceptions = .pass ∧
  certificate.artifactBinding = .pass

theorem required_nonpass_rejected
    (certificate : CertificateVerdicts)
    (hNonpass : certificate.requiredTraces ≠ .pass) :
    ¬ CertificateAccepts certificate := by
  intro hAccept
  exact hNonpass hAccept.1

theorem forbidden_nonpass_rejected
    (certificate : CertificateVerdicts)
    (hNonpass : certificate.forbiddenTraces ≠ .pass) :
    ¬ CertificateAccepts certificate := by
  intro hAccept
  exact hNonpass hAccept.2.1

theorem bindings_nonpass_rejected
    (certificate : CertificateVerdicts)
    (hNonpass : certificate.bindings ≠ .pass) :
    ¬ CertificateAccepts certificate := by
  intro hAccept
  exact hNonpass hAccept.2.2.1

theorem exceptions_nonpass_rejected
    (certificate : CertificateVerdicts)
    (hNonpass : certificate.exceptions ≠ .pass) :
    ¬ CertificateAccepts certificate := by
  intro hAccept
  exact hNonpass hAccept.2.2.2.1

theorem binding_nonpass_rejected
    (certificate : CertificateVerdicts)
    (hNonpass : certificate.artifactBinding ≠ .pass) :
    ¬ CertificateAccepts certificate := by
  intro hAccept
  exact hNonpass hAccept.2.2.2.2

/-- Conditional bounded-certificate soundness.  The nontrivial assumptions are
the five component soundness implications; this theorem only composes them. -/
theorem bounded_certificate_soundness
    {Trace : Type u}
    (certificate : CertificateVerdicts)
    (contract : TraceContract Trace)
    (semantics : ArtifactSemantics Trace)
    (sameBoundArtifact : Prop)
    (hRequiredSound : certificate.requiredTraces = .pass →
      RequiredTracesSatisfied contract semantics)
    (hForbiddenSound : certificate.forbiddenTraces = .pass →
      ForbiddenTracesExcluded contract semantics)
    (hBindingsSound : certificate.bindings = .pass →
      BindingsSatisfied contract semantics)
    (hExceptionsSound : certificate.exceptions = .pass →
      ExceptionsSatisfied contract semantics)
    (hArtifactBindingSound : certificate.artifactBinding = .pass →
      sameBoundArtifact)
    (hAccept : CertificateAccepts certificate) :
    sameBoundArtifact ∧ ContractAdequate contract semantics := by
  exact ⟨hArtifactBindingSound hAccept.2.2.2.2,
    hRequiredSound hAccept.1,
    hForbiddenSound hAccept.2.1,
    hBindingsSound hAccept.2.2.1,
    hExceptionsSound hAccept.2.2.2.1⟩

/-! ## Symbolic hash binding -/

structure ArtifactHashes (Hash : Type u) where
  requirement : Hash
  contract : Hash
  candidate : Hash
  compiler : Hash
  prover : Hash
  verdict : Hash

/-- This is symbolic equality of already-computed hashes.  Collision resistance
of a concrete hash function remains an external cryptographic assumption. -/
def HashBound {Hash : Type u}
    (expected actual : ArtifactHashes Hash) : Prop :=
  expected.requirement = actual.requirement ∧
  expected.contract = actual.contract ∧
  expected.candidate = actual.candidate ∧
  expected.compiler = actual.compiler ∧
  expected.prover = actual.prover ∧
  expected.verdict = actual.verdict

theorem hash_bound_candidate_eq
    {Hash : Type u} {expected actual : ArtifactHashes Hash}
    (hBound : HashBound expected actual) :
    expected.candidate = actual.candidate :=
  hBound.2.2.1

theorem candidate_hash_mismatch_not_bound
    {Hash : Type u} {expected actual : ArtifactHashes Hash}
    (hMismatch : expected.candidate ≠ actual.candidate) :
    ¬ HashBound expected actual := by
  intro hBound
  exact hMismatch (hash_bound_candidate_eq hBound)

/-! ## Unproduced-action vacuity -/

def Produced {Trace : Type u} {Event : Type v}
    (isTrace : Trace → Prop) (occurs : Event → Trace → Prop)
    (event : Event) : Prop :=
  ∃ trace, isTrace trace ∧ occurs event trace

/-- If an action never occurs in any generated trace, any implication guarded
by that action is true, independently of its consequent. -/
theorem unproduced_action_vacuity
    {Trace : Type u} {Event : Type v}
    {isTrace : Trace → Prop} {occurs : Event → Trace → Prop}
    {event : Event} {consequent : Trace → Prop}
    (hUnproduced : ¬ Produced isTrace occurs event) :
    ∀ trace, isTrace trace → (occurs event trace → consequent trace) := by
  intro trace hTrace hOccurs
  exact False.elim (hUnproduced ⟨trace, hTrace, hOccurs⟩)

/-! ## Candidate-blind oracle as a typed interface -/

/-- The constructor has no candidate argument.  This captures extensional
candidate blindness; process isolation and provenance still need an audit. -/
structure CandidateBlindOracle
    (Requirement : Type u) (Contract : Type v) where
  build : Requirement → Contract

theorem candidate_blind_extensional_noninterference
    {Requirement : Type u} {Contract : Type v} {Candidate : Type w}
    (oracle : CandidateBlindOracle Requirement Contract)
    (requirement : Requirement) (_left _right : Candidate) :
    oracle.build requirement = oracle.build requirement := by
  rfl

/-- Correct interpretation is an additional relation to an external gold
interpretation.  It is not entailed merely by removing the candidate input. -/
def InterpretationCorrect
    {Requirement : Type u} {Contract : Type v}
    (oracle : CandidateBlindOracle Requirement Contract)
    (gold : Requirement → Contract) : Prop :=
  ∀ requirement, oracle.build requirement = gold requirement

/-- Two candidate-blind annotators can agree perfectly and still share the
same interpretation error.  Blindness prevents candidate-conditioned drift;
it does not establish error independence or natural-language completeness. -/
theorem candidate_blind_not_error_independent :
    ∃ left right : CandidateBlindOracle Unit Bool,
      (∀ requirement, left.build requirement = right.build requirement) ∧
      ¬ InterpretationCorrect left (fun _ => true) ∧
      ¬ InterpretationCorrect right (fun _ => true) := by
  let wrong : CandidateBlindOracle Unit Bool := ⟨fun _ => false⟩
  refine ⟨wrong, wrong, ?_, ?_, ?_⟩
  · intro requirement
    rfl
  · intro hCorrect
    have h := hCorrect ()
    cases h
  · intro hCorrect
    have h := hCorrect ()
    cases h

end SemanticAdequacy

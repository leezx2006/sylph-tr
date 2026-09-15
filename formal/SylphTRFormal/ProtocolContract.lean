import SylphTRFormal.TamarinConstruction

namespace SylphTRFormal

/-!
  Executable protocol-contract coverage and the final evidence boundary.

  The local checker proves that every required action is actually emitted by
  the materialized theory. External security remains parameterized by a
  verifier carrying its own soundness theorem. Digest equality prevents a
  successful result for one theory or contract from being replayed for another.
-/

structure ActionRequirement where
  name : FactId
  arity : Nat
  deriving DecidableEq, Repr

structure ProtocolContract where
  requiredActions : List ActionRequirement
  deriving DecidableEq, Repr

def actionWitnessB
    (requirement : ActionRequirement)
    (occurrence : FactOccurrence) : Bool :=
  decide (occurrence.position = .action ∧
    occurrence.fact.signature.kind = .ordinary ∧
    occurrence.fact.signature.name = requirement.name ∧
    occurrence.fact.signature.arity = requirement.arity)

def hasActionWitnessB
    (theory : Theory) (requirement : ActionRequirement) : Bool :=
  theory.facts.any (actionWitnessB requirement)

def HasActionWitness
    (theory : Theory) (requirement : ActionRequirement) : Prop :=
  hasActionWitnessB theory requirement = true

instance (theory : Theory) (requirement : ActionRequirement) :
    Decidable (HasActionWitness theory requirement) := by
  unfold HasActionWitness
  infer_instance

def ContractCovered
    (theory : Theory) (contract : ProtocolContract) : Prop :=
  ∀ requirement ∈ contract.requiredActions,
    HasActionWitness theory requirement

def contractCoveredB
    (theory : Theory) (contract : ProtocolContract) : Bool :=
  contract.requiredActions.all (hasActionWitnessB theory)

theorem contractCoveredB_sound
    (checked : contractCoveredB theory contract = true) :
    ContractCovered theory contract := by
  intro requirement member
  exact (List.all_eq_true.mp checked) requirement member

theorem contractCoveredB_complete
    (covered : ContractCovered theory contract) :
    contractCoveredB theory contract = true := by
  apply List.all_eq_true.mpr
  intro requirement member
  exact covered requirement member

theorem contractCoveredB_iff :
    contractCoveredB theory contract = true ↔
      ContractCovered theory contract :=
  ⟨contractCoveredB_sound, contractCoveredB_complete⟩

theorem action_witness_is_committed_action
    (witness : HasActionWitness theory requirement) :
    ∃ occurrence,
      occurrence ∈ theory.facts ∧
      occurrence.position = .action ∧
      occurrence.fact.signature.kind = .ordinary ∧
      occurrence.fact.signature.name = requirement.name ∧
      occurrence.fact.signature.arity = requirement.arity := by
  rcases List.any_eq_true.mp witness with
    ⟨occurrence, member, checked⟩
  exact ⟨occurrence, member, of_decide_eq_true checked⟩

structure VerificationEvidence where
  theoryDigest : Nat
  contractDigest : Nat
  accepted : Bool
  deriving DecidableEq, Repr

/-!
  `BoundVerifier` is the explicit trusted boundary for Tamarin integration.
  A concrete adapter must prove `sound`; the Lean development does not assume
  that every external process or arbitrary Boolean result is trustworthy.
-/
structure BoundVerifier
    (SecurityGoal : Theory → ProtocolContract → Prop) where
  theoryDigest : Theory → Nat
  contractDigest : ProtocolContract → Nat
  check : Theory → ProtocolContract → VerificationEvidence → Bool
  sound : ∀ theory contract evidence,
    check theory contract evidence = true →
    evidence.accepted = true ∧
    evidence.theoryDigest = theoryDigest theory ∧
    evidence.contractDigest = contractDigest contract ∧
    SecurityGoal theory contract

def finalAcceptB
    (verifier : BoundVerifier SecurityGoal)
    (state : PartialTheory)
    (contract : ProtocolContract)
    (evidence : VerificationEvidence) : Bool :=
  readyToFinishB state &&
  contractCoveredB state.materialize contract &&
  verifier.check state.materialize contract evidence

structure FinalAcceptance
    (verifier : BoundVerifier SecurityGoal)
    (state : PartialTheory)
    (contract : ProtocolContract)
    (evidence : VerificationEvidence) : Prop where
  ready : ReadyToFinish state
  staticGood : StaticGood state.materialize
  contractCovered : ContractCovered state.materialize contract
  evidenceAccepted : evidence.accepted = true
  theoryBound : evidence.theoryDigest = verifier.theoryDigest state.materialize
  contractBound : evidence.contractDigest = verifier.contractDigest contract
  security : SecurityGoal state.materialize contract

theorem finalAcceptB_sound
    (verifier : BoundVerifier SecurityGoal)
    (accepted : finalAcceptB verifier state contract evidence = true) :
    FinalAcceptance verifier state contract evidence := by
  simp only [finalAcceptB, Bool.and_eq_true] at accepted
  rcases accepted with ⟨⟨readyChecked, contractChecked⟩, evidenceChecked⟩
  have ready := readyToFinishB_sound readyChecked
  have covered := contractCoveredB_sound contractChecked
  rcases verifier.sound state.materialize contract evidence evidenceChecked with
    ⟨evidenceAccepted, theoryBound, contractBound, security⟩
  exact {
    ready := ready
    staticGood := ready.1
    contractCovered := covered
    evidenceAccepted := evidenceAccepted
    theoryBound := theoryBound
    contractBound := contractBound
    security := security
  }

theorem final_acceptance_cannot_coexist_with_stable_rejection
    (verifier : BoundVerifier SecurityGoal)
    (accepted : finalAcceptB verifier state contract evidence = true) :
    ¬ Rejects state := by
  exact ready_state_is_not_rejected
    (finalAcceptB_sound verifier accepted).ready

end SylphTRFormal

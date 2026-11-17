/-!
# Fail-closed evidence status
-/

namespace SylphTR

inductive EvidenceStatus where
  | success
  | failure
  | timeout
  | unknown
  | toolError
  | missing
  deriving DecidableEq, Repr

def EvidenceStatus.accepted (status : EvidenceStatus) : Prop :=
  status = .success

structure RefinementEvidence where
  tamarinProof : EvidenceStatus
  generator : EvidenceStatus
  sourceMap : EvidenceStatus
  implementationVerifier : EvidenceStatus
  hashBinding : EvidenceStatus

def EndToEndVerified (evidence : RefinementEvidence) : Prop :=
  evidence.tamarinProof.accepted ∧
  evidence.generator.accepted ∧
  evidence.sourceMap.accepted ∧
  evidence.implementationVerifier.accepted ∧
  evidence.hashBinding.accepted

theorem EvidenceStatus.eq_success_of_accepted
    {status : EvidenceStatus} (accepted : status.accepted) :
    status = .success := by
  change status = .success at accepted
  exact accepted

theorem end_to_end_requires_each_stage
    (evidence : RefinementEvidence)
    (verified : EndToEndVerified evidence) :
    evidence.tamarinProof = .success ∧
    evidence.generator = .success ∧
    evidence.sourceMap = .success ∧
    evidence.implementationVerifier = .success ∧
    evidence.hashBinding = .success := by
  rcases verified with ⟨hT, hG, hS, hV, hH⟩
  exact ⟨EvidenceStatus.eq_success_of_accepted hT,
    EvidenceStatus.eq_success_of_accepted hG,
    EvidenceStatus.eq_success_of_accepted hS,
    EvidenceStatus.eq_success_of_accepted hV,
    EvidenceStatus.eq_success_of_accepted hH⟩

theorem missing_verifier_prevents_end_to_end
    (evidence : RefinementEvidence)
    (missingVerifier : evidence.implementationVerifier = .missing) :
    ¬ EndToEndVerified evidence := by
  intro verified
  have stages := end_to_end_requires_each_stage evidence verified
  rw [missingVerifier] at stages
  exact EvidenceStatus.noConfusion stages.2.2.2.1

theorem unknown_source_map_prevents_end_to_end
    (evidence : RefinementEvidence)
    (unknownSourceMap : evidence.sourceMap = .unknown) :
    ¬ EndToEndVerified evidence := by
  intro verified
  have stages := end_to_end_requires_each_stage evidence verified
  rw [unknownSourceMap] at stages
  exact EvidenceStatus.noConfusion stages.2.2.1

end SylphTR

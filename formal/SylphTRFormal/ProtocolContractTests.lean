import SylphTRFormal.ProtocolContract

namespace SylphTRFormal

/-! Kernel-evaluated witnesses for contract coverage and evidence binding. -/

def requiredActionOccurrence : FactOccurrence where
  rule := 6
  position := .action
  fact := {
    signature := {
      name := 20
      arity := 1
      persistent := false
      kind := .ordinary
    }
    arguments := [.publicConst 200]
  }

def contractReadyState : PartialTheory where
  committedFacts := [requiredActionOccurrence]
  binders := []
  sealedRules := [6]
  holes := 0
  openObligations := []

def coveredContract : ProtocolContract where
  requiredActions := [{ name := 20, arity := 1 }]

def uncoveredContract : ProtocolContract where
  requiredActions := [{ name := 21, arity := 1 }]

def testSecurityGoal (_theory : Theory) (_contract : ProtocolContract) : Prop :=
  True

def testVerifier : BoundVerifier testSecurityGoal where
  theoryDigest := fun theory => theory.facts.length
  contractDigest := fun contract => contract.requiredActions.length
  check := fun theory contract evidence =>
    evidence.accepted &&
    decide (evidence.theoryDigest = theory.facts.length) &&
    decide (evidence.contractDigest = contract.requiredActions.length)
  sound := by
    intro theory contract evidence checked
    simp only [Bool.and_eq_true] at checked
    rcases checked with ⟨⟨accepted, theoryBound⟩, contractBound⟩
    exact ⟨accepted, of_decide_eq_true theoryBound,
      of_decide_eq_true contractBound, True.intro⟩

def matchingEvidence : VerificationEvidence where
  theoryDigest := 1
  contractDigest := 1
  accepted := true

def staleEvidence : VerificationEvidence where
  theoryDigest := 99
  contractDigest := 1
  accepted := true

theorem covered_contract_checks :
    contractCoveredB contractReadyState.materialize coveredContract = true := by
  decide

theorem uncovered_contract_fails :
    contractCoveredB contractReadyState.materialize uncoveredContract = false := by
  decide

theorem final_accepts_matching_bound_evidence :
    finalAcceptB testVerifier contractReadyState coveredContract
      matchingEvidence = true := by
  decide

theorem final_rejects_stale_evidence :
    finalAcceptB testVerifier contractReadyState coveredContract
      staleEvidence = false := by
  decide

theorem final_witness_has_all_acceptance_properties :
    FinalAcceptance testVerifier contractReadyState coveredContract
      matchingEvidence := by
  exact finalAcceptB_sound testVerifier final_accepts_matching_bound_evidence

theorem final_witness_cannot_be_stably_rejected :
    ¬ Rejects contractReadyState := by
  exact final_acceptance_cannot_coexist_with_stable_rejection
    testVerifier final_accepts_matching_bound_evidence

end SylphTRFormal

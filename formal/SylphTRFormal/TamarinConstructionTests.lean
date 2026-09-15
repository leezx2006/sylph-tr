import SylphTRFormal.TamarinConstruction

namespace SylphTRFormal

/-! Kernel-evaluated regression witnesses for the certificate boundary. -/

def arityOneOccurrence : FactOccurrence where
  rule := 1
  position := .premise
  fact := {
    signature := {
      name := 7
      arity := 1
      persistent := false
      kind := .ordinary
    }
    arguments := [.publicConst 10]
  }

def arityTwoOccurrence : FactOccurrence where
  rule := 2
  position := .conclusion
  fact := {
    signature := {
      name := 7
      arity := 2
      persistent := false
      kind := .ordinary
    }
    arguments := [.publicConst 10, .publicConst 11]
  }

def arityConflictState : PartialTheory where
  committedFacts := [arityOneOccurrence, arityTwoOccurrence]
  binders := []
  sealedRules := [1, 2]
  holes := 0
  openObligations := []

theorem arity_conflict_certificate_checks :
    verifyStableErrorCert arityConflictState
      (.arityConflict arityOneOccurrence arityTwoOccurrence) = true := by
  decide

theorem arity_conflict_state_has_no_static_completion :
    ¬ StaticViable arityConflictState := by
  apply rejection_sound
  exact ⟨.arityConflict arityOneOccurrence arityTwoOccurrence,
    arity_conflict_certificate_checks⟩

def unboundOccurrence : FactOccurrence where
  rule := 3
  position := .conclusion
  fact := {
    signature := {
      name := 8
      arity := 1
      persistent := false
      kind := .ordinary
    }
    arguments := [.var 99 .msg]
  }

def unsealedUnboundState : PartialTheory where
  committedFacts := [unboundOccurrence]
  binders := []
  sealedRules := []
  holes := 1
  openObligations := []

def sealedUnboundState : PartialTheory :=
  { unsealedUnboundState with sealedRules := [3], holes := 0 }

theorem unsealed_unbound_variable_is_not_stable :
    verifyStableErrorCert unsealedUnboundState
      (.unboundVariable unboundOccurrence 99) = false := by
  decide

theorem sealed_unbound_variable_is_stable :
    verifyStableErrorCert sealedUnboundState
      (.unboundVariable unboundOccurrence 99) = true := by
  decide

def finishableOccurrence : FactOccurrence where
  rule := 4
  position := .premise
  fact := {
    signature := {
      name := 9
      arity := 1
      persistent := false
      kind := .ordinary
    }
    arguments := [.var 100 .msg]
  }

def finishableProducerOccurrence : FactOccurrence where
  rule := 4
  position := .conclusion
  fact := {
    signature := {
      name := 9
      arity := 1
      persistent := false
      kind := .ordinary
    }
    arguments := [.var 100 .msg]
  }

def finishableState : PartialTheory where
  committedFacts := [finishableOccurrence, finishableProducerOccurrence]
  binders := [(4, 100)]
  sealedRules := [4]
  holes := 0
  openObligations := []

theorem executable_finish_check_accepts_good_state :
    readyToFinishB finishableState = true := by
  decide

theorem executable_finish_returns_materialized_theory :
    finishChecked finishableState = some finishableState.materialize := by
  decide

theorem executable_finish_rejects_arity_conflict :
    finishChecked arityConflictState = none := by
  decide

theorem executable_finish_is_sound_for_witness :
    StaticGood finishableState.materialize := by
  apply finishChecked_sound executable_finish_returns_materialized_theory

def freshUseOccurrence : FactOccurrence where
  rule := 5
  position := .conclusion
  fact := {
    signature := {
      name := 10
      arity := 1
      persistent := false
      kind := .ordinary
    }
    arguments := [.var 101 .fresh]
  }

def freshOriginOccurrence : FactOccurrence where
  rule := 5
  position := .premise
  fact := {
    signature := {
      name := 11
      arity := 1
      persistent := false
      kind := .fresh
    }
    arguments := [.var 101 .fresh]
  }

def unsealedMissingFreshOriginState : PartialTheory where
  committedFacts := [freshUseOccurrence]
  binders := [(5, 101)]
  sealedRules := []
  holes := 1
  openObligations := []

def sealedMissingFreshOriginState : PartialTheory :=
  { unsealedMissingFreshOriginState with sealedRules := [5], holes := 0 }

def freshOriginState : PartialTheory where
  committedFacts := [freshOriginOccurrence, freshUseOccurrence]
  binders := [(5, 101)]
  sealedRules := [5]
  holes := 0
  openObligations := []

theorem unsealed_missing_fresh_origin_is_not_stable :
    verifyStableErrorCert unsealedMissingFreshOriginState
      (.missingFreshOrigin freshUseOccurrence 101) = false := by
  decide

theorem sealed_missing_fresh_origin_is_stable :
    verifyStableErrorCert sealedMissingFreshOriginState
      (.missingFreshOrigin freshUseOccurrence 101) = true := by
  decide

theorem sealed_missing_fresh_origin_has_no_static_completion :
    ¬ StaticViable sealedMissingFreshOriginState := by
  apply rejection_sound
  exact ⟨.missingFreshOrigin freshUseOccurrence 101,
    sealed_missing_fresh_origin_is_stable⟩

theorem executable_finish_accepts_explicit_fresh_origin :
    readyToFinishB freshOriginState = true := by
  decide

theorem ready_witness_cannot_be_rejected :
    ¬ Rejects freshOriginState := by
  exact ready_state_is_not_rejected
    (readyToFinishB_sound executable_finish_accepts_explicit_fresh_origin)

def constructibilityUseOccurrence : FactOccurrence where
  rule := 7
  position := .action
  fact := {
    signature := {
      name := 30
      arity := 1
      persistent := false
      kind := .ordinary
    }
    arguments := [.var 200 .msg]
  }

def constructibilityProviderOccurrence : FactOccurrence where
  rule := 7
  position := .premise
  fact := {
    signature := {
      name := 31
      arity := 1
      persistent := false
      kind := .input
    }
    arguments := [.var 200 .msg]
  }

def unsealedUnconstructibleState : PartialTheory where
  committedFacts := [constructibilityUseOccurrence]
  binders := [(7, 200)]
  sealedRules := []
  holes := 1
  openObligations := []

def sealedUnconstructibleState : PartialTheory :=
  { unsealedUnconstructibleState with sealedRules := [7], holes := 0 }

def constructibleOutputState : PartialTheory where
  committedFacts := [constructibilityProviderOccurrence,
    constructibilityUseOccurrence]
  binders := [(7, 200)]
  sealedRules := [7]
  holes := 0
  openObligations := []

theorem unsealed_unconstructible_variable_is_not_stable :
    verifyStableErrorCert unsealedUnconstructibleState
      (.unconstructibleVariable constructibilityUseOccurrence 200) = false := by
  decide

theorem sealed_unconstructible_variable_is_stable :
    verifyStableErrorCert sealedUnconstructibleState
      (.unconstructibleVariable constructibilityUseOccurrence 200) = true := by
  decide

theorem sealed_unconstructible_state_has_no_static_completion :
    ¬ StaticViable sealedUnconstructibleState := by
  apply rejection_sound
  exact ⟨.unconstructibleVariable constructibilityUseOccurrence 200,
    sealed_unconstructible_variable_is_stable⟩

theorem explicit_premise_makes_output_constructible :
    staticGoodB constructibleOutputState.materialize = true := by
  decide

def malformedFreshOccurrence : FactOccurrence where
  rule := 8
  position := .premise
  fact := {
    signature := {
      name := 40
      arity := 1
      persistent := false
      kind := .fresh
    }
    arguments := [.publicConst 1]
  }

def malformedFreshState : PartialTheory where
  committedFacts := [malformedFreshOccurrence]
  binders := []
  sealedRules := [8]
  holes := 0
  openObligations := []

theorem malformed_special_fact_shape_is_stable :
    verifyStableErrorCert malformedFreshState
      (.illegalSpecialShape malformedFreshOccurrence) = true := by
  decide

theorem malformed_special_fact_has_no_static_completion :
    ¬ StaticViable malformedFreshState := by
  apply rejection_sound
  exact ⟨.illegalSpecialShape malformedFreshOccurrence,
    malformed_special_fact_shape_is_stable⟩

end SylphTRFormal

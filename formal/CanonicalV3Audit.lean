import SylphTRFormal.CanonicalTraceV3

/- The audit covers the concrete constructor-MSR trace theorems, including
the direction needed to transfer universal target safety to the source.
It does not certify correspondence with the official Tamarin semantics. -/
open SylphTRFormal.CanonicalTraceV3

#print axioms checkB_sound
#print axioms verification_commutes
#print axioms guard_commutes
#print axioms mapFact_comp
#print axioms mapGuard_comp
#print axioms fact_substitution_commutes
#print axioms guard_substitution_commutes
#print axioms adversary_derivation_preserved
#print axioms initial_state_corresponds
#print axioms fresh_assignment_preserved
#print axioms rule_step_simulation
#print axioms step_persistent_monotone
#print axioms step_knowledge_monotone
#print axioms step_used_names_monotone
#print axioms step_fresh_names_nodup
#print axioms step_names_not_public
#print axioms linear_resource_balance
#print axioms step_persistent_origin
#print axioms step_linear_origin
#print axioms finite_trace_simulation
#print axioms run_fresh_names_nodup
#print axioms run_names_not_public
#print axioms initial_run_fresh_invariants
#print axioms run_persistent_origin
#print axioms run_linear_origin
#print axioms initial_run_fact_origins
#print axioms run_persistent_monotone
#print axioms trace_transition_count_preserved
#print axioms trace_event_batch_lengths_preserved
#print axioms checked_finite_trace_simulation
#print axioms target_safety_transfers
#print axioms nonempty_execution_preserved
#print axioms encoded_arguments_injective
#print axioms encoded_fact_injective
#print axioms eventAt_encode
#print axioms eventAt_corresponds
#print axioms event_argument_at
#print axioms authentication_reflects
#print axioms target_authentication_transfers
#print axioms unique_commit_reflects
#print axioms injective_authentication_reflects
#print axioms target_injective_authentication_transfers
#print axioms target_secrecy_transfers
#print axioms registrationCheckB_sound
#print axioms assigned_fresh_binder
#print axioms step_registered_pair
#print axioms run_registered_pair
#print axioms checked_initial_registered_pair

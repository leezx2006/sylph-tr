import SylphTRFormal.RegistrationPolicyV4
import SylphTRFormal.SharedRegistrationV4
import SylphTRFormal.PropertySemanticsV4
import SylphTRFormal.RuleSchedulingV4

/- Every theorem declared by the V4 modules is audited here. Frozen V1--V3
artifacts and the Paper-B manifest are not replaced by this audit. -/
#print axioms SylphTRFormal.MessageTheoryV4.decode_encode
#print axioms SylphTRFormal.MessageTheoryV4.encode_decode
#print axioms SylphTRFormal.MessageTheoryV4.encode_injective
#print axioms SylphTRFormal.MessageTheoryV4.encode_surjective
#print axioms SylphTRFormal.MessageTheoryV4.substitution_commutes
#print axioms SylphTRFormal.MessageTheoryV4.reduce_verify_commutes
#print axioms SylphTRFormal.MessageTheoryV4.reduce_first_commutes
#print axioms SylphTRFormal.MessageTheoryV4.reduce_second_commutes
#print axioms SylphTRFormal.MessageTheoryV4.normalization_commutes
#print axioms SylphTRFormal.MessageTheoryV4.equations_correspond
#print axioms SylphTRFormal.MessageTheoryV4.signing_equation
#print axioms SylphTRFormal.MessageTheoryV4.reduce_first_equation
#print axioms SylphTRFormal.MessageTheoryV4.reduce_second_equation
#print axioms SylphTRFormal.MessageTheoryV4.reduce_verify_equation
#print axioms SylphTRFormal.MessageTheoryV4.normalization_equation
#print axioms SylphTRFormal.MessageTheoryV4.equation_preserves_normalization
#print axioms SylphTRFormal.MessageTheoryV4.equal_modulo_iff_equation
#print axioms SylphTRFormal.MessageTheoryV4.normalization_idempotent
#print axioms SylphTRFormal.MessageTheoryV4.encode_equation
#print axioms SylphTRFormal.MessageTheoryV4.decode_equation
#print axioms SylphTRFormal.MessageTheoryV4.equational_theories_correspond
#print axioms SylphTRFormal.MessageTheoryV4.target_equal_modulo_iff_equation
#print axioms SylphTRFormal.MessageTheoryV4.variables_commute
#print axioms SylphTRFormal.MessageTheoryV4.mac_equality_iff
#print axioms SylphTRFormal.MessageTheoryV4.mac_not_signature
#print axioms SylphTRFormal.AdversaryV4.encode_hom
#print axioms SylphTRFormal.AdversaryV4.inverse_hom
#print axioms SylphTRFormal.AdversaryV4.decode_hom
#print axioms SylphTRFormal.AdversaryV4.disclosed_key_enables_signing
#print axioms SylphTRFormal.AdversaryV4.disclosed_key_enables_mac
#print axioms SylphTRFormal.AdversaryV4.map_deduction
#print axioms SylphTRFormal.AdversaryV4.map_decode_encode
#print axioms SylphTRFormal.AdversaryV4.deduction_corresponds
#print axioms SylphTRFormal.CanonicalTraceV4.fact_instantiation_commutes
#print axioms SylphTRFormal.CanonicalTraceV4.map_assignment
#print axioms SylphTRFormal.CanonicalTraceV4.map_step
#print axioms SylphTRFormal.CanonicalTraceV4.persistent_step_preserves
#print axioms SylphTRFormal.CanonicalTraceV4.persistent_run_preserves
#print axioms SylphTRFormal.CanonicalTraceV4.persistent_read_remains
#print axioms SylphTRFormal.CanonicalTraceV4.map_run
#print axioms SylphTRFormal.CanonicalTraceV4.fact_roundtrip
#print axioms SylphTRFormal.CanonicalTraceV4.rule_roundtrip
#print axioms SylphTRFormal.CanonicalTraceV4.state_roundtrip
#print axioms SylphTRFormal.CanonicalTraceV4.trace_roundtrip
#print axioms SylphTRFormal.CanonicalTraceV4.target_fact_roundtrip
#print axioms SylphTRFormal.CanonicalTraceV4.target_state_roundtrip
#print axioms SylphTRFormal.CanonicalTraceV4.target_trace_roundtrip
#print axioms SylphTRFormal.CanonicalTraceV4.step_corresponds
#print axioms SylphTRFormal.CanonicalTraceV4.finite_trace_corresponds
#print axioms SylphTRFormal.CanonicalTraceV4.target_run_reflects
#print axioms SylphTRFormal.CanonicalTraceV4.checkB_sound
#print axioms SylphTRFormal.CanonicalTraceV4.checked_finite_trace_corresponds
#print axioms SylphTRFormal.CanonicalTraceV4.reachable_trace_equivalence
#print axioms SylphTRFormal.CanonicalTraceV4.trace_batch_lengths_preserved
#print axioms SylphTRFormal.RuleSchedulingV4.step_inventory_ext
#print axioms SylphTRFormal.RuleSchedulingV4.run_inventory_ext
#print axioms SylphTRFormal.RuleSchedulingV4.permutation_preserves_runs
#print axioms SylphTRFormal.PropertySemanticsV4.fact_encode_injective
#print axioms SylphTRFormal.PropertySemanticsV4.occurs_corresponds
#print axioms SylphTRFormal.PropertySemanticsV4.authentication_corresponds
#print axioms SylphTRFormal.PropertySemanticsV4.unique_commit_corresponds
#print axioms SylphTRFormal.PropertySemanticsV4.universal_property_transfer
#print axioms SylphTRFormal.PropertySemanticsV4.existential_property_transfer
#print axioms SylphTRFormal.RegistrationPolicyV4.different_registrations_map
#print axioms SylphTRFormal.RegistrationPolicyV4.unique_registrations_map
#print axioms SylphTRFormal.RegistrationPolicyV4.restricted_reachable_trace_equivalence
#print axioms SylphTRFormal.SharedRegistrationV4.checkB_sound
#print axioms SylphTRFormal.SharedRegistrationV4.assigned_name
#print axioms SylphTRFormal.SharedRegistrationV4.instantiate_key
#print axioms SylphTRFormal.SharedRegistrationV4.step_origin
#print axioms SylphTRFormal.SharedRegistrationV4.run_origin
#print axioms SylphTRFormal.SharedRegistrationV4.checked_initial_origin

open SylphTRFormal
open MessageTheoryV4 AdversaryV4

-- Verification equations apply inside a signature message, not only in guards.
example : normalize (.sign (.verify (.sign (.publicName 7) (.freshName 8))
    (.publicName 7) (.pk (.freshName 8))) (.freshName 9)) =
    .sign .truth (.freshName 9) := by decide

-- A wrong verification key cannot reduce this verification to true.
example : normalize (.verify (.sign (.publicName 7) (.freshName 8))
    (.publicName 7) (.pk (.freshName 9))) ≠ .truth := by decide

example : MessageTheoryV4.Term.publicName 8 ≠ .freshName 8 := by decide
example : DY sourceAlgebra [] (.publicName 1000000) := .publicName _

-- Stuck projections are valid attacker messages, not silently removed.
example : normalize (.first (.pk (.publicName 7))) = .first (.pk (.publicName 7)) := by decide
example : DY sourceAlgebra [] (.first (.pk (.publicName 7))) := .first (.pk (.publicName 7))
example (a b : MessageTheoryV4.Term) : EqualModulo (.first (.pair a b)) a := rfl

-- Arbitrary target constructors have a source preimage, with three verify args.
example (s m k : TargetTerm) :
    encode (decode (.app3 .verify s m k)) = .app3 .verify s m k := encode_decode _

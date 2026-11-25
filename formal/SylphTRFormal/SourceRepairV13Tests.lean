import SylphTRFormal.SourceRepairV13

namespace SylphTRFormal.SourceRepairV13Tests
open SourceStatefulV6 SourceRepairV13 MessageTheoryV4

def p : Program := {
  base := {ruleId := 1, actor := 1, keys := [], publicValues := [], operations := [], equality := ⟨1, 2, false, .ordinary⟩, completion := ⟨2, 0, false, .ordinary⟩, completionFields := []}
  states := [], operations := [], completion := false}

def s : Effect := {core := {
  locals := [(1, .publicName 10), (2, .freshName 20),
             (4, .pair (.publicName 10) (.freshName 20)), (5, .publicName 99)],
  verified := [3, 7]}}

def val (_ : Nat) : MessageTheoryV4.Term := .truth

theorem ordered_contract_check : buildCheck (.core (.build 3 [1,2])) 3 [1,2] = true := by decide
theorem swapped_contract_rejected : buildCheck (.core (.build 3 [2,1])) 3 [1,2] = false := by decide
theorem omitted_field_rejected : buildCheck (.core (.build 3 [1])) 3 [1,2] = false := by decide
theorem missing_binding_fails : evalOp p val (.core (.build 3 [1,99])) s = none := by decide
theorem successful_composition : evalOps p val [.core (.build 3 [1,2]), .core (.compare 3 4)] s =
    some (SourceComparisonV6.restored p (rebuilt s 3 (.pair (.publicName 10) (.freshName 20)))
      (.pair (.publicName 10) (.freshName 20)) (.pair (.publicName 10) (.freshName 20))) := by
  exact build_then_compare p val s 3 4 [1,2] [.publicName 10,.freshName 20]
    (.pair (.publicName 10) (.freshName 20)) (.pair (.publicName 10) (.freshName 20))
    (by decide) (by decide) (by decide) (by decide)

theorem wrong_current_value_blocks :
    ¬ (∀ pair ∈ (SourceComparisonV6.restored p (rebuilt s 3 (.pair (.publicName 10) (.freshName 20)))
      (.pair (.publicName 10) (.freshName 20)) (.publicName 99)).core.guards,
      EqualModulo pair.1 pair.2) := by
  exact failed_comparison_blocks p s 3 _ _ (by decide)

theorem overwrite_clears_old_evidence : 3 ∉ (rebuilt s 3 .truth).core.verified :=
  rebuilt_invalidates_old_verification s 3 .truth
theorem unrelated_evidence_retained : 7 ∈ (rebuilt s 3 .truth).core.verified := by decide

end SylphTRFormal.SourceRepairV13Tests

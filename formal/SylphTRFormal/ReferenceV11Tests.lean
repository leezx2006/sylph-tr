import SylphTRFormal.SigningReferenceV11
import SylphTRFormal.FullTheoryV10Tests

namespace SylphTRFormal.ReferenceV11Tests
open FormulaSyntaxV10 MessageTheoryV4

def negAtom : Syntax := .neg (.lift 4 (.atom (.boolean true)))
theorem old_double_negation_admitted : validB (.neg negAtom) = true := by decide +kernel
theorem double_negation_bridge_rejected : ReferenceSyntaxV11.extraFormulaB (.neg negAtom) = false := by decide +kernel
theorem parenthesized_double_negation : ReferenceSyntaxV11.extraFormulaB
    (.neg (.lift 4 (.parens (.lift 0 (.lift 1 (.lift 2 (.lift 3 negAtom))))))) = true := by decide +kernel
theorem diff_rejected : ReferenceSyntaxV11.variableB "diff" = false := by decide +kernel
theorem persistent_fresh_rejected : ReferenceSyntaxV11.factHeaderB true "Fr" 1 = false := by decide +kernel
theorem special_case_rejected : ReferenceSyntaxV11.factHeaderB false "IN" 1 = false := by decide +kernel
theorem input_admitted : ReferenceSyntaxV11.factHeaderB false "In" 1 = true := by decide +kernel
theorem old_contextual_head_admitted : validB (.atom (.messageEqual (.name "notable") (.name "x"))) = true := by decide +kernel
theorem contextual_head_rejected : ReferenceSyntaxV11.extraFormulaB (.atom (.messageEqual (.name "notable") (.name "x"))) = false := by decide +kernel
theorem contextual_right_admitted : ReferenceSyntaxV11.extraFormulaB (.atom (.messageEqual (.name "x") (.name "notable"))) = true := by decide +kernel
theorem contextual_argument_admitted : ReferenceSyntaxV11.extraFormulaB (.atom (.action "Eq" [.name "notable", .name "x"] "i")) = true := by decide +kernel
theorem boolean_fact_head_rejected : ReferenceSyntaxV11.extraFormulaB (.atom (.action "T" [.name "x"] "i")) = false := by decide +kernel
theorem tuple_right_associates : ReferenceSyntaxV11.term (.triple (.atom "a") (.atom "b") (.atom "c")) =
    .binary "pair" (.publicName "a") (.binary "pair" (.publicName "b") (.publicName "c")) := rfl
theorem mac_excluded : ¬ SigningReferenceV11.SigningOnly (.app2 .mac (.publicConst 0) (.freshConst 1)) := by simp [SigningReferenceV11.SigningOnly]
theorem signature_reduces : SigningReferenceV11.Equation
    (.app3 .verify (.app2 .sign (.publicConst 0) (.freshConst 1)) (.publicConst 0) (.app1 .pk (.freshConst 1))) .trueConst := .signing _ _
theorem wrong_key_rejected : ¬ SigningReferenceV11.Equation
    (.app3 .verify (.app2 .sign (.publicConst 0) (.freshConst 1)) (.publicConst 0) (.app1 .pk (.freshConst 2))) .trueConst := by
  rw [SigningReferenceV11.equality_iff (by simp [SigningReferenceV11.SigningOnly]) (by trivial)]
  simp [TargetEqualModulo, normalizeTarget, reduceVerifyTarget]
theorem wrong_message_rejected : ¬ SigningReferenceV11.Equation
    (.app3 .verify (.app2 .sign (.publicConst 0) (.freshConst 1)) (.publicConst 2) (.app1 .pk (.freshConst 1))) .trueConst := by
  rw [SigningReferenceV11.equality_iff (by simp [SigningReferenceV11.SigningOnly]) (by trivial)]
  simp [TargetEqualModulo, normalizeTarget, reduceVerifyTarget]
theorem sort_identity_preserved : encode (.var 0 .fresh) ≠ encode (.var 0 .msg) := by decide +kernel
theorem mismatched_substitution_rejected : substituteTarget (fun _ => .publicConst 1) (encode (.var 0 .msg)) ≠
    encode (substitute (fun _ => .publicName 2) (.var 0 .msg)) := by decide +kernel
end SylphTRFormal.ReferenceV11Tests

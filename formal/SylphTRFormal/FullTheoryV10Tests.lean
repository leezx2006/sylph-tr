import SylphTRFormal.FullTheoryV10
import SylphTRFormal.RuleExecutionV10

namespace SylphTRFormal.FullTheoryV10Tests
open FullTheoryV10 FormulaSyntaxV10

def atLevel0 (a : Atom) : Syntax := .lift 0 (.lift 1 (.lift 2 (.lift 3 (.lift 4 (.atom a)))))
def truth : Syntax := atLevel0 (.boolean true)
def theory : FullTheoryV10.Theory := ⟨"A", [.lemma "L" .implicitAll truth]⟩
def pieces : List SurfaceSyntaxV8.Piece :=
  [{whitespace:="", token:="theory"}, {whitespace:=" ",token:="A"},
   {whitespace:=" ",token:="begin"}, {whitespace:=" ",token:="builtins"},
   {whitespace:="",token:=":"}, {whitespace:=" ",token:="signing"},
   {whitespace:=" ",token:="lemma"}, {whitespace:=" ",token:="L"},
   {whitespace:="",token:=":"}, {whitespace:=" ",token:="\""},
   {whitespace:="",token:="T"}, {whitespace:="",token:="\""},
   {whitespace:=" ",token:="end"}]
def raw := "theory A begin builtins: signing lemma L: \"T\" end"

theorem whole_checked : certificateB raw pieces "" theory = true := by decide +kernel
theorem whole_parses : RawTheoryParses raw theory := checked_theory whole_checked
theorem tail_rejected : certificateB (raw ++ " lemma Extra: \"F\"") pieces "" theory = false := by decide +kernel
theorem comment_rejected : certificateB (raw ++ " // discarded?") pieces "" theory = false := by decide +kernel
theorem duplicate_rejected : theoryB ⟨"A", [.lemma "L" .implicitAll truth, .lemma "L" .implicitAll truth]⟩ = false := by decide +kernel
theorem wrong_binding_rejected : formulaB ⟨[], []⟩ (fun _ => none) (fun _ => none)
    (.quant true [⟨true,"i"⟩] (atLevel0 (.before "i" "j")))
    (.boolean true) = false := by decide +kernel
theorem unsupported_priority_rejected : validB (.imp truth truth) = false := by decide +kernel

-- Only formulas whose event semantics are batch-invariant may transfer through
-- permutation; no claim about arbitrary order-sensitive properties is made.
theorem no_rules_cover_self : RuleExecutionV10.coveredB
    ([] : List (CanonicalTraceV4.Rule MessageTheoryV4.TargetTerm)) [] = true := by decide +kernel

end SylphTRFormal.FullTheoryV10Tests

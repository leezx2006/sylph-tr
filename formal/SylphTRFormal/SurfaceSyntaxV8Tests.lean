import SylphTRFormal.SurfaceSyntaxV8
namespace SylphTRFormal.SurfaceSyntaxV8Tests
open SurfaceSyntaxV8

def message : Term := .triple (.atom "Alice") (.atom "Bob") (.variable .message "challenge")
def pieces : List Piece := [⟨"", "<"⟩, ⟨"", "'Alice'"⟩, ⟨"", ","⟩, ⟨" ", "'Bob'"⟩,
  ⟨"", ","⟩, ⟨" ", "challenge"⟩, ⟨"", ">"⟩]
def raw : String := "<'Alice', 'Bob', challenge>"
theorem actual_raw_term : termCertificateB raw pieces "" message = true := by decide
theorem all_valuations (variables : VarSort → String → MessageTheoryV4.Term) (atoms : String → Nat) :
    ∃ tokens, Lexes raw.toList tokens ∧ TermParses tokens message ∧
      Meaning variables atoms tokens (.pair (.publicName (atoms "Alice"))
        (.pair (.publicName (atoms "Bob")) (variables .message "challenge"))) :=
  checked_term_meaning actual_raw_term
theorem reordered_rejected : termCertificateB raw pieces ""
    (.triple (.atom "Bob") (.atom "Alice") (.variable .message "challenge")) = false := by decide
theorem trailing_rejected : termCertificateB (raw ++ " rule Evil: [] --[]-> []") pieces "" message = false := by decide
theorem comment_not_erased : termCertificateB ("/*x*/" ++ raw) pieces "" message = false := by decide
theorem keyword_boundary : lexicalB "ruleR" [⟨"", "rule"⟩, ⟨"", "R"⟩] "" ["rule", "R"] = false := by decide
theorem identifier_boundary : lexicalB "challengeX" [⟨"", "challenge"⟩, ⟨"", "X"⟩] "" ["challenge", "X"] = false := by decide
theorem let_boundary : lexicalB "letx" [⟨"", "let"⟩, ⟨"", "x"⟩] "" ["let", "x"] = false := by decide
def rule : Rule := ⟨"R", [], [⟨"State", false, [.variable .message "x"]⟩], [], []⟩
def rulePieces : List Piece := [⟨"", "rule"⟩, ⟨" ", "R"⟩, ⟨"", ":"⟩,
  ⟨" ", "["⟩, ⟨"", "State"⟩, ⟨"", "("⟩, ⟨"", "x"⟩, ⟨"", ")"⟩, ⟨"", "]"⟩,
  ⟨" ", "--["⟩, ⟨"", "]->"⟩, ⟨" ", "["⟩, ⟨"", "]"⟩]
theorem rule_checked : ruleCertificateB "rule R: [State(x)] --[]-> []" rulePieces "" rule = true := by decide
theorem persistent_rejected : ruleCertificateB "rule R: [State(x)] --[]-> []" rulePieces ""
    {rule with premises := [⟨"State", true, [.variable .message "x"]⟩]} = false := by decide
theorem multiplicity_rejected : ruleCertificateB "rule R: [State(x)] --[]-> []" rulePieces ""
    {rule with premises := rule.premises ++ rule.premises} = false := by decide
theorem delimiter_rejected : ruleCertificateB "rule R: [State(x)] -- [] -> []" rulePieces "" rule = false := by decide
end SylphTRFormal.SurfaceSyntaxV8Tests

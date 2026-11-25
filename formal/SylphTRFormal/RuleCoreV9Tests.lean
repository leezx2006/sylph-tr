import SylphTRFormal.RuleCoreV9
namespace SylphTRFormal.RuleCoreV9Tests
open RuleCoreV9

def variables : List Variable := [⟨.message, "challenge", 0⟩, ⟨.message, "key", 1⟩]
def atoms : Atoms := fun name => if name = "Alice" then some 10 else none
def bindings : List SurfaceSyntaxV8.Binding :=
  [⟨"message", .pair (.atom "Alice") (.variable .message "challenge")⟩,
   ⟨"signature", .sign (.variable .message "message") (.variable .message "key")⟩]
def final := (compileBindings (baseEnv variables) atoms bindings).getD (fun _ _ => none)
def result : MessageTheoryV4.Term := .sign (.pair (.publicName 10) (.var 0 .msg)) (.var 1 .msg)

theorem bindings_checked : compileBindings (baseEnv variables) atoms bindings = some final := by rfl
theorem result_checked : compileTerm final atoms (.variable .message "signature") = some result := by rfl
theorem all_valuations (ρ : Nat → MessageTheoryV4.Term) :
    ∃ runtime, LetEval atoms (instantiateEnv ρ (baseEnv variables)) bindings runtime ∧
      Eval runtime atoms (.variable .message "signature")
        (.sign (.pair (.publicName 10) (ρ 0)) (ρ 1)) :=
  checked_let_term bindings_checked result_checked

theorem forward_reference_rejected : compileBindings (baseEnv variables) atoms bindings.reverse = none := by rfl
theorem same_spelling_wrong_sort : compileTerm (baseEnv variables) atoms (.variable .fresh "challenge") = none := by rfl
theorem identities_not_aliased : variablesB [⟨.message, "x", 0⟩, ⟨.message, "y", 0⟩] = false := by decide
theorem sorts_not_collapsed : variablesB [⟨.message, "x", 0⟩, ⟨.fresh, "x", 0⟩] = false := by decide
theorem fresh_is_not_message : compileTerm (baseEnv [⟨.fresh, "x", 0⟩]) atoms (.variable .message "x") = none := by rfl
theorem public_atom_is_not_variable : compileTerm (baseEnv []) atoms (.atom "Alice") = some (.publicName 10) := by rfl
theorem public_variable_not_assumed : compileTerm (baseEnv []) atoms (.variable .publicName "Alice") = none := by rfl

def signatures : Signatures := fun name =>
  if name = "State" then some ⟨1, 1, false, .ordinary⟩ else
  if name = "Eq" then some ⟨2, 2, false, .ordinary⟩ else none
def rule : SurfaceSyntaxV8.Rule := ⟨"R", [], [⟨"State", false, [.variable .message "challenge"]⟩], [], []⟩
def fact : CoreFact := ⟨⟨1, 1, false, .ordinary⟩, [.var 0 .msg]⟩
def image : Image := ⟨[fact], [], []⟩
def core : Core := {(emptyCore 0) with linearPremises := [fact]}
theorem fixture_checked : checkB variables atoms signatures rule image core = true := by decide
theorem persistence_rejected : checkB variables atoms signatures
    {rule with premises := [⟨"State", true, [.variable .message "challenge"]⟩]} image core = false := by decide
theorem multiplicity_rejected : checkB variables atoms signatures rule image
    {core with linearPremises := [fact, fact]} = false := by decide
theorem classification_rejected : checkB variables atoms signatures rule image
    {core with linearPremises := [], persistentPremises := [fact]} = false := by decide
theorem network_position_rejected : addFact ⟨2, 2, false, .ordinary⟩ .action core
    ⟨⟨3, 1, false, .input⟩, [.var 0 .msg]⟩ = none := by rfl
theorem fresh_source_rejected : addFact ⟨2, 2, false, .ordinary⟩ .premise core
    ⟨⟨3, 1, false, .fresh⟩, [.publicName 0]⟩ = none := by rfl

end SylphTRFormal.RuleCoreV9Tests

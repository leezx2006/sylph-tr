import SylphTRFormal.ReferenceExecutionV12

namespace SylphTRFormal.ReferenceIntruderV12Tests
open ReferenceIntruderV12

theorem nested_projection : Derives [.pair (.pair (.publicName 0) (.freshName 1)) (.publicName 2)] (.freshName 1) :=
  project_right (a := .publicName 0) (project_left (b := .publicName 2) (.known (by decide)))
theorem honest_signature_retransmission : Derives [.sign (.publicName 0) (.freshName 1)] (.sign (.publicName 0) (.freshName 1)) := .known (by decide)
theorem public_key_construction : Derives [.freshName 1] (.pk (.freshName 1)) := .pk (.known (by decide))
theorem verify_success : Equation (.verify (.sign (.publicName 0) (.freshName 1)) (.publicName 0) (.pk (.freshName 1))) .truth := .signing _ _
theorem wrong_key_rejected : ¬ Equation (.verify (.sign (.publicName 0) (.freshName 1)) (.publicName 0) (.pk (.freshName 2))) .truth := by
  intro h; have bad := (equation_iff _ _).mp h; contradiction
theorem wrong_message_rejected : ¬ Equation (.verify (.sign (.publicName 0) (.freshName 1)) (.publicName 2) (.pk (.freshName 1))) .truth := by
  intro h; have bad := (equation_iff _ _).mp h; contradiction
theorem constructor_equation : Equation (.pair (.first (.pair (.freshName 0) (.publicName 1))) .truth) (.pair (.freshName 0) .truth) := .pair (.firstPair _ _) (.refl _)
theorem valid_fresh : SortedSubstitutionV12.legalB (fun _ => .freshName 0) (.var 0 .fresh) = true := rfl
theorem invalid_fresh : SortedSubstitutionV12.legalB (fun _ => .publicName 0) (.var 0 .fresh) = false := rfl
theorem invalid_public : SortedSubstitutionV12.legalB (fun _ => .freshName 0) (.var 0 .pub) = false := rfl
theorem ground_reject : reify (.var 0 .msg) = none := rfl
theorem mac_reject : reify (.mac (.publicName 0) (.publicName 1)) = none := rfl
theorem atom_collision : SortedSubstitutionV12.atomsB [("Alice",0),("Bob",0)] = false := by decide
theorem rule_scope_separated : (0,0) ≠ (1,0) := SortedSubstitutionV12.different_rule_scopes (by decide)
theorem substituted_variable_scope : SortedSubstitutionV12.templateB [{name:="x",binder:=0,sort:=.message}] (.var 1 .msg) = false := rfl

open CanonicalTraceV4 MessageTheoryV4 in
def stateFact : Fact Term := ⟨⟨0,1,false,.ordinary⟩,[.publicName 0]⟩
def emptyRule : CanonicalTraceV4.Rule MessageTheoryV4.Term :=
  ⟨0,[],[],[],[],[],[],[],[],[]⟩
def consumeRule := {emptyRule with linearPremises := [stateFact]}
def persistentRule := {emptyRule with persistentPremises := [stateFact]}
def initial : CanonicalTraceV4.State MessageTheoryV4.Term := ⟨[stateFact],[],[],[]⟩
def rho (_ : Nat) : Message := .publicName 0

theorem consume_once : ReferenceExecutionV12.readyB consumeRule rho initial [] [] = true := by decide
theorem consume_twice_rejected : ReferenceExecutionV12.readyB consumeRule rho (ReferenceExecutionV12.result consumeRule rho initial [] []) [] [] = false := by decide
theorem multiplicity_rejected : ReferenceExecutionV12.readyB {consumeRule with linearPremises := [stateFact,stateFact]} rho initial [] [] = false := by decide
theorem persistent_reuse : ReferenceExecutionV12.readyB persistentRule rho ⟨[],[stateFact],[],[]⟩ [] [] = true := by decide
theorem persistent_cannot_replace_linear : ReferenceExecutionV12.readyB consumeRule rho ⟨[],[stateFact],[],[]⟩ [] [] = false := by decide
theorem unknown_input_rejected : ReferenceExecutionV12.readyB {emptyRule with inputs := [.freshName 3]} rho ⟨[],[],[],[]⟩ [] [] = false := by decide
theorem mac_knowledge_rejected : ReferenceExecutionV12.readyB emptyRule rho ⟨[],[],[.mac .truth .truth],[]⟩ [] [] = false := by decide
theorem fresh_reuse_rejected : ReferenceExecutionV12.readyB {emptyRule with freshBinders := [0]} (fun _ => .freshName 1) ⟨[],[],[],[1]⟩ [] [1] = false := by decide
theorem fresh_allocation : ReferenceExecutionV12.Step [] (CanonicalTraceV4.initialState _) [] ⟨[],[],[.freshName 7],[7]⟩ := .attackerFresh _ 7 (by simp [CanonicalTraceV4.initialState])
theorem actual_step_witness : ReferenceExecutionV12.Step [consumeRule] initial [] ⟨[],[],[],[]⟩ :=
  ReferenceExecutionV12.checked_step (by decide) consume_once
end SylphTRFormal.ReferenceIntruderV12Tests

import SylphTRFormal.FormulaSemanticsV6

/-! Closed existential formula witnesses. Unsupported quantifiers in a finite
leaf return none, including below negation; they are never treated as false
and negated into an accepted proof. -/
namespace SylphTRFormal.ExistentialFormulaV6
open FormulaSemanticsV6 CanonicalTraceV4 MessageTheoryV4 AdversaryV4

def finiteEval (trace : List (List (Fact MessageTheoryV4.Term)))
    (values : Nat → MessageTheoryV4.Term) (times : Nat → Nat) : Formula → Option Bool
  | .boolean value => some value
  | .action signature arguments time =>
      some (decide (⟨signature, arguments.map (fun expression =>
        normalize (evalExpr sourceAlgebra values expression))⟩ ∈ (trace[times time]?).getD []))
  | .messageEqual left right => some (decide (EqualModulo (evalExpr sourceAlgebra values left) (evalExpr sourceAlgebra values right)))
  | .timeEqual left right => some (decide (times left = times right))
  | .before left right => some (decide (times left < times right))
  | .neg body => (finiteEval trace values times body).map Bool.not
  | .conj left right => do return (← finiteEval trace values times left) && (← finiteEval trace values times right)
  | .disj left right => do return (← finiteEval trace values times left) || (← finiteEval trace values times right)
  | .imp left right => do return !(← finiteEval trace values times left) || (← finiteEval trace values times right)
  | .equiv left right => do return (← finiteEval trace values times left) == (← finiteEval trace values times right)
  | _ => none

theorem finite_reflects (computed : finiteEval trace values times formula = some result) :
    Interpret sourceAlgebra trace formula values times ↔ result = true := by
  induction formula generalizing result with
  | boolean value => cases value <;> cases result <;> simp_all [finiteEval, Interpret]
  | action signature arguments time =>
    let proposition := (⟨signature, arguments.map (fun expression => normalize (evalExpr sourceAlgebra values expression))⟩
      ∈ (trace[times time]?).getD [])
    change proposition ↔ result = true
    have observed : decide proposition = result := Option.some.inj computed
    cases result <;> by_cases actual : proposition <;> simp_all
  | messageEqual left right =>
    let proposition := EqualModulo (evalExpr sourceAlgebra values left) (evalExpr sourceAlgebra values right)
    change proposition ↔ result = true
    have observed : decide proposition = result := Option.some.inj computed
    cases result <;> by_cases actual : proposition <;> simp_all
  | timeEqual => cases result <;> simp_all [finiteEval, Interpret]
  | before => cases result <;> simp_all [finiteEval, Interpret]
  | neg body ih =>
    cases child : finiteEval trace values times body with
    | none => simp [finiteEval, child] at computed
    | some decision =>
      have reflected := ih child
      cases decision <;> cases result <;> simp_all [finiteEval, Interpret]
  | conj left right ih₁ ih₂ | disj left right ih₁ ih₂ | imp left right ih₁ ih₂ | equiv left right ih₁ ih₂ =>
    cases first : finiteEval trace values times left <;>
      cases second : finiteEval trace values times right <;>
      simp only [finiteEval, first, second, Bind.bind, Option.bind, Pure.pure, Option.some.injEq] at computed
    all_goals try contradiction
    all_goals
      have leftReflection := ih₁ first
      have rightReflection := ih₂ second
      rename_i a b
      cases a <;> cases b <;> cases result <;> simp_all [Interpret]
  | allMessage | existsMessage | allTime | existsTime => simp [finiteEval] at computed

inductive Witness where
  | leaf
  | message (value : MessageTheoryV4.Term) (rest : Witness)
  | time (value : Nat) (rest : Witness)
  deriving DecidableEq, Repr

def checkB (trace : List (List (Fact MessageTheoryV4.Term)))
    (values : Nat → MessageTheoryV4.Term) (times : Nat → Nat) : Formula → Witness → Bool
  | .existsMessage binder body, .message value rest =>
      decide (variables value = []) && checkB trace (bind values binder value) times body rest
  | .existsTime binder body, .time value rest =>
      decide (value < trace.length) && checkB trace values (bind times binder value) body rest
  | formula, .leaf => (finiteEval trace values times formula).getD false
  | _, _ => false

theorem checkB_sound (checked : checkB trace values times formula witness = true) :
    Interpret sourceAlgebra trace formula values times := by
  induction witness generalizing formula values times with
  | leaf =>
    cases computed : finiteEval trace values times formula with
    | none => simp [checkB, computed] at checked
    | some result =>
      have actual : result = true := by simpa [checkB, computed] using checked
      exact (finite_reflects computed).mpr actual
  | message value rest ih =>
    cases formula <;> simp only [checkB, Bool.and_eq_true, decide_eq_true_eq, Bool.false_eq_true] at checked
    all_goals try contradiction
    exact ⟨value, checked.1, ih checked.2⟩
  | time value rest ih =>
    cases formula <;> simp only [checkB, Bool.and_eq_true, decide_eq_true_eq, Bool.false_eq_true] at checked
    all_goals try contradiction
    exact ⟨value, checked.1, ih checked.2⟩

end SylphTRFormal.ExistentialFormulaV6

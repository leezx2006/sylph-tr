import SylphTRFormal.FormulaSemanticsV6

/-! The actual binary Eq restriction in the admitted formula fragment. The
schema checker inspects every rule and action, not a supplied list of guards.
It proves that guarded core runs satisfy this restriction. -/
namespace SylphTRFormal.EqualityRestrictionV6
open CanonicalTraceV4 MessageTheoryV4 AdversaryV4 FormulaSemanticsV6

def checkB [DecidableEq α] (equality : TamFactSig) (rules : List (Rule α)) : Bool :=
  decide (equality.arity = 2 ∧ equality.persistent = false ∧ equality.kind = .ordinary) &&
    rules.all (fun rule => rule.events.all (fun fact =>
      if fact.signature = equality then
        rule.equalities.any (fun pair => decide (fact.arguments = [pair.1, pair.2])) else true))

def Covered (equality : TamFactSig) (rules : List (Rule α)) : Prop :=
  ∀ rule ∈ rules, ∀ fact ∈ rule.events, fact.signature = equality →
    ∃ pair ∈ rule.equalities, fact.arguments = [pair.1, pair.2]

theorem checkB_sound [DecidableEq α] (checked : checkB equality (rules : List (Rule α)) = true) :
    Covered equality rules := by
  simp only [checkB, Bool.and_eq_true, List.all_eq_true, decide_eq_true_eq] at checked
  intro rule member fact present signature
  have selected := checked.2 rule member fact present
  simpa only [signature, if_true, List.any_eq_true, decide_eq_true_eq] using selected

def EventValid (a : Algebra α) (equality : TamFactSig) (fact : Fact α) : Prop :=
  fact.signature = equality → ∃ left right, fact.arguments = [left, right] ∧ a.equal left right

theorem step_valid (covered : Covered equality rules) (step : Step a rules before events after) :
    ∀ fact ∈ events, EventValid a equality fact := by
  cases step with
  | fire rule valuation before remainder names member linear persistent guards inputs ground assignment distinct unused =>
    intro fact present signature
    obtain ⟨template, selected, rfl⟩ := List.mem_map.mp present
    have header : template.signature = equality := signature
    obtain ⟨pair, guard, arguments⟩ := covered rule member template selected header
    exact ⟨a.instantiate valuation pair.1, a.instantiate valuation pair.2,
      by simp [instFact, mapFact, arguments], guards pair guard⟩
  | attackerFresh => simp

def TraceValid (a : Algebra α) (equality : TamFactSig) (trace : List (List (Fact α))) : Prop :=
  ∀ index fact, PropertySemanticsV4.Occurs fact index trace → EventValid a equality fact

theorem run_valid (covered : Covered equality rules) (run : Run a rules before trace after) :
    TraceValid a equality trace := by
  induction run with
  | nil state => intro index fact present; simp [PropertySemanticsV4.Occurs] at present
  | cons step _ ih =>
    intro index fact present
    cases index with
    | zero => exact step_valid covered step fact present
    | succ index => exact ih index fact present

def equalityFormula (equality : TamFactSig) : Formula :=
  .allMessage 0 (.allMessage 1 (.allTime 0
    (.imp (.action equality [.bound 0, .bound 1] 0) (.messageEqual (.bound 0) (.bound 1)))))

theorem formula_of_valid [Normalization a] (valid : TraceValid a equality trace) :
    Interpret a trace (equalityFormula equality) valuation times := by
  simp only [equalityFormula, Interpret, evalExpr, FormulaSemanticsV6.bind, List.map_cons, List.map_nil,
    Nat.zero_ne_one, Nat.one_ne_zero, if_true, if_false]
  intro left _ right _ index _ action
  obtain ⟨first, second, arguments, equal⟩ := valid index
    ⟨equality, [Normalization.canonical (a := a) left,Normalization.canonical (a := a) right]⟩ action rfl
  simp only [List.cons.injEq, and_true] at arguments
  rw [← arguments.1, ← arguments.2] at equal
  exact (Normalization.equal_canonical left right).mp equal

theorem all_runs_satisfy [DecidableEq α] [Normalization a] (checked : checkB equality (rules : List (Rule α)) = true)
    (run : Run a rules before trace after) :
    Interpret a trace (equalityFormula equality) valuation times :=
  formula_of_valid (run_valid (checkB_sound checked) run)

end SylphTRFormal.EqualityRestrictionV6

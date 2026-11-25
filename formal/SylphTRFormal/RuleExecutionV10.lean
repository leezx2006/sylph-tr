import SylphTRFormal.RuleCoreV9
import SylphTRFormal.FormulaSemanticsV6

/-! Component equivalence lifted to executions of the existing MSR core.
State multiplicity, fresh-name allocation and event batch indices are retained.
This is not an identification with official Tamarin steps. -/
namespace SylphTRFormal.RuleExecutionV10
open CanonicalTraceV4 WorldEquivalenceV6 AdversaryV4 RuleCoreV9

def Covered (left right : List (Rule α)) : Prop :=
  ∀ r ∈ left, ∃ t ∈ right, CoreEquivalent r t

def coveredB [DecidableEq α] (left right : List (Rule α)) : Bool :=
  left.all fun r => right.any fun t => decide (CoreEquivalent r t)

theorem checked_coverage [DecidableEq α] {left right : List (Rule α)} (checked : coveredB left right = true) : Covered left right := by
  simpa [coveredB, Covered, List.all_eq_true, List.any_eq_true] using checked

theorem step_simulates (covered : Covered left right) (same : Equivalent before alternate)
    (step : Step algebra left before events after) :
    ∃ batch next, Step algebra right alternate batch next ∧ events.Perm batch ∧ Equivalent after next := by
  cases step with
  | fire r valuation before remainder names member linear persistent guards inputs ground assignment distinct unused =>
    obtain ⟨t, present, related⟩ := covered r member
    rcases related with ⟨_, lp, pp, lc, pc, ev, fr, inp, out, eq⟩
    obtain ⟨newNames, assigned, namePerm⟩ := fresh_assignment_permute fr assignment
    refine ⟨_, _, .fire t valuation alternate remainder newNames present
      ((same.linear.symm.trans linear).trans ((lp.map (instFact algebra valuation)).append_right remainder))
      ?_ ?_ ?_ ground assigned (namePerm.nodup_iff.mp distinct) ?_, ev.map _, ?_⟩
    · intro fact selected
      exact same.persistent.mem_iff.mp (persistent fact (pp.mem_iff.mpr selected))
    · intro pair selected
      exact guards pair (eq.mem_iff.mpr selected)
    · intro term selected
      exact deduction_mono (fun _ mem => same.knowledge.mem_iff.mp mem) (inputs term (inp.mem_iff.mpr selected))
    · intro name selected used
      exact unused name (namePerm.mem_iff.mpr selected) (same.names.mem_iff.mpr used)
    · exact ⟨(lc.map _).append_right _, (pc.map _).append same.persistent,
        (out.map _).append same.knowledge, namePerm.append same.names⟩
  | attackerFresh before name unused =>
    refine ⟨[], _, .attackerFresh alternate name ?_, .refl _, ?_⟩
    · intro used; exact unused (same.names.mem_iff.mpr used)
    · exact ⟨same.linear, same.persistent, same.knowledge.cons _, same.names.cons _⟩

theorem run_simulates (covered : Covered left right) (same : Equivalent before alternate)
    (run : Run algebra left before trace after) :
    ∃ targetTrace next, Run algebra right alternate targetTrace next ∧
      BatchEquivalent trace targetTrace ∧ Equivalent after next := by
  induction run generalizing alternate with
  | nil state => exact ⟨[], alternate, .nil _, .nil, same⟩
  | cons step _ ih =>
    obtain ⟨batch, middle, fired, observations, world⟩ := step_simulates covered same step
    obtain ⟨rest, last, ran, traceEq, final⟩ := ih world
    exact ⟨batch :: rest, last, .cons fired ran, .cons observations traceEq, final⟩

theorem safety_transfer {property : List (List (Fact α)) → Prop} (covered : Covered left right)
    (safe : ∀ trace after, Run algebra right (initialState _) trace after → property trace)
    (respects : ∀ a b, BatchEquivalent a b → property b → property a)
    (run : Run algebra left (initialState _) trace after) : property trace := by
  obtain ⟨target, last, actual, observations, _⟩ := run_simulates covered (equivalent_refl _) run
  exact respects _ _ observations (safe _ _ actual)

/-- The existing trace formulas observe membership at a time index, not
the incidental serialization order within one atomic event batch. -/
theorem formula_batch_invariant [FormulaSemanticsV6.Normalization algebra]
    (same : BatchEquivalent left right) (formula : FormulaSemanticsV6.Formula) :
    FormulaSemanticsV6.Interpret algebra left formula values times ↔
    FormulaSemanticsV6.Interpret algebra right formula values times := by
  have lengths := FormulaSemanticsV6.batch_lengths same
  induction formula generalizing values times with
  | boolean => rfl
  | action => exact FormulaSemanticsV6.occurrence_batches same
  | messageEqual | timeEqual | before => rfl
  | neg body ih => simp only [FormulaSemanticsV6.Interpret, ih]
  | conj a b ia ib | disj a b ia ib | imp a b ia ib | equiv a b ia ib =>
    simp only [FormulaSemanticsV6.Interpret, ia, ib]
  | allMessage n b ih | existsMessage n b ih => simp only [FormulaSemanticsV6.Interpret, ih]
  | allTime n b ih | existsTime n b ih => simp only [FormulaSemanticsV6.Interpret, lengths, ih]

end SylphTRFormal.RuleExecutionV10

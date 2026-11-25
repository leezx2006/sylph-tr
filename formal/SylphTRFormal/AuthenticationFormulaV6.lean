import SylphTRFormal.FormulaSemanticsV6

/-! Connect complete ordered authentication arguments and distinct Commit times
to the actual canonical InjectiveAgreement formula shape. The caller must prove
both trace properties; no authentication conclusion is a hidden axiom. -/
namespace SylphTRFormal.AuthenticationFormulaV6
open CanonicalTraceV4 AdversaryV4 FormulaSemanticsV6 PropertySemanticsV4

def injectiveFormula (sender recipient : Nat) (commit running : TamFactSig) : Formula :=
  let fields := [Expr.publicName sender, .publicName recipient, .bound 0, .bound 1]
  .allMessage 0 (.allMessage 1 (.allTime 0
    (.imp (.action commit fields 0)
      (.existsTime 1 (.conj (.conj (.action running fields 1) (.before 1 0))
        (.neg (.existsTime 2 (.conj (.action commit fields 2) (.neg (.timeEqual 0 2))))))))))

theorem authentication_and_uniqueness [Normalization a]
    (authentication : Authentication false commit running trace)
    (unique : UniqueCommit commit trace) :
    Interpret a trace (injectiveFormula sender recipient commit running) valuation times := by
  simp only [injectiveFormula, Interpret, evalExpr, FormulaSemanticsV6.bind, List.map_cons, List.map_nil,
    Nat.zero_ne_one, Nat.one_ne_zero, if_true, if_false]
  intro challenge _ transcript _ index bound committed
  obtain ⟨witness, order, happened⟩ := authentication index _ committed
  have earlier : witness < index := by simpa using order
  refine ⟨witness, Nat.lt_trans earlier bound, ⟨happened, earlier⟩, ?_⟩
  rintro ⟨other, _, again, distinct⟩
  exact distinct (unique index other _ committed again)

end SylphTRFormal.AuthenticationFormulaV6

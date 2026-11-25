import SylphTRFormal.AuthenticationFormulaV6
import SylphTRFormal.GuardRestrictionV6

/-! Independent tests of the core connections. These finite traces test formula
meaning; they are not asserted to be protocol runs or Tamarin attack traces. -/
namespace SylphTRFormal.AuthenticationConnectionTests
open CanonicalTraceV4 MessageTheoryV4 AdversaryV4 PropertySemanticsV4
open FormulaSemanticsV6 AuthenticationFormulaV6 GuardRestrictionV6

def sig (name arity : Nat) : TamFactSig := ⟨name, arity, false, .ordinary⟩
def equality := sig 10 2
def guardRule : Rule MessageTheoryV4.Term :=
  {ruleId:=0, linearPremises:=[], persistentPremises:=[], linearConclusions:=[],
    persistentConclusions:=[], freshBinders:=[], inputs:=[], outputs:=[],
    events:=[⟨equality,[.var 0 .msg,.var 1 .msg]⟩],
    equalities:=[(.var 0 .msg,.var 1 .msg)]}

example : EqualityRestrictionV6.checkB equality [guardRule] = true := by decide
example : guardEventsB equality [guardRule] = true := by decide
example : Run sourceAlgebra [guardRule] before trace after ↔
    Run sourceAlgebra ([guardRule].map eraseGuards) before trace after ∧
      EqualityRestrictionV6.TraceValid sourceAlgebra equality trace :=
  run_equivalence (by decide) (by decide)

-- Each direction is necessary: a deleted Eq event makes the old one-way
-- checker vacuously pass; an extra Eq event makes guard coverage alone pass.
example : EqualityRestrictionV6.checkB equality [{guardRule with events:=[]}] = true := by decide
example : guardEventsB equality [{guardRule with events:=[]}] = false := by decide
example : EqualityRestrictionV6.checkB equality [{guardRule with equalities:=[]}] = false := by decide
example : guardEventsB equality [{guardRule with equalities:=[]}] = true := by decide
example : guardEventsB equality [{guardRule with
    events:=[⟨equality,[.var 1 .msg,.var 0 .msg]⟩]}] = false := by decide
example : EqualityRestrictionV6.checkB equality [{guardRule with
    events:=[⟨equality,[.var 0 .msg]⟩]}] = false := by decide
example : guardEventsB equality [{guardRule with
    equalities:=[(.var 0 .msg,.var 1 .msg),(.var 2 .msg,.truth)]}] = false := by decide
example : EqualityRestrictionV6.checkB equality [{guardRule with
    events:=guardRule.events ++ [⟨equality,[.var 2 .msg,.truth]⟩]}] = false := by decide
example : guardEventsB equality [{guardRule with
    events:=[⟨sig 11 2,[.var 0 .msg,.var 1 .msg]⟩]}] = false := by decide
example : guardEventsB equality [guardRule, {guardRule with ruleId:=1,events:=[]}] = false := by decide
example : EqualityRestrictionV6.checkB equality [guardRule,
    {guardRule with ruleId:=1,equalities:=[]}] = false := by decide

def commit := sig 20 4
def running := sig 21 4
def challenge : MessageTheoryV4.Term := .freshName 7
def transcript : MessageTheoryV4.Term := .pair (.publicName 0) (.pair (.publicName 1) challenge)
def fields : List MessageTheoryV4.Term := [.publicName 0,.publicName 1,challenge,transcript]
def runEvent : Fact MessageTheoryV4.Term := ⟨running,fields⟩
def commitEvent : Fact MessageTheoryV4.Term := ⟨commit,fields⟩
def good := [[runEvent],[commitEvent]]
def formula := injectiveFormula 0 1 commit running

theorem good_authentication : Authentication false commit running good := by
  intro index arguments occurred
  cases index with
  | zero => simp [Occurs, good, runEvent, running, commit, sig] at occurred
  | succ index =>
    cases index with
    | zero =>
      have same : arguments = fields := by simpa [Occurs, good, commitEvent] using occurred
      exact ⟨0, Or.inl (by decide), by simp [same, Occurs, good, runEvent]⟩
    | succ index => simp [Occurs, good] at occurred

theorem good_unique : UniqueCommit commit good := by
  intro first second arguments a b
  have atOne : ∀ index, Occurs ⟨commit,arguments⟩ index good → index = 1 := by
    intro index occurred
    cases index with
    | zero => simp [Occurs, good, runEvent, running, commit, sig] at occurred
    | succ index =>
      cases index with
      | zero => rfl
      | succ index => simp [Occurs, good] at occurred
  exact (atOne first a).trans (atOne second b).symm

example : Interpret sourceAlgebra good formula valuation times :=
  authentication_and_uniqueness good_authentication good_unique

-- These specializations retain both public identities, the complete challenge
-- and transcript, strict time order, and the second-Commit exclusion.
theorem formula_obligation
    (safe : Interpret sourceAlgebra trace formula valuation times)
    (bound : index < trace.length)
    (happened : Occurs commitEvent index trace) :
    ∃ witness, witness < trace.length ∧
      (Occurs runEvent witness trace ∧ witness < index) ∧
      ¬ ∃ other, other < trace.length ∧ Occurs commitEvent other trace ∧ index ≠ other := by
  unfold formula injectiveFormula at safe
  simp only [Interpret, evalExpr, FormulaSemanticsV6.bind, List.map_cons, List.map_nil,
    Nat.zero_ne_one, Nat.one_ne_zero, if_true, if_false] at safe
  have applied := safe challenge (by simp [challenge, sourceAlgebra, variables])
    transcript (by simp [transcript, challenge, sourceAlgebra, variables]) index bound
  simpa [commitEvent, runEvent, fields, transcript, challenge, sourceAlgebra, normalize,
    Normalization.canonical, FormulaSemanticsV6.bind] using applied happened

example : ¬ Interpret sourceAlgebra [[commitEvent]] formula valuation times := by
  intro safe
  obtain ⟨witness, _, ⟨_, order⟩, _⟩ := formula_obligation safe (index:=0) (by decide) (by simp [Occurs])
  omega

example : ¬ Interpret sourceAlgebra [[runEvent,commitEvent]] formula valuation times := by
  intro safe
  obtain ⟨witness, _, ⟨_, order⟩, _⟩ := formula_obligation safe (index:=0) (by decide) (by simp [Occurs])
  omega

example : ¬ Interpret sourceAlgebra [[commitEvent],[runEvent]] formula valuation times := by
  intro safe
  obtain ⟨witness, _, ⟨_, order⟩, _⟩ := formula_obligation safe (index:=0) (by decide) (by simp [Occurs])
  omega

example : ¬ Interpret sourceAlgebra [[runEvent],[commitEvent],[commitEvent]] formula valuation times := by
  intro safe
  obtain ⟨_, _, _, unique⟩ := formula_obligation safe (index:=1) (by decide) (by simp [Occurs])
  exact unique ⟨2, by decide, by simp [Occurs], by decide⟩

theorem wrong_running_rejected
    (different : wrong ≠ runEvent) :
    ¬ Interpret sourceAlgebra [[wrong],[commitEvent]] formula valuation times := by
  intro safe
  obtain ⟨witness, _, ⟨occurred, order⟩, _⟩ := formula_obligation safe (index:=1) (by simp) (by simp [Occurs])
  have zero : witness = 0 := by omega
  rw [zero] at occurred
  exact different (by simpa [Occurs] using (show runEvent = wrong from by simpa [Occurs] using occurred).symm)

example : ¬ Interpret sourceAlgebra
    [[⟨running,[.publicName 1,.publicName 0,challenge,transcript]⟩],[commitEvent]] formula valuation times :=
  wrong_running_rejected (by decide)
example : ¬ Interpret sourceAlgebra
    [[⟨running,[.publicName 0,.publicName 1,.freshName 8,transcript]⟩],[commitEvent]] formula valuation times :=
  wrong_running_rejected (by decide)
example : ¬ Interpret sourceAlgebra
    [[⟨running,[.publicName 0,.publicName 1,challenge,.truth]⟩],[commitEvent]] formula valuation times :=
  wrong_running_rejected (by decide)
example : ¬ Interpret sourceAlgebra
    [[⟨running,[.publicName 0,.publicName 1,challenge]⟩],[commitEvent]] formula valuation times :=
  wrong_running_rejected (by decide)

end SylphTRFormal.AuthenticationConnectionTests

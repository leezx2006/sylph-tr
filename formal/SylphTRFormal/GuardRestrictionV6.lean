import SylphTRFormal.EqualityRestrictionV6

/-! Erasing local equality guards and then filtering whole traces by Eq events
is equivalent to guarded execution when every guard has an exact Eq event and
every Eq event has a guard. This is a theorem about the defined MSR core; the
official parser, equations and Tamarin implementation remain separate duties. -/
namespace SylphTRFormal.GuardRestrictionV6
open CanonicalTraceV4 MessageTheoryV4 AdversaryV4 EqualityRestrictionV6

def eraseGuards (rule : Rule α) : Rule α := { rule with equalities := [] }

def guardEventsB [DecidableEq α] (equality : TamFactSig) (rules : List (Rule α)) : Bool :=
  rules.all (fun rule => rule.equalities.all (fun pair =>
    decide ((⟨equality, [pair.1, pair.2]⟩ : Fact α) ∈ rule.events)))

def GuardEvents (equality : TamFactSig) (rules : List (Rule α)) : Prop :=
  ∀ rule ∈ rules, ∀ pair ∈ rule.equalities,
    (⟨equality, [pair.1, pair.2]⟩ : Fact α) ∈ rule.events

theorem guardEventsB_sound [DecidableEq α]
    (checked : guardEventsB equality (rules : List (Rule α)) = true) :
    GuardEvents equality rules := by
  simpa only [guardEventsB, List.all_eq_true, decide_eq_true_eq, GuardEvents] using checked

theorem erase_step (step : Step a rules before events after) :
    Step a (rules.map eraseGuards) before events after := by
  cases step with
  | fire rule valuation before remainder names member linear persistent guards inputs ground assignment distinct unused =>
    exact Step.fire (eraseGuards rule) valuation before remainder names
      (List.mem_map.mpr ⟨rule, member, rfl⟩) linear persistent
      (by simp [eraseGuards]) inputs ground assignment distinct unused
  | attackerFresh before name unused => exact .attackerFresh before name unused

theorem restore_step (covered : GuardEvents equality rules)
    (step : Step a (rules.map eraseGuards) before events after)
    (valid : ∀ fact ∈ events, EventValid a equality fact) :
    Step a rules before events after := by
  cases step with
  | fire erased valuation before remainder names member linear persistent guards inputs ground assignment distinct unused =>
    obtain ⟨rule, sourceMember, rfl⟩ := List.mem_map.mp member
    apply Step.fire rule valuation before remainder names sourceMember linear persistent
    · intro pair present
      have event : instFact a valuation ⟨equality, [pair.1, pair.2]⟩ ∈
          (eraseGuards rule).events.map (instFact a valuation) :=
        List.mem_map.mpr ⟨⟨equality, [pair.1, pair.2]⟩,
          covered rule sourceMember pair present, rfl⟩
      obtain ⟨left, right, arguments, same⟩ := valid _ event rfl
      simp only [instFact, mapFact, List.map_cons, List.map_nil, List.cons.injEq, and_true] at arguments
      rw [arguments.1, arguments.2]
      exact same
    · exact inputs
    · exact ground
    · exact assignment
    · exact distinct
    · exact unused
  | attackerFresh before name unused => exact .attackerFresh before name unused

theorem erase_run (run : Run a rules before trace after) :
    Run a (rules.map eraseGuards) before trace after := by
  induction run with
  | nil state => exact .nil state
  | cons step tail ih => exact .cons (erase_step step) ih

theorem restore_run (covered : GuardEvents equality rules)
    (run : Run a (rules.map eraseGuards) before trace after)
    (valid : TraceValid a equality trace) :
    Run a rules before trace after := by
  induction run with
  | nil state => exact .nil state
  | cons step tail ih =>
    apply Run.cons (restore_step covered step (fun fact present => valid 0 fact present))
    apply ih
    intro index fact present
    exact valid (index + 1) fact present

theorem run_equivalence [DecidableEq α]
    (eventGuard : EqualityRestrictionV6.checkB equality (rules : List (Rule α)) = true)
    (guardEvent : guardEventsB equality rules = true) :
    Run a rules before trace after ↔
      Run a (rules.map eraseGuards) before trace after ∧ TraceValid a equality trace := by
  constructor
  · intro run
    exact ⟨erase_run run, run_valid (EqualityRestrictionV6.checkB_sound eventGuard) run⟩
  · rintro ⟨run, valid⟩
    exact restore_run (guardEventsB_sound guardEvent) run valid

end SylphTRFormal.GuardRestrictionV6

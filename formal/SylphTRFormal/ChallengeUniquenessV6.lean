import SylphTRFormal.RegistryProvenanceV6
import SylphTRFormal.PropertySemanticsV4

/-! Fresh challenge allocation and linear consumption establish uniqueness of
Commit timepoints in the explicit signing MSR core. The finite profile checks
every actual rule. It does not assume authentication or restrict session count,
registration count, interleaving, attacker knowledge, or the execution length.
This is not an identification with the official Tamarin semantics. -/
namespace SylphTRFormal.ChallengeUniquenessV6
open CanonicalTraceV4 MessageTheoryV4 AdversaryV4 PropertySemanticsV4

structure Profile where
  state : TamFactSig
  owner : Nat
  commit : TamFactSig
  challengeIndex : Nat
  deriving DecidableEq, Repr

def token (p : Profile) (value : MessageTheoryV4.Term) : Fact MessageTheoryV4.Term :=
  ⟨p.state, [.publicName p.owner, value]⟩

inductive Mode where
  | silent
  | produce (binder : Nat)
  | consume (binder : Nat) (sort : TamSort)
  deriving DecidableEq, Repr

def NoCommit (p : Profile) (events : List (Fact MessageTheoryV4.Term)) : Prop :=
  ∀ event ∈ events, event.signature ≠ p.commit

def ValidMode (p : Profile) (rule : Rule MessageTheoryV4.Term) : Mode → Prop
  | .silent => rule.linearPremises = [] ∧ rule.linearConclusions = [] ∧ NoCommit p rule.events
  | .produce binder => rule.linearPremises = [] ∧
      rule.linearConclusions = [token p (.var binder .fresh)] ∧
      binder ∈ rule.freshBinders ∧ NoCommit p rule.events
  | .consume binder sort => rule.linearPremises = [token p (.var binder sort)] ∧
      rule.linearConclusions = [] ∧
      ∀ event ∈ rule.events, event.signature = p.commit →
        event.arguments[p.challengeIndex]? = some (.var binder sort)

instance (p rule mode) : Decidable (ValidMode p rule mode) := by
  cases mode <;> unfold ValidMode NoCommit <;> infer_instance

def modes (rule : Rule MessageTheoryV4.Term) : List Mode :=
  [.silent] ++ rule.freshBinders.map Mode.produce ++
    rule.linearPremises.flatMap (fun fact => fact.arguments.flatMap (fun term =>
      match term with | .var binder sort => [.consume binder sort] | _ => []))

def checkB (rules : List (Rule MessageTheoryV4.Term)) (p : Profile) : Bool :=
  decide (p.state.persistent = false ∧ p.state.arity = 2 ∧ p.state.kind = .ordinary) &&
    rules.all (fun rule => (modes rule).any (fun mode => decide (ValidMode p rule mode)))

theorem checkB_sound (checked : checkB rules p = true) :
    ∀ rule ∈ rules, ∃ mode, ValidMode p rule mode := by
  simp only [checkB, Bool.and_eq_true, List.all_eq_true, List.any_eq_true,
    decide_eq_true_eq] at checked
  intro rule member
  obtain ⟨mode, _, valid⟩ := checked.2 rule member
  exact ⟨mode, valid⟩

def StateValid (p : Profile) (state : State MessageTheoryV4.Term) : Prop :=
  state.linear.Nodup ∧ ∀ fact ∈ state.linear,
    ∃ name ∈ state.usedNames, fact = token p (.freshName name)

def Spent (p : Profile) (name : Nat) (state : State MessageTheoryV4.Term) : Prop :=
  name ∈ state.usedNames ∧ token p (.freshName name) ∉ state.linear

theorem token_injective : Function.Injective (token p) := by
  intro a b same
  have := congrArg Fact.arguments same
  simpa [token] using this

theorem instantiate_token (p : Profile) (valuation : Nat → MessageTheoryV4.Term) :
    instFact sourceAlgebra valuation (token p (.var binder sort)) =
      token p (normalize (valuation binder)) := by
  simp [token, instFact, mapFact, sourceAlgebra, substitute, normalize]

theorem initial_valid (p : Profile) : StateValid p (initialState _) := by
  simp [StateValid, initialState]

theorem state_valid_step
    (profiles : ∀ rule ∈ rules, ∃ mode, ValidMode p rule mode)
    (step : Step sourceAlgebra rules before events after)
    (valid : StateValid p before) : StateValid p after := by
  cases step with
  | attackerFresh before name unused =>
    refine ⟨valid.1, ?_⟩
    intro fact present
    obtain ⟨old, used, shape⟩ := valid.2 fact present
    exact ⟨old, by simp [used], shape⟩
  | fire rule valuation before remainder names member linear persistent guards inputs ground assignment distinct unused =>
    obtain ⟨mode, profile⟩ := profiles rule member
    have remSub : ∀ fact ∈ remainder, fact ∈ before.linear := by
      intro fact present
      exact linear.mem_iff.mpr (List.mem_append_right _ present)
    have remValid : ∀ fact ∈ remainder,
        ∃ name ∈ names ++ before.usedNames, fact = token p (.freshName name) := by
      intro fact present
      obtain ⟨name, used, shape⟩ := valid.2 fact (remSub fact present)
      exact ⟨name, List.mem_append_right _ used, shape⟩
    have remNodup : remainder.Nodup := by
      have all := linear.nodup_iff.mp valid.1
      exact (List.nodup_append.mp all).2.1
    cases mode with
    | silent =>
      simpa [ValidMode, profile.2.1, List.map_nil, StateValid] using And.intro remNodup remValid
    | consume binder sort =>
      simpa [ValidMode, profile.2.1, List.map_nil, StateValid] using And.intro remNodup remValid
    | produce binder =>
      obtain ⟨name, allocated, value⟩ := RegistryProvenanceV6.assigned_name assignment profile.2.2.1
      have notPresent : token p (.freshName name) ∉ remainder := by
        intro present
        obtain ⟨old, used, shape⟩ := valid.2 _ (remSub _ present)
        have same : name = old := by
          have same := token_injective shape
          cases same
          rfl
        exact unused name allocated (same ▸ used)
      have produced : instFact sourceAlgebra valuation (token p (.var binder .fresh)) =
          token p (.freshName name) := by rw [instantiate_token, value]; rfl
      change StateValid p
        ⟨rule.linearConclusions.map (instFact sourceAlgebra valuation) ++ remainder,
          _, _, names ++ before.usedNames⟩
      rw [profile.2.1]
      simp only [List.map_cons, List.map_nil, List.cons_append, List.nil_append, produced]
      refine ⟨List.nodup_cons.mpr ⟨notPresent, remNodup⟩, ?_⟩
      intro fact present
      rcases List.mem_cons.mp present with rfl | present
      · exact ⟨name, List.mem_append_left _ allocated, rfl⟩
      · exact remValid fact present

theorem spent_step
    (profiles : ∀ rule ∈ rules, ∃ mode, ValidMode p rule mode)
    (step : Step sourceAlgebra rules before events after)
    (spent : Spent p name before) : Spent p name after := by
  cases step with
  | attackerFresh before fresh unused =>
    exact ⟨List.mem_cons_of_mem _ spent.1, spent.2⟩
  | fire rule valuation before remainder names member linear persistent guards inputs ground assignment distinct unused =>
    obtain ⟨mode, profile⟩ := profiles rule member
    have absent : token p (.freshName name) ∉ remainder := by
      intro present
      exact spent.2 (linear.mem_iff.mpr (List.mem_append_right _ present))
    refine ⟨List.mem_append_right _ spent.1, ?_⟩
    cases mode with
    | silent => simpa [profile.2.1] using absent
    | consume binder sort => simpa [profile.2.1] using absent
    | produce binder =>
      obtain ⟨fresh, allocated, value⟩ := RegistryProvenanceV6.assigned_name assignment profile.2.2.1
      have different : name ≠ fresh := by
        intro same
        exact unused fresh allocated (same ▸ spent.1)
      simp only [profile.2.1, List.map_cons, List.map_nil, List.cons_append,
        List.nil_append, instantiate_token, value, normalize]
      intro present
      rcases List.mem_cons.mp present with same | present
      · have same := token_injective same
        cases same
        exact different rfl
      · exact absent present

theorem instantiated_event_argument {p : Profile} {event : Fact MessageTheoryV4.Term}
    {binder : Nat} {sort : TamSort}
    (selected : event.arguments[p.challengeIndex]? = some (.var binder sort)) :
    (instFact sourceAlgebra valuation event).arguments[p.challengeIndex]? =
      some (normalize (valuation binder)) := by
  simp [instFact, mapFact, List.getElem?_map, selected, sourceAlgebra, substitute]

theorem commit_consumes
    (profiles : ∀ rule ∈ rules, ∃ mode, ValidMode p rule mode)
    (step : Step sourceAlgebra rules before events after)
    (valid : StateValid p before)
    (occurs : (⟨p.commit, arguments⟩ : Fact MessageTheoryV4.Term) ∈ events) :
    ∃ name, arguments[p.challengeIndex]? = some (.freshName name) ∧ Spent p name after := by
  cases step with
  | attackerFresh => simp at occurs
  | fire rule valuation before remainder names member linear persistent guards inputs ground assignment distinct unused =>
    obtain ⟨mode, profile⟩ := profiles rule member
    obtain ⟨event, present, instantiated⟩ := List.mem_map.mp occurs
    have signature : event.signature = p.commit := by
      simpa [instFact, mapFact] using congrArg Fact.signature instantiated
    cases mode with
    | silent => exact False.elim (profile.2.2 event present signature)
    | produce binder => exact False.elim (profile.2.2.2 event present signature)
    | consume binder sort =>
      have arg := instantiated_event_argument (valuation := valuation) (profile.2.2 event present signature)
      rw [instantiated] at arg
      have linear' : before.linear.Perm (token p (normalize (valuation binder)) :: remainder) := by
        simpa [profile.1, instantiate_token] using linear
      have available : token p (normalize (valuation binder)) ∈ before.linear :=
        linear'.mem_iff.mpr (by simp)
      obtain ⟨name, used, shape⟩ := valid.2 _ available
      have material := token_injective shape
      have absent : token p (.freshName name) ∉ remainder := by
        have nd := linear'.nodup_iff.mp valid.1
        simpa [material] using (List.nodup_cons.mp nd).1
      exact ⟨name, by simpa [material] using arg,
        List.mem_append_right _ used, by simpa [profile.2.1] using absent⟩

theorem spent_excludes_commit_step
    (profiles : ∀ rule ∈ rules, ∃ mode, ValidMode p rule mode)
    (step : Step sourceAlgebra rules before events after)
    (spent : Spent p name before)
    (occurs : (⟨p.commit, arguments⟩ : Fact MessageTheoryV4.Term) ∈ events) :
    arguments[p.challengeIndex]? ≠ some (.freshName name) := by
  intro same
  cases step with
  | attackerFresh => simp at occurs
  | fire rule valuation before remainder names member linear persistent guards inputs ground assignment distinct unused =>
    obtain ⟨mode, profile⟩ := profiles rule member
    obtain ⟨event, present, instantiated⟩ := List.mem_map.mp occurs
    have signature : event.signature = p.commit := by
      simpa [instFact, mapFact] using congrArg Fact.signature instantiated
    cases mode with
    | silent => exact profile.2.2 event present signature
    | produce binder => exact profile.2.2.2 event present signature
    | consume binder sort =>
      have arg := instantiated_event_argument (valuation := valuation) (profile.2.2 event present signature)
      rw [instantiated, same] at arg
      have material : normalize (valuation binder) = .freshName name := (Option.some.inj arg).symm
      have available : token p (.freshName name) ∈ before.linear := by
        apply linear.mem_iff.mpr
        simp [profile.1, instantiate_token, material]
      exact spent.2 available

theorem spent_excludes_commit_run
    (profiles : ∀ rule ∈ rules, ∃ mode, ValidMode p rule mode)
    (run : Run sourceAlgebra rules before trace after)
    (spent : Spent p name before)
    (occurs : Occurs ⟨p.commit, arguments⟩ index trace) :
    arguments[p.challengeIndex]? ≠ some (.freshName name) := by
  induction run generalizing index with
  | nil => simp [Occurs] at occurs
  | cons step tail ih =>
    cases index with
    | zero => exact spent_excludes_commit_step profiles step spent occurs
    | succ index => exact ih (spent_step profiles step spent) occurs

theorem run_unique_commit
    (profiles : ∀ rule ∈ rules, ∃ mode, ValidMode p rule mode)
    (run : Run sourceAlgebra rules before trace after)
    (valid : StateValid p before) : UniqueCommit p.commit trace := by
  induction run with
  | nil => intro first second arguments occurs; simp [Occurs] at occurs
  | cons step tail ih =>
    intro first second arguments a b
    have next := state_valid_step profiles step valid
    cases first with
    | zero =>
      cases second with
      | zero => rfl
      | succ second =>
        obtain ⟨name, arg, spent⟩ := commit_consumes profiles step valid a
        exact False.elim (spent_excludes_commit_run profiles tail spent b arg)
    | succ first =>
      cases second with
      | zero =>
        obtain ⟨name, arg, spent⟩ := commit_consumes profiles step valid b
        exact False.elim (spent_excludes_commit_run profiles tail spent a arg)
      | succ second => exact congrArg Nat.succ (ih next first second arguments a b)

theorem checked_unique_commit (checked : checkB rules p = true)
    (run : Run sourceAlgebra rules (initialState _) trace after) :
    UniqueCommit p.commit trace :=
  run_unique_commit (checkB_sound checked) run (initial_valid p)

theorem checked_target_unique_commit
    (checked : checkB (candidate.map (mapRule decode)) p = true)
    (run : Run targetAlgebra candidate (initialState _) trace after) :
    UniqueCommit p.commit trace := by
  have unique := checked_unique_commit checked (map_run decode_hom run)
  have mapped := (unique_commit_corresponds (mapTrace decode trace)).mpr unique
  simpa using mapped

end SylphTRFormal.ChallengeUniquenessV6

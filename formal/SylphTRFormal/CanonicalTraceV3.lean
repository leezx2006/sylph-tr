import SylphTRFormal.CanonicalRefinementV2

/-! A constructor-image, unbounded finite-trace MSR semantics. Lists represent
linear multisets via permutation; persistent premises are reusable membership.
The active constructor adversary can replay, reorder, construct and project
pairs, but cannot project a signing key from a signature. Fresh names are
globally distinct and outside the explicitly supplied public-name set.

This module proves a source-to-target simulation, not an assumed simulation.
It does NOT identify this semantics with the complete Tamarin equational/MSR
semantics. Python rule projection, source-operation enumeration and restriction
classification remain explicit trusted inputs. Such correspondence duties must
remain blocked in strict acceptance until separately established. -/
namespace SylphTRFormal.CanonicalTraceV3
open CanonicalBridgeV1 CanonicalRefinementV2

structure Fact (α : Type) where
  signature : TamFactSig
  arguments : List α
  deriving DecidableEq, Repr

def mapFact (f : α → β) (fact : Fact α) : Fact β :=
  ⟨fact.signature, fact.arguments.map f⟩

inductive Guard (α : Type) where
  | equal (left right : α)
  | verify (message signature publicKey : α)
  deriving DecidableEq, Repr

def mapGuard (f : α → β) : Guard α → Guard β
  | .equal a b => .equal (f a) (f b)
  | .verify m s k => .verify (f m) (f s) (f k)

structure Rule (α : Type) where
  ruleId : Nat
  linearPremises : List (Fact α)
  persistentPremises : List (Fact α)
  linearConclusions : List (Fact α)
  persistentConclusions : List (Fact α)
  events : List (Fact α)
  freshBinders : List Nat
  inputs : List α
  outputs : List α
  guards : List (Guard α)
  deriving DecidableEq, Repr

abbrev SourceRule := Rule SurfaceTerm
abbrev TargetRule := Rule TamTerm

def mapRule (f : α → β) (rule : Rule α) : Rule β :=
  { ruleId := rule.ruleId
    linearPremises := rule.linearPremises.map (mapFact f)
    persistentPremises := rule.persistentPremises.map (mapFact f)
    linearConclusions := rule.linearConclusions.map (mapFact f)
    persistentConclusions := rule.persistentConclusions.map (mapFact f)
    events := rule.events.map (mapFact f)
    freshBinders := rule.freshBinders
    inputs := rule.inputs.map f
    outputs := rule.outputs.map f
    guards := rule.guards.map (mapGuard f) }

def encodeRule : SourceRule → TargetRule := mapRule encode

def checkB (source : List SourceRule) (target : List TargetRule) : Bool :=
  decide (target = source.map encodeRule)

theorem checkB_sound (checked : checkB source target = true) :
    target = source.map encodeRule := of_decide_eq_true checked

def sourceVerification (message signature publicKey : SurfaceTerm) : Prop :=
  match signature, publicKey with
  | .app2 1 signedMessage privateKey, .app1 0 verificationKey =>
      privateKey = verificationKey ∧ signedMessage = message
  | _, _ => False

def targetVerification (message signature publicKey : TamTerm) : Prop :=
  match signature, publicKey with
  | .app2 4 signedMessage privateKey, .app1 0 verificationKey =>
      privateKey = verificationKey ∧ signedMessage = message
  | _, _ => False

def SourceGuardHolds : Guard SurfaceTerm → Prop
  | .equal a b => a = b
  | .verify m s k => sourceVerification m s k

def TargetGuardHolds : Guard TamTerm → Prop
  | .equal a b => a = b
  | .verify m s k => targetVerification m s k

instance (m s k : SurfaceTerm) : Decidable (sourceVerification m s k) := by
  unfold sourceVerification
  split <;> infer_instance

instance (m s k : TamTerm) : Decidable (targetVerification m s k) := by
  unfold targetVerification
  split <;> infer_instance

instance (guard : Guard SurfaceTerm) : Decidable (SourceGuardHolds guard) := by
  cases guard <;> unfold SourceGuardHolds <;> infer_instance

instance (guard : Guard TamTerm) : Decidable (TargetGuardHolds guard) := by
  cases guard <;> unfold TargetGuardHolds <;> infer_instance

theorem verification_commutes (m s k : SurfaceTerm) :
    targetVerification (encode m) (encode s) (encode k) ↔ sourceVerification m s k := by
  cases s <;> cases k <;>
    simp [sourceVerification, targetVerification, encode]
  · split <;> split <;> simp_all <;> grind [encode_injective.eq_iff]
  · split <;> simp_all <;> omega

theorem guard_commutes (guard : Guard SurfaceTerm) :
    TargetGuardHolds (mapGuard encode guard) ↔ SourceGuardHolds guard := by
  cases guard with
  | equal a b => exact encode_injective.eq_iff
  | verify m s k => exact verification_commutes m s k

theorem mapFact_comp (f : α → β) (g : β → γ) (fact : Fact α) :
    mapFact g (mapFact f fact) = mapFact (g ∘ f) fact := by
  cases fact; simp [mapFact, List.map_map]

theorem mapGuard_comp (f : α → β) (g : β → γ) (guard : Guard α) :
    mapGuard g (mapGuard f guard) = mapGuard (g ∘ f) guard := by
  cases guard <;> rfl

def instFact (ρ : Nat → SurfaceTerm) := mapFact (substitute ρ)
def instTargetFact (ρ : Nat → TamTerm) := mapFact (substituteTarget ρ)

theorem fact_substitution_commutes (ρ : Nat → SurfaceTerm) (fact : Fact SurfaceTerm) :
    instTargetFact (fun n => encode (ρ n)) (mapFact encode fact) =
      mapFact encode (instFact ρ fact) := by
  cases fact
  simp only [instTargetFact, instFact, mapFact, List.map_map]
  simp only [Function.comp_def, substitution_commutes]

theorem guard_substitution_commutes (ρ : Nat → SurfaceTerm) (guard : Guard SurfaceTerm) :
    mapGuard (substituteTarget (fun n => encode (ρ n))) (mapGuard encode guard) =
      mapGuard encode (mapGuard (substitute ρ) guard) := by
  cases guard <;> simp [mapGuard, substitution_commutes]

/- Constructor closure is explicit; a private name is not public merely
because its representation is numeric. No destructor exposes a signing key. -/
inductive SourceDY (publicNames : List Nat) (known : List SurfaceTerm) : SurfaceTerm → Prop
  | known : term ∈ known → SourceDY publicNames known term
  | publicAtom : name ∈ publicNames → SourceDY publicNames known (.atom name)
  | pair : SourceDY publicNames known a → SourceDY publicNames known b →
      SourceDY publicNames known (.pair a b)
  | left : SourceDY publicNames known (.pair a b) → SourceDY publicNames known a
  | right : SourceDY publicNames known (.pair a b) → SourceDY publicNames known b
  | app1 : SourceDY publicNames known a → SourceDY publicNames known (.app1 f a)
  | app2 : SourceDY publicNames known a → SourceDY publicNames known b →
      SourceDY publicNames known (.app2 f a b)
  | app3 : SourceDY publicNames known a → SourceDY publicNames known b →
      SourceDY publicNames known c → SourceDY publicNames known (.app3 f a b c)

inductive TargetDY (publicNames : List Nat) (known : List TamTerm) : TamTerm → Prop
  | known : term ∈ known → TargetDY publicNames known term
  | publicAtom : name ∈ publicNames → TargetDY publicNames known (.publicConst name)
  | pair : TargetDY publicNames known a → TargetDY publicNames known b →
      TargetDY publicNames known (.pair a b)
  | left : TargetDY publicNames known (.pair a b) → TargetDY publicNames known a
  | right : TargetDY publicNames known (.pair a b) → TargetDY publicNames known b
  | app1 : TargetDY publicNames known a → TargetDY publicNames known (.app1 f a)
  | app2 : TargetDY publicNames known a → TargetDY publicNames known b →
      TargetDY publicNames known (.app2 f a b)

theorem adversary_derivation_preserved (derived : SourceDY publicNames known term) :
    TargetDY publicNames (known.map encode) (encode term) := by
  induction derived with
  | known member => exact .known (List.mem_map.mpr ⟨_, member, rfl⟩)
  | publicAtom member => exact .publicAtom member
  | pair _ _ ia ib => exact .pair ia ib
  | left _ ih => exact .left ih
  | right _ ih => exact .right ih
  | app1 _ ih => exact .app1 ih
  | app2 _ _ ia ib => exact .app2 ia ib
  | app3 _ _ _ ia ib ic => exact .app2 ia (.pair ib ic)

structure State (α : Type) where
  linear : List (Fact α)
  persistent : List (Fact α)
  knowledge : List α
  usedNames : List Nat
  deriving DecidableEq, Repr

abbrev SourceState := State SurfaceTerm
abbrev TargetState := State TamTerm

def encodeState (state : SourceState) : TargetState :=
  ⟨state.linear.map (mapFact encode), state.persistent.map (mapFact encode),
    state.knowledge.map encode, state.usedNames⟩

def initialState (α : Type) : State α := ⟨[], [], [], []⟩

theorem initial_state_corresponds : encodeState (initialState SurfaceTerm) = initialState TamTerm := rfl

inductive AssignsFresh (ρ : Nat → α) (nameValue : Nat → α) : List Nat → List Nat → Prop
  | nil : AssignsFresh ρ nameValue [] []
  | cons : ρ binder = nameValue name → AssignsFresh ρ nameValue binders names →
      AssignsFresh ρ nameValue (binder :: binders) (name :: names)

/- A rule instance uses one substitution throughout the entire rule. A fresh
assignment is tied to its declared binder by Forall₂, and cannot reuse a name
from an earlier transition or from the public-name set. -/
inductive SourceStep (rules : List SourceRule) (publicNames : List Nat) :
    SourceState → List (Fact SurfaceTerm) → SourceState → Prop
  | fire (rule : SourceRule) (ρ : Nat → SurfaceTerm) (before : SourceState)
      (remainder : List (Fact SurfaceTerm)) (freshNames : List Nat)
      (member : rule ∈ rules)
      (linear : before.linear.Perm (rule.linearPremises.map (instFact ρ) ++ remainder))
      (persistent : ∀ fact ∈ rule.persistentPremises,
        instFact ρ fact ∈ before.persistent)
      (guards : ∀ guard ∈ rule.guards, SourceGuardHolds (mapGuard (substitute ρ) guard))
      (inputs : ∀ term ∈ rule.inputs, SourceDY publicNames before.knowledge (substitute ρ term))
      (ground : ∀ binder, (ρ binder).variables = [])
      (freshAssignment : AssignsFresh ρ SurfaceTerm.atom
        rule.freshBinders freshNames)
      (freshDistinct : freshNames.Nodup)
      (freshUnused : ∀ name ∈ freshNames, name ∉ before.usedNames ∧ name ∉ publicNames) :
      SourceStep rules publicNames before (rule.events.map (instFact ρ))
        ⟨rule.linearConclusions.map (instFact ρ) ++ remainder,
         rule.persistentConclusions.map (instFact ρ) ++ before.persistent,
         rule.outputs.map (substitute ρ) ++ before.knowledge,
         freshNames ++ before.usedNames⟩
  | attackerFresh (before : SourceState) (name : Nat)
      (unused : name ∉ before.usedNames) (notPublic : name ∉ publicNames) :
      SourceStep rules publicNames before []
        ⟨before.linear, before.persistent, .atom name :: before.knowledge, name :: before.usedNames⟩

inductive TargetStep (rules : List TargetRule) (publicNames : List Nat) :
    TargetState → List (Fact TamTerm) → TargetState → Prop
  | fire (rule : TargetRule) (ρ : Nat → TamTerm) (before : TargetState)
      (remainder : List (Fact TamTerm)) (freshNames : List Nat)
      (member : rule ∈ rules)
      (linear : before.linear.Perm (rule.linearPremises.map (instTargetFact ρ) ++ remainder))
      (persistent : ∀ fact ∈ rule.persistentPremises,
        instTargetFact ρ fact ∈ before.persistent)
      (guards : ∀ guard ∈ rule.guards, TargetGuardHolds (mapGuard (substituteTarget ρ) guard))
      (inputs : ∀ term ∈ rule.inputs, TargetDY publicNames before.knowledge (substituteTarget ρ term))
      (ground : ∀ binder, (ρ binder).variables = [])
      (freshAssignment : AssignsFresh ρ TamTerm.publicConst
        rule.freshBinders freshNames)
      (freshDistinct : freshNames.Nodup)
      (freshUnused : ∀ name ∈ freshNames, name ∉ before.usedNames ∧ name ∉ publicNames) :
      TargetStep rules publicNames before (rule.events.map (instTargetFact ρ))
        ⟨rule.linearConclusions.map (instTargetFact ρ) ++ remainder,
         rule.persistentConclusions.map (instTargetFact ρ) ++ before.persistent,
         rule.outputs.map (substituteTarget ρ) ++ before.knowledge,
         freshNames ++ before.usedNames⟩
  | attackerFresh (before : TargetState) (name : Nat)
      (unused : name ∉ before.usedNames) (notPublic : name ∉ publicNames) :
      TargetStep rules publicNames before []
        ⟨before.linear, before.persistent, .publicConst name :: before.knowledge, name :: before.usedNames⟩

theorem fresh_assignment_preserved
    (h : AssignsFresh ρ SurfaceTerm.atom binders names) :
    AssignsFresh (fun n => encode (ρ n)) TamTerm.publicConst binders names := by
  induction h with
  | nil => exact .nil
  | cons same _ ih => exact .cons (by rw [same]; rfl) ih

theorem rule_step_simulation
    (step : SourceStep rules publicNames before events after) :
    TargetStep (rules.map encodeRule) publicNames (encodeState before)
      (events.map (mapFact encode)) (encodeState after) := by
  cases step with
  | fire rule ρ before remainder freshNames member linear persistent guards inputs ground assignment distinct unused =>
    have mappedLinear := linear.map (mapFact encode)
    have targetMember : encodeRule rule ∈ rules.map encodeRule := List.mem_map.mpr ⟨rule, member, rfl⟩
    have targetLinear : (encodeState before).linear.Perm
        ((encodeRule rule).linearPremises.map (instTargetFact (fun n => encode (ρ n))) ++
          remainder.map (mapFact encode)) := by
      simpa only [encodeState, encodeRule, mapRule, List.map_append, List.map_map,
        Function.comp_def, fact_substitution_commutes] using mappedLinear
    have targetPersistent : ∀ fact ∈ (encodeRule rule).persistentPremises,
        instTargetFact (fun n => encode (ρ n)) fact ∈ (encodeState before).persistent := by
      intro fact memberFact
      obtain ⟨sourceFact, memberSource, rfl⟩ := List.mem_map.mp memberFact
      rw [fact_substitution_commutes]
      exact List.mem_map.mpr ⟨instFact ρ sourceFact, persistent _ memberSource, rfl⟩
    have targetGuards : ∀ guard ∈ (encodeRule rule).guards,
        TargetGuardHolds (mapGuard (substituteTarget (fun n => encode (ρ n))) guard) := by
      intro guard memberGuard
      obtain ⟨sourceGuard, memberSource, rfl⟩ := List.mem_map.mp memberGuard
      rw [guard_substitution_commutes]
      exact (guard_commutes _).mpr (guards _ memberSource)
    have targetInputs : ∀ term ∈ (encodeRule rule).inputs,
        TargetDY publicNames (encodeState before).knowledge
          (substituteTarget (fun n => encode (ρ n)) term) := by
      intro term memberTerm
      obtain ⟨sourceTerm, memberSource, rfl⟩ := List.mem_map.mp memberTerm
      rw [substitution_commutes]
      exact adversary_derivation_preserved (inputs _ memberSource)
    have result := TargetStep.fire (encodeRule rule) (fun n => encode (ρ n)) (encodeState before)
      (remainder.map (mapFact encode)) freshNames targetMember targetLinear targetPersistent
      targetGuards targetInputs (fun binder => by rw [encode_preserves_variables]; exact ground binder)
      (fresh_assignment_preserved assignment) distinct unused
    simpa only [encodeRule, mapRule, encodeState, List.map_append, List.map_map,
      Function.comp_def, fact_substitution_commutes, substitution_commutes] using result
  | attackerFresh before name unused notPublic =>
    exact TargetStep.attackerFresh (encodeState before) name unused notPublic

theorem step_persistent_monotone (step : SourceStep rules publicNames before events after)
    (member : fact ∈ before.persistent) : fact ∈ after.persistent := by
  cases step with
  | fire => exact List.mem_append_right _ member
  | attackerFresh => exact member

theorem step_knowledge_monotone (step : SourceStep rules publicNames before events after)
    (member : term ∈ before.knowledge) : term ∈ after.knowledge := by
  cases step with
  | fire => exact List.mem_append_right _ member
  | attackerFresh => exact List.mem_cons_of_mem _ member

theorem step_used_names_monotone (step : SourceStep rules publicNames before events after)
    (member : name ∈ before.usedNames) : name ∈ after.usedNames := by
  cases step with
  | fire => exact List.mem_append_right _ member
  | attackerFresh => exact List.mem_cons_of_mem _ member

theorem step_fresh_names_nodup (step : SourceStep rules publicNames before events after)
    (old : before.usedNames.Nodup) : after.usedNames.Nodup := by
  cases step with
  | fire _ _ before _ freshNames _ _ _ _ _ _ _ distinct unused =>
    exact List.nodup_append.mpr ⟨distinct, old, fun name memberOld name2 memberNew same => by
      subst name2
      exact (unused name memberOld).1 memberNew⟩
  | attackerFresh before name unused _ => exact List.nodup_cons.mpr ⟨unused, old⟩

theorem step_names_not_public (step : SourceStep rules publicNames before events after)
    (old : ∀ name ∈ before.usedNames, name ∉ publicNames) :
    ∀ name ∈ after.usedNames, name ∉ publicNames := by
  cases step with
  | fire _ _ _ _ _ _ _ _ _ _ _ _ _ unused =>
    intro name member
    rcases List.mem_append.mp member with added | earlier
    · exact (unused name added).2
    · exact old name earlier
  | attackerFresh before name _ notPublic =>
    intro candidate member
    rcases List.mem_cons.mp member with rfl | earlier
    · exact notPublic
    · exact old candidate earlier

theorem linear_resource_balance (step : SourceStep rules publicNames before events after) :
    after.linear.length = before.linear.length ∨ ∃ rule ∈ rules,
      after.linear.length + rule.linearPremises.length =
        before.linear.length + rule.linearConclusions.length := by
  cases step with
  | fire rule _ _ _ _ member linear _ _ _ _ _ _ _ =>
    refine Or.inr ⟨rule, member, ?_⟩
    have lengths := linear.length_eq
    simp only [List.length_append, List.length_map] at *
    omega
  | attackerFresh => exact Or.inl rfl

def PersistentOrigin (rules : List SourceRule) (fact : Fact SurfaceTerm) : Prop :=
  ∃ rule ∈ rules, ∃ ρ template, template ∈ rule.persistentConclusions ∧ instFact ρ template = fact

def LinearOrigin (rules : List SourceRule) (fact : Fact SurfaceTerm) : Prop :=
  ∃ rule ∈ rules, ∃ ρ template, template ∈ rule.linearConclusions ∧ instFact ρ template = fact

theorem step_persistent_origin (step : SourceStep rules publicNames before events after)
    (old : ∀ fact ∈ before.persistent, PersistentOrigin rules fact) :
    ∀ fact ∈ after.persistent, PersistentOrigin rules fact := by
  cases step with
  | fire rule ρ _ _ _ member _ _ _ _ _ _ _ _ =>
    intro fact present
    rcases List.mem_append.mp present with newFact | oldFact
    · obtain ⟨template, templateMember, instantiated⟩ := List.mem_map.mp newFact
      exact ⟨rule, member, ρ, template, templateMember, instantiated⟩
    · exact old fact oldFact
  | attackerFresh => exact old

theorem step_linear_origin (step : SourceStep rules publicNames before events after)
    (old : ∀ fact ∈ before.linear, LinearOrigin rules fact) :
    ∀ fact ∈ after.linear, LinearOrigin rules fact := by
  cases step with
  | fire rule ρ _ _ _ member linear _ _ _ _ _ _ _ =>
    intro fact present
    rcases List.mem_append.mp present with newFact | oldFact
    · obtain ⟨template, templateMember, instantiated⟩ := List.mem_map.mp newFact
      exact ⟨rule, member, ρ, template, templateMember, instantiated⟩
    · exact old fact (linear.mem_iff.mpr (List.mem_append_right _ oldFact))
  | attackerFresh => exact old

/- The trace is a sequence of event batches, including empty batches for
internal transitions; this keeps transition ordering without conflating events
from the same rule with strict temporal precedence. -/
inductive SourceRun (rules : List SourceRule) (publicNames : List Nat) :
    SourceState → List (List (Fact SurfaceTerm)) → SourceState → Prop
  | nil (state) : SourceRun rules publicNames state [] state
  | cons : SourceStep rules publicNames before events middle →
      SourceRun rules publicNames middle trace after →
      SourceRun rules publicNames before (events :: trace) after

inductive TargetRun (rules : List TargetRule) (publicNames : List Nat) :
    TargetState → List (List (Fact TamTerm)) → TargetState → Prop
  | nil (state) : TargetRun rules publicNames state [] state
  | cons : TargetStep rules publicNames before events middle →
      TargetRun rules publicNames middle trace after →
      TargetRun rules publicNames before (events :: trace) after

def encodeTrace (trace : List (List (Fact SurfaceTerm))) : List (List (Fact TamTerm)) :=
  trace.map (List.map (mapFact encode))

theorem finite_trace_simulation (run : SourceRun rules publicNames before trace after) :
    TargetRun (rules.map encodeRule) publicNames (encodeState before)
      (encodeTrace trace) (encodeState after) := by
  induction run with
  | nil => exact .nil _
  | cons step _ ih => exact .cons (rule_step_simulation step) ih

theorem run_fresh_names_nodup (run : SourceRun rules publicNames before trace after)
    (old : before.usedNames.Nodup) : after.usedNames.Nodup := by
  induction run with
  | nil => exact old
  | cons step _ ih => exact ih (step_fresh_names_nodup step old)

theorem run_names_not_public (run : SourceRun rules publicNames before trace after)
    (old : ∀ name ∈ before.usedNames, name ∉ publicNames) :
    ∀ name ∈ after.usedNames, name ∉ publicNames := by
  induction run with
  | nil => exact old
  | cons step _ ih => exact ih (step_names_not_public step old)

theorem initial_run_fresh_invariants
    (run : SourceRun rules publicNames (initialState SurfaceTerm) trace after) :
    after.usedNames.Nodup ∧ ∀ name ∈ after.usedNames, name ∉ publicNames := by
  exact ⟨run_fresh_names_nodup run (by simp [initialState]),
    run_names_not_public run (by simp [initialState])⟩

theorem run_persistent_origin (run : SourceRun rules publicNames before trace after)
    (old : ∀ fact ∈ before.persistent, PersistentOrigin rules fact) :
    ∀ fact ∈ after.persistent, PersistentOrigin rules fact := by
  induction run with
  | nil => exact old
  | cons step _ ih => exact ih (step_persistent_origin step old)

theorem run_linear_origin (run : SourceRun rules publicNames before trace after)
    (old : ∀ fact ∈ before.linear, LinearOrigin rules fact) :
    ∀ fact ∈ after.linear, LinearOrigin rules fact := by
  induction run with
  | nil => exact old
  | cons step _ ih => exact ih (step_linear_origin step old)

/- In this explicit semantics registration/state facts cannot appear without
a source-rule producer. This is syntactic provenance, not yet a theorem that
every admitted producer implements the intended role/key authority policy. -/
theorem initial_run_fact_origins
    (run : SourceRun rules publicNames (initialState SurfaceTerm) trace after) :
    (∀ fact ∈ after.persistent, PersistentOrigin rules fact) ∧
    (∀ fact ∈ after.linear, LinearOrigin rules fact) := by
  exact ⟨run_persistent_origin run (by simp [initialState]),
    run_linear_origin run (by simp [initialState])⟩

theorem run_persistent_monotone (run : SourceRun rules publicNames before trace after)
    (member : fact ∈ before.persistent) : fact ∈ after.persistent := by
  induction run with
  | nil => exact member
  | cons step _ ih => exact ih (step_persistent_monotone step member)

theorem trace_transition_count_preserved (trace : List (List (Fact SurfaceTerm))) :
    (encodeTrace trace).length = trace.length := by simp [encodeTrace]

theorem trace_event_batch_lengths_preserved (trace : List (List (Fact SurfaceTerm))) :
    (encodeTrace trace).map List.length = trace.map List.length := by
  simp [encodeTrace, List.map_map]

theorem checked_finite_trace_simulation (checked : checkB source target = true)
    (run : SourceRun source publicNames before trace after) :
    TargetRun target publicNames (encodeState before) (encodeTrace trace) (encodeState after) := by
  rw [checkB_sound checked]
  exact finite_trace_simulation run

def SourceSafe (rules : List SourceRule) (publicNames : List Nat)
    (property : List (List (Fact SurfaceTerm)) → Prop) : Prop :=
  ∀ trace final, SourceRun rules publicNames (initialState SurfaceTerm) trace final → property trace

def TargetSafe (rules : List TargetRule) (publicNames : List Nat)
    (property : List (List (Fact TamTerm)) → Prop) : Prop :=
  ∀ trace final, TargetRun rules publicNames (initialState TamTerm) trace final → property trace

theorem target_safety_transfers (checked : checkB source target = true)
    (safe : TargetSafe target publicNames property) :
    SourceSafe source publicNames (fun trace => property (encodeTrace trace)) := by
  intro trace final run
  exact safe (encodeTrace trace) (encodeState final) (checked_finite_trace_simulation checked run)

theorem nonempty_execution_preserved (checked : checkB source target = true)
    (run : SourceRun source publicNames (initialState SurfaceTerm) trace final)
    (nonempty : trace ≠ []) :
    ∃ targetTrace targetFinal, TargetRun target publicNames (initialState TamTerm) targetTrace targetFinal ∧
      targetTrace ≠ [] := by
  exact ⟨encodeTrace trace, encodeState final, checked_finite_trace_simulation checked run,
    by simpa [encodeTrace] using nonempty⟩

/- Authentication is strict prior-batch correspondence, with the entire ordered
event argument vector (including identities and session data) preserved. -/
def Authentication (commit running : Nat) (trace : List (List (Fact α))) : Prop :=
  ∀ before batch after event, trace = before ++ batch :: after → event ∈ batch →
    event.signature.name = commit →
    ∃ priorBatch ∈ before, ∃ priorEvent ∈ priorBatch,
      priorEvent.signature.name = running ∧ priorEvent.arguments = event.arguments

theorem encoded_arguments_injective (xs ys : List SurfaceTerm)
    (same : xs.map encode = ys.map encode) : xs = ys := by
  induction xs generalizing ys with
  | nil => cases ys <;> simp_all
  | cons x xs ih =>
    cases ys with
    | nil => simp at same
    | cons y ys =>
      simp only [List.map_cons, List.cons.injEq] at same
      rw [encode_injective same.1, ih ys same.2]

/- Indexed observations preserve batch time, occurrence slot, full signature
and ordered arguments. This is an encoded-core observation theorem; it does
not identify source DSL operations or official Tamarin timepoints. -/
def eventAt (trace : List (List (Fact α))) (batch slot : Nat) : Option (Fact α) :=
  ((trace)[batch]?).bind (fun events => events[slot]?)

theorem encoded_fact_injective : Function.Injective (mapFact encode) := by
  intro x y same
  cases x with
  | mk sx ax =>
    cases y with
    | mk sy ay =>
      simp only [mapFact, Fact.mk.injEq] at same
      have signatures := same.1
      have arguments := encoded_arguments_injective ax ay same.2
      cases signatures
      cases arguments
      rfl

theorem eventAt_encode (trace : List (List (Fact SurfaceTerm))) (batch slot : Nat) :
    eventAt (encodeTrace trace) batch slot = (eventAt trace batch slot).map (mapFact encode) := by
  unfold eventAt encodeTrace
  simp only [List.getElem?_map]
  cases (trace)[batch]? <;> simp [List.getElem?_map]

theorem eventAt_corresponds (trace : List (List (Fact SurfaceTerm)))
    (batch slot : Nat) (event : Fact SurfaceTerm) :
    eventAt (encodeTrace trace) batch slot = some (mapFact encode event) ↔
      eventAt trace batch slot = some event := by
  rw [eventAt_encode]
  cases eventAt trace batch slot <;> simp [encoded_fact_injective.eq_iff]

theorem event_argument_at (event : Fact SurfaceTerm) (index : Nat) :
    (mapFact encode event).arguments[index]? = (event.arguments[index]?).map encode := by
  simp [mapFact, List.getElem?_map]

theorem authentication_reflects (safe : Authentication commit running (encodeTrace trace)) :
    Authentication commit running trace := by
  intro before batch after event traceShape eventMember committed
  have encodedShape : encodeTrace trace = encodeTrace before ++
      batch.map (mapFact encode) :: encodeTrace after := by
    simp [traceShape, encodeTrace]
  obtain ⟨priorBatch, priorBatchMember, priorEvent, priorEventMember, runningEvent, arguments⟩ :=
    safe (encodeTrace before) (batch.map (mapFact encode)) (encodeTrace after)
      (mapFact encode event) encodedShape (List.mem_map.mpr ⟨event, eventMember, rfl⟩) committed
  obtain ⟨sourceBatch, sourceBatchMember, rfl⟩ := List.mem_map.mp priorBatchMember
  obtain ⟨sourceEvent, sourceEventMember, rfl⟩ := List.mem_map.mp priorEventMember
  exact ⟨sourceBatch, sourceBatchMember, sourceEvent, sourceEventMember, runningEvent,
    encoded_arguments_injective _ _ arguments⟩

theorem target_authentication_transfers (checked : checkB source target = true)
    (safe : TargetSafe target publicNames (Authentication commit running)) :
    SourceSafe source publicNames (Authentication commit running) := by
  intro trace final run
  exact authentication_reflects
    (target_safety_transfers checked safe trace final run)

/- Injectivity uses rule/event-batch timepoints, matching the representation
above. Repeated Commit occurrences with the same ordered argument vector must
belong to one timepoint; a Running event must be in a strictly earlier batch. -/
def UniqueCommit (commit : Nat) (runEvents : List (List (Fact α))) : Prop :=
  ∀ (i j : Nat) leftBatch rightBatch leftEvent rightEvent,
    runEvents[i]? = some leftBatch → runEvents[j]? = some rightBatch →
    leftEvent ∈ leftBatch → rightEvent ∈ rightBatch →
    leftEvent.signature.name = commit → rightEvent.signature.name = commit →
    leftEvent.arguments = rightEvent.arguments → i = j

def InjectiveAuthentication (commit running : Nat) (trace : List (List (Fact α))) : Prop :=
  Authentication commit running trace ∧ UniqueCommit commit trace

theorem unique_commit_reflects (unique : UniqueCommit commit (encodeTrace trace)) :
    UniqueCommit commit trace := by
  intro i j leftBatch rightBatch leftEvent rightEvent leftIndex rightIndex
    leftMember rightMember leftName rightName sameArguments
  have leftEncoded : (encodeTrace trace)[i]? = some (leftBatch.map (mapFact encode)) := by
    simp [encodeTrace, List.getElem?_map, leftIndex]
  have rightEncoded : (encodeTrace trace)[j]? = some (rightBatch.map (mapFact encode)) := by
    simp [encodeTrace, List.getElem?_map, rightIndex]
  exact unique i j (leftBatch.map (mapFact encode)) (rightBatch.map (mapFact encode))
    (mapFact encode leftEvent) (mapFact encode rightEvent) leftEncoded rightEncoded
    (List.mem_map.mpr ⟨leftEvent, leftMember, rfl⟩)
    (List.mem_map.mpr ⟨rightEvent, rightMember, rfl⟩)
    leftName rightName (congrArg (List.map encode) sameArguments)

theorem injective_authentication_reflects
    (safe : InjectiveAuthentication commit running (encodeTrace trace)) :
    InjectiveAuthentication commit running trace :=
  ⟨authentication_reflects safe.1, unique_commit_reflects safe.2⟩

theorem target_injective_authentication_transfers (checked : checkB source target = true)
    (safe : TargetSafe target publicNames (InjectiveAuthentication commit running)) :
    SourceSafe source publicNames (InjectiveAuthentication commit running) := by
  intro trace final run
  exact injective_authentication_reflects
    (target_safety_transfers checked safe trace final run)

def SourceSecret (rules : List SourceRule) (publicNames : List Nat) (secret : SurfaceTerm) : Prop :=
  ∀ trace final, SourceRun rules publicNames (initialState SurfaceTerm) trace final →
    ¬ SourceDY publicNames final.knowledge secret

def TargetSecret (rules : List TargetRule) (publicNames : List Nat) (secret : TamTerm) : Prop :=
  ∀ trace final, TargetRun rules publicNames (initialState TamTerm) trace final →
    ¬ TargetDY publicNames final.knowledge secret

theorem target_secrecy_transfers (checked : checkB source target = true)
    (secret : SurfaceTerm) (safe : TargetSecret target publicNames (encode secret)) :
    SourceSecret source publicNames secret := by
  intro trace final run sourceAttack
  exact safe (encodeTrace trace) (encodeState final)
    (checked_finite_trace_simulation checked run) (adversary_derivation_preserved sourceAttack)

/- A separately checked registration schema, not an assumption that arbitrary
Pk facts are authentic. Identity is the complete fact signature plus owner;
Python must bind those numeric identities to the source key declaration. -/
structure Registration where
  setupRule : Nat
  owner : Nat
  binder : Nat
  privateSig : TamFactSig
  publicSig : TamFactSig
  deriving DecidableEq, Repr

def registeredPrivate (registration : Registration) (material : SurfaceTerm) : Fact SurfaceTerm :=
  ⟨registration.privateSig, [.atom registration.owner, material]⟩

def registeredPublic (registration : Registration) (material : SurfaceTerm) : Fact SurfaceTerm :=
  ⟨registration.publicSig, [.atom registration.owner, .app1 0 material]⟩

def RegistrationValid (rules : List SourceRule) (registration : Registration) : Prop :=
  registration.privateSig ≠ registration.publicSig ∧
  registration.privateSig.arity = 2 ∧ registration.publicSig.arity = 2 ∧
  registration.privateSig.persistent = true ∧ registration.publicSig.persistent = true ∧
  registration.privateSig.kind = .ordinary ∧ registration.publicSig.kind = .ordinary ∧
  (∃ rule ∈ rules, rule.ruleId = registration.setupRule ∧
    registeredPublic registration (.var registration.binder .fresh) ∈ rule.persistentConclusions) ∧
  ∀ rule ∈ rules, ∀ fact ∈ rule.persistentConclusions,
    fact.signature = registration.publicSig →
    rule.ruleId = registration.setupRule ∧ registration.binder ∈ rule.freshBinders ∧
    fact = registeredPublic registration (.var registration.binder .fresh) ∧
    registeredPrivate registration (.var registration.binder .fresh) ∈ rule.persistentConclusions

instance (rules : List SourceRule) (registration : Registration) :
    Decidable (RegistrationValid rules registration) := by
  unfold RegistrationValid
  infer_instance

def registrationCheckB (rules : List SourceRule) (registration : Registration) : Bool :=
  decide (RegistrationValid rules registration)

theorem registrationCheckB_sound (checked : registrationCheckB rules registration = true) :
    RegistrationValid rules registration := of_decide_eq_true checked

theorem assigned_fresh_binder (assignment : AssignsFresh ρ SurfaceTerm.atom binders names)
    (member : binder ∈ binders) : ∃ name ∈ names, ρ binder = .atom name := by
  induction assignment with
  | nil => simp at member
  | cons same _ ih =>
    rcases List.mem_cons.mp member with rfl | rest
    · exact ⟨_, by simp, same⟩
    · obtain ⟨name, present, value⟩ := ih rest
      exact ⟨name, List.mem_cons_of_mem _ present, value⟩

/-- Reachable Pk material was freshly allocated and the corresponding Ltk is
still present. This says neither that Ltk is secret nor that a signature was
honestly produced, and permits repeated registration with different names. -/
def RegisteredPair (registration : Registration) (publicNames : List Nat)
    (state : SourceState) (fact : Fact SurfaceTerm) : Prop :=
  ∃ name, name ∈ state.usedNames ∧ name ∉ publicNames ∧
    fact = registeredPublic registration (.atom name) ∧
    registeredPrivate registration (.atom name) ∈ state.persistent

theorem step_registered_pair (valid : RegistrationValid rules registration)
    (step : SourceStep rules publicNames before events after)
    (old : ∀ fact ∈ before.persistent, fact.signature = registration.publicSig →
      RegisteredPair registration publicNames before fact) :
    ∀ fact ∈ after.persistent, fact.signature = registration.publicSig →
      RegisteredPair registration publicNames after fact := by
  have producers := valid.2.2.2.2.2.2.2.2
  cases step with
  | fire rule ρ before remainder names member linear persistent guards inputs ground assignment distinct unused =>
    intro fact present signature
    rcases List.mem_append.mp present with added | earlier
    · obtain ⟨template, templateMember, instantiated⟩ := List.mem_map.mp added
      have templateSignature : template.signature = registration.publicSig := by
        rw [← instantiated] at signature
        exact signature
      obtain ⟨_, binderMember, templateEq, companion⟩ := producers rule member template templateMember templateSignature
      obtain ⟨name, allocated, value⟩ := assigned_fresh_binder assignment binderMember
      refine ⟨name, List.mem_append_left _ allocated, (unused name allocated).2, ?_, ?_⟩
      · rw [← instantiated, templateEq]
        simp [instFact, mapFact, registeredPublic, substitute, value]
      · apply List.mem_append_left
        have mapped : instFact ρ (registeredPrivate registration (.var registration.binder .fresh)) ∈
            rule.persistentConclusions.map (instFact ρ) := List.mem_map.mpr ⟨_, companion, rfl⟩
        simpa [instFact, mapFact, registeredPrivate, substitute, value] using mapped
    · obtain ⟨name, allocated, notPublic, same, companion⟩ := old fact earlier signature
      exact ⟨name, List.mem_append_right _ allocated, notPublic, same,
        List.mem_append_right _ companion⟩
  | attackerFresh before name unused notPublic =>
    intro fact present signature
    obtain ⟨material, allocated, privateName, same, companion⟩ := old fact present signature
    exact ⟨material, List.mem_cons_of_mem _ allocated, privateName, same, companion⟩

theorem run_registered_pair (valid : RegistrationValid rules registration)
    (run : SourceRun rules publicNames before trace after)
    (old : ∀ fact ∈ before.persistent, fact.signature = registration.publicSig →
      RegisteredPair registration publicNames before fact) :
    ∀ fact ∈ after.persistent, fact.signature = registration.publicSig →
      RegisteredPair registration publicNames after fact := by
  induction run with
  | nil => exact old
  | cons step _ ih => exact ih (step_registered_pair valid step old)

theorem checked_initial_registered_pair (checked : registrationCheckB rules registration = true)
    (run : SourceRun rules publicNames (initialState SurfaceTerm) trace after)
    (present : fact ∈ after.persistent) (signature : fact.signature = registration.publicSig) :
    RegisteredPair registration publicNames after fact :=
  run_registered_pair (registrationCheckB_sound checked) run
    (by simp [initialState]) fact present signature

end SylphTRFormal.CanonicalTraceV3

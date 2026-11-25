import SylphTRFormal.AdversaryV4

/-! Bidirectional finite executions for the signing algebra and an explicit
multiset-rewriting core. This module does not interpret the action DSL and
does not identify this core with the official Tamarin MSR implementation.
Rules retain complete ordered argument vectors and event batches. -/
namespace SylphTRFormal.CanonicalTraceV4
open MessageTheoryV4 AdversaryV4

structure Fact (α : Type) where
  signature : TamFactSig
  arguments : List α
  deriving DecidableEq, Repr

def mapFact (f : α → β) (x : Fact α) : Fact β := ⟨x.signature, x.arguments.map f⟩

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
  equalities : List (α × α)
  deriving DecidableEq, Repr

def mapRule (f : α → β) (r : Rule α) : Rule β :=
  ⟨r.ruleId, r.linearPremises.map (mapFact f), r.persistentPremises.map (mapFact f),
    r.linearConclusions.map (mapFact f), r.persistentConclusions.map (mapFact f),
    r.events.map (mapFact f), r.freshBinders, r.inputs.map f, r.outputs.map f,
    r.equalities.map (fun (x, y) => (f x, f y))⟩

structure State (α : Type) where
  linear : List (Fact α)
  persistent : List (Fact α)
  knowledge : List α
  usedNames : List Nat
  deriving DecidableEq, Repr

def mapState (f : α → β) (s : State α) : State β :=
  ⟨s.linear.map (mapFact f), s.persistent.map (mapFact f), s.knowledge.map f, s.usedNames⟩

def initialState (α : Type) : State α := ⟨[], [], [], []⟩
def instFact (a : Algebra α) (ρ : Nat → α) := mapFact (a.instantiate ρ)

inductive AssignsFresh (ρ : Nat → α) (nameValue : Nat → α) : List Nat → List Nat → Prop
  | nil : AssignsFresh ρ nameValue [] []
  | cons : ρ binder = nameValue name → AssignsFresh ρ nameValue binders names →
      AssignsFresh ρ nameValue (binder :: binders) (name :: names)

/- Fresh names are a distinct sort of constant. Honest and adversarial fresh
allocation share one used-name ledger. All premises use one ground substitution.
Persistent facts use membership; linear facts use permutation with multiplicity.
Equality is modulo the independently defined nested signing normalizers. -/
inductive Step (a : Algebra α) (rules : List (Rule α)) :
    State α → List (Fact α) → State α → Prop
  | fire (rule : Rule α) (ρ : Nat → α) (before : State α)
      (remainder : List (Fact α)) (freshNames : List Nat)
      (member : rule ∈ rules)
      (linear : before.linear.Perm (rule.linearPremises.map (instFact a ρ) ++ remainder))
      (persistent : ∀ fact ∈ rule.persistentPremises, instFact a ρ fact ∈ before.persistent)
      (guards : ∀ pair ∈ rule.equalities,
        a.equal (a.instantiate ρ pair.1) (a.instantiate ρ pair.2))
      (inputs : ∀ term ∈ rule.inputs, DY a before.knowledge (a.instantiate ρ term))
      (ground : ∀ binder, a.ground (ρ binder))
      (assignment : AssignsFresh ρ a.freshName rule.freshBinders freshNames)
      (distinct : freshNames.Nodup)
      (unused : ∀ name ∈ freshNames, name ∉ before.usedNames) :
      Step a rules before (rule.events.map (instFact a ρ))
        ⟨rule.linearConclusions.map (instFact a ρ) ++ remainder,
         rule.persistentConclusions.map (instFact a ρ) ++ before.persistent,
         rule.outputs.map (a.instantiate ρ) ++ before.knowledge,
         freshNames ++ before.usedNames⟩
  | attackerFresh (before : State α) (name : Nat) (unused : name ∉ before.usedNames) :
      Step a rules before []
        ⟨before.linear, before.persistent, a.freshName name :: before.knowledge,
         name :: before.usedNames⟩

theorem fact_instantiation_commutes {α β : Type} {a : Algebra α} {b : Algebra β}
    {f : α → β} (h : Hom a b f) (ρ : Nat → α) (fact : Fact α) :
    instFact b (fun n => f (ρ n)) (mapFact f fact) = mapFact f (instFact a ρ fact) := by
  cases fact
  simp only [instFact, mapFact, List.map_map, Function.comp_def, h.instantiate]

theorem map_assignment (h : Hom a b f) (assigned : AssignsFresh ρ a.freshName binders names) :
    AssignsFresh (fun n => f (ρ n)) b.freshName binders names := by
  induction assigned with
  | nil => exact .nil
  | cons same _ ih => exact .cons (by rw [same, h.freshName]) ih

theorem map_step (h : Hom a b f) (step : Step a rules before events after) :
    Step b (rules.map (mapRule f)) (mapState f before)
      (events.map (mapFact f)) (mapState f after) := by
  cases step with
  | fire rule ρ before remainder freshNames member linear persistent guards inputs ground assignment distinct unused =>
    have targetLinear : (mapState f before).linear.Perm
        ((mapRule f rule).linearPremises.map (instFact b (fun n => f (ρ n))) ++
          remainder.map (mapFact f)) := by
      simpa only [mapState, mapRule, List.map_append, List.map_map, Function.comp_def,
        fact_instantiation_commutes h] using linear.map (mapFact f)
    have targetPersistent : ∀ fact ∈ (mapRule f rule).persistentPremises,
        instFact b (fun n => f (ρ n)) fact ∈ (mapState f before).persistent := by
      intro fact mem
      change fact ∈ rule.persistentPremises.map (mapFact f) at mem
      obtain ⟨src, sourceMem, rfl⟩ := List.mem_map.mp mem
      rw [fact_instantiation_commutes h]
      exact List.mem_map.mpr ⟨instFact a ρ src, persistent _ sourceMem, rfl⟩
    have targetGuards : ∀ pair ∈ (mapRule f rule).equalities,
        b.equal (b.instantiate (fun n => f (ρ n)) pair.1)
          (b.instantiate (fun n => f (ρ n)) pair.2) := by
      intro pair mem
      change pair ∈ rule.equalities.map (fun (x, y) => (f x, f y)) at mem
      obtain ⟨⟨x, y⟩, sourceMem, rfl⟩ := List.mem_map.mp mem
      simpa only [h.instantiate] using (h.equal _ _).mpr (guards _ sourceMem)
    have targetInputs : ∀ term ∈ (mapRule f rule).inputs,
        DY b (mapState f before).knowledge (b.instantiate (fun n => f (ρ n)) term) := by
      intro term mem
      change term ∈ rule.inputs.map f at mem
      obtain ⟨src, sourceMem, rfl⟩ := List.mem_map.mp mem
      rw [h.instantiate]
      exact map_deduction h (inputs _ sourceMem)
    have fired := Step.fire (a := b) (rules := rules.map (mapRule f)) (mapRule f rule)
      (fun n => f (ρ n)) (mapState f before) (remainder.map (mapFact f)) freshNames
      (List.mem_map.mpr ⟨rule, member, rfl⟩) targetLinear targetPersistent targetGuards
      targetInputs (fun n => (h.ground _).mpr (ground n)) (map_assignment h assignment) distinct unused
    simpa only [mapRule, mapState, List.map_append, List.map_map, Function.comp_def,
      fact_instantiation_commutes h, h.instantiate] using fired
  | attackerFresh before name unused =>
    simpa only [mapState, List.map_cons, List.map_nil, h.freshName] using
      Step.attackerFresh (a := b) (rules := rules.map (mapRule f)) (mapState f before) name unused

inductive Run (a : Algebra α) (rules : List (Rule α)) :
    State α → List (List (Fact α)) → State α → Prop
  | nil (state) : Run a rules state [] state
  | cons : Step a rules before events middle → Run a rules middle trace after →
      Run a rules before (events :: trace) after

/- A persistent premise remains available after a step and after any finite
run. This states preservation of the persistent store, not re-executability of
an entire rule: linear inputs, fresh names and other guards are still required.
It applies to the explicit core above, not an unproved identification with the
official Tamarin implementation. -/
theorem persistent_step_preserves (step : Step a rules before events after)
    (member : fact ∈ before.persistent) : fact ∈ after.persistent := by
  cases step with
  | fire rule ρ before remainder freshNames _ _ _ _ _ _ _ _ _ =>
    exact List.mem_append_right _ member
  | attackerFresh => exact member

theorem persistent_run_preserves (run : Run a rules before trace after)
    (member : fact ∈ before.persistent) : fact ∈ after.persistent := by
  induction run with
  | nil => exact member
  | cons step _ ih => exact ih (persistent_step_preserves step member)

theorem persistent_read_remains {premises : List (Fact α)} (step : Step a rules before events after)
    (available : ∀ fact ∈ premises, instFact a ρ fact ∈ before.persistent) :
    ∀ fact ∈ premises, instFact a ρ fact ∈ after.persistent := by
  intro fact member
  exact persistent_step_preserves step (available fact member)

def mapTrace (f : α → β) := List.map (List.map (mapFact f))

theorem map_run (h : Hom a b f) (run : Run a rules before trace after) :
    Run b (rules.map (mapRule f)) (mapState f before) (mapTrace f trace) (mapState f after) := by
  induction run with
  | nil state => exact .nil _
  | cons step _ ih => exact .cons (map_step h step) ih

@[simp] theorem fact_roundtrip (x : Fact MessageTheoryV4.Term) : mapFact decode (mapFact encode x) = x := by
  cases x; simp [mapFact, List.map_map, Function.comp_def]

@[simp] theorem rule_roundtrip (r : Rule MessageTheoryV4.Term) : mapRule decode (mapRule encode r) = r := by
  cases r
  simp [mapRule, List.map_map, Function.comp_def]

@[simp] theorem state_roundtrip (s : State MessageTheoryV4.Term) : mapState decode (mapState encode s) = s := by
  cases s
  simp [mapState, List.map_map, Function.comp_def]

@[simp] theorem trace_roundtrip (t : List (List (Fact MessageTheoryV4.Term))) :
    mapTrace decode (mapTrace encode t) = t := by
  simp [mapTrace, List.map_map, Function.comp_def]

@[simp] theorem target_fact_roundtrip (x : Fact TargetTerm) :
    mapFact encode (mapFact decode x) = x := by
  cases x; simp [mapFact, List.map_map, Function.comp_def]

@[simp] theorem target_state_roundtrip (s : State TargetTerm) :
    mapState encode (mapState decode s) = s := by
  cases s; simp [mapState, List.map_map, Function.comp_def]

@[simp] theorem target_trace_roundtrip (t : List (List (Fact TargetTerm))) :
    mapTrace encode (mapTrace decode t) = t := by
  simp [mapTrace, List.map_map, Function.comp_def]

theorem step_corresponds (rules : List (Rule MessageTheoryV4.Term)) (before after : State MessageTheoryV4.Term)
    (events : List (Fact MessageTheoryV4.Term)) :
    Step targetAlgebra (rules.map (mapRule encode)) (mapState encode before)
      (events.map (mapFact encode)) (mapState encode after) ↔
    Step sourceAlgebra rules before events after := by
  constructor
  · intro h
    simpa [List.map_map, Function.comp_def] using map_step decode_hom h
  · exact map_step encode_hom

theorem finite_trace_corresponds (rules : List (Rule MessageTheoryV4.Term)) (before after : State MessageTheoryV4.Term)
    (trace : List (List (Fact MessageTheoryV4.Term))) :
    Run targetAlgebra (rules.map (mapRule encode)) (mapState encode before)
      (mapTrace encode trace) (mapState encode after) ↔
    Run sourceAlgebra rules before trace after := by
  constructor
  · intro h
    simpa [List.map_map, Function.comp_def] using map_run decode_hom h
  · exact map_run encode_hom

/- The backward theorem quantifies over arbitrary target traces and states,
not just a premise saying they already lie in the encoder's image. -/
theorem target_run_reflects (rules : List (Rule MessageTheoryV4.Term))
    (run : Run targetAlgebra (rules.map (mapRule encode)) before trace after) :
    Run sourceAlgebra rules (mapState decode before) (mapTrace decode trace) (mapState decode after) := by
  simpa [List.map_map, Function.comp_def] using map_run decode_hom run

def checkB (source : List (Rule MessageTheoryV4.Term)) (target : List (Rule TargetTerm)) : Bool :=
  decide (target = source.map (mapRule encode))

theorem checkB_sound (h : checkB source target = true) : target = source.map (mapRule encode) :=
  of_decide_eq_true h

theorem checked_finite_trace_corresponds (h : checkB source target = true)
    (before after : State MessageTheoryV4.Term) (trace : List (List (Fact MessageTheoryV4.Term))) :
    Run targetAlgebra target (mapState encode before) (mapTrace encode trace) (mapState encode after) ↔
    Run sourceAlgebra source before trace after := by
  rw [checkB_sound h]; exact finite_trace_corresponds _ _ _ _

theorem reachable_trace_equivalence (h : checkB source target = true)
    (trace : List (List (Fact TargetTerm))) :
    (∃ after, Run targetAlgebra target (initialState _) trace after) ↔
    ∃ sourceTrace after, Run sourceAlgebra source (initialState _) sourceTrace after ∧
      mapTrace encode sourceTrace = trace := by
  rw [checkB_sound h]
  constructor
  · rintro ⟨after, run⟩
    exact ⟨mapTrace decode trace, mapState decode after,
      target_run_reflects source run, target_trace_roundtrip trace⟩
  · rintro ⟨sourceTrace, after, run, rfl⟩
    exact ⟨mapState encode after, map_run encode_hom run⟩

theorem trace_batch_lengths_preserved (trace : List (List (Fact MessageTheoryV4.Term))) :
    (mapTrace encode trace).map List.length = trace.map List.length := by
  simp [mapTrace, List.map_map, Function.comp_def]

end SylphTRFormal.CanonicalTraceV4

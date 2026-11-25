import SylphTRFormal.RegistryProvenanceV6

/-! Source transactions with declared state, fresh allocation and paired-key
setup. This extends the V5 source interpreter; it does not treat target rules
as source instructions. Full JSON mapping, carried verification capabilities,
compromise/encryption and official prover semantics remain separate duties. -/
namespace SylphTRFormal.SourceStatefulV6
open CanonicalTraceV4 MessageTheoryV4 AdversaryV4
open WorldEquivalenceV6

instance decidableEquality (left right : MessageTheoryV4.Term) : Decidable (EqualModulo left right) :=
  inferInstanceAs (Decidable (normalize left = normalize right))

structure StateDecl where
  reference : Nat
  owner : Nat
  access : List Nat
  signature : TamFactSig
  fields : List Nat
  deriving DecidableEq, Repr

inductive Op where
  | core (operation : SourceAtomicV5.Op)
  | fresh (creator reference binder : Nat)
  | read (state : Nat) (consume : Bool) (bindings : List (Nat × Nat))
  | create (state : Nat)
  | register (privateRef publicRef binder : Nat) (event : TamFactSig)
  deriving DecidableEq, Repr

structure Program where
  base : SourceAtomicV5.Program
  states : List StateDecl
  operations : List Op
  completion : Bool
  deriving DecidableEq, Repr

structure Effect where
  core : SourceAtomicV5.Effect := {}
  linearPremises : List (Fact MessageTheoryV4.Term) := []
  linearConclusions : List (Fact MessageTheoryV4.Term) := []
  persistentConclusions : List (Fact MessageTheoryV4.Term) := []
  freshBinders : List Nat := []
  deriving DecidableEq, Repr

def lookupState (p : Program) (reference : Nat) : Option StateDecl :=
  p.states.find? (fun state => state.reference == reference)

def freshDeclarations (p : Program) : List Nat :=
  p.operations.flatMap fun op => match op with
    | .fresh _ _ binder | .register _ _ binder _ => [binder]
    | _ => []

def symbolic (p : Program) (binder : Nat) : MessageTheoryV4.Term :=
  .var binder (if binder ∈ freshDeclarations p then .fresh else .msg)

def evalOp (p : Program) (valuation : Nat → MessageTheoryV4.Term) (op : Op) (s : Effect) : Option Effect :=
  match op with
  | .core operation => (SourceAtomicV5.evalOp p.base valuation operation s.core).map (fun effect => {s with core := effect})
  | .fresh creator reference binder =>
    if creator != p.base.actor then none else
    some { s with
      core := {s.core with
        locals := (reference, valuation binder) :: s.core.locals
        verified := s.core.verified.filter (fun ref => ref != reference)}
      freshBinders := s.freshBinders ++ [binder] }
  | .read reference consume bindings => do
    let state ← lookupState p reference
    if !state.access.contains p.base.actor || consume == state.signature.persistent ||
        bindings.map Prod.fst != state.fields then none else do
      let locals := SourceAtomicV5.fill valuation bindings s.core.locals
      let fields ← SourceAtomicV5.readRefs locals state.fields
      let fact : Fact MessageTheoryV4.Term := ⟨state.signature, .publicName state.owner :: fields⟩
      if state.signature.persistent then
        return {s with core := {s.core with locals := locals, required := s.core.required ++ [fact]}}
      else return {s with core := {s.core with locals := locals}, linearPremises := s.linearPremises ++ [fact]}
  | .create reference => do
    let state ← lookupState p reference
    if !state.access.contains p.base.actor then none else do
      let fields ← SourceAtomicV5.readRefs s.core.locals state.fields
      let fact : Fact MessageTheoryV4.Term := ⟨state.signature, .publicName state.owner :: fields⟩
      if state.signature.persistent then
        return {s with persistentConclusions := s.persistentConclusions ++ [fact]}
      else return {s with linearConclusions := s.linearConclusions ++ [fact]}
  | .register privateRef publicRef binder event => do
    let privateKey ← SourceAtomicV5.lookupKey p.base.keys privateRef
    let publicKey ← SourceAtomicV5.lookupKey p.base.keys publicRef
    if privateKey.publicKey || !publicKey.publicKey || privateKey.owner != p.base.actor ||
        publicKey.owner != privateKey.owner || publicKey.identity != privateKey.reference then none else
    let material := valuation binder
    let owner := MessageTheoryV4.Term.publicName privateKey.owner
    return {s with
      core := {s.core with
        outputs := s.core.outputs ++ [.pk material]
        events := s.core.events ++ [⟨event, [owner]⟩]}
      persistentConclusions := s.persistentConclusions ++
        [⟨privateKey.signature, [owner, material]⟩, ⟨publicKey.signature, [owner, .pk material]⟩]
      freshBinders := s.freshBinders ++ [binder]}

def evalOps (p : Program) (valuation : Nat → MessageTheoryV4.Term) : List Op → Effect → Option Effect
  | [], s => some s
  | op :: rest, s =>
    if op = .core .terminate ∧ rest ≠ [] then none
    else (evalOp p valuation op s).bind (evalOps p valuation rest)

def evaluate (p : Program) (valuation : Nat → MessageTheoryV4.Term) : Option Effect :=
  (evalOps p valuation p.operations {core := SourceAtomicV5.initialEffect p.base}).bind fun effect =>
    if p.completion then evalOp p valuation (.core (.emit p.base.completion p.base.completionFields [])) effect
    else some effect

def lower (p : Program) := evaluate p (symbolic p)

def mapEffect (f : MessageTheoryV4.Term → MessageTheoryV4.Term) (effect : Effect) : Effect :=
  ⟨SourceAtomicV5.mapEffect f effect.core, effect.linearPremises.map (mapFact f),
    effect.linearConclusions.map (mapFact f), effect.persistentConclusions.map (mapFact f), effect.freshBinders⟩

theorem evalOp_substitution (p : Program) (valuation ρ : Nat → MessageTheoryV4.Term) (op) (effect) :
    evalOp p (fun n => substitute ρ (valuation n)) op (mapEffect (substitute ρ) effect) =
      (evalOp p valuation op effect).map (mapEffect (substitute ρ)) := by
  cases op with
  | core operation =>
    simp only [evalOp, mapEffect, SourceAtomicV5.evalOp_substitution]
    cases SourceAtomicV5.evalOp p.base valuation operation effect.core <;> rfl
  | fresh creator reference binder =>
    by_cases role : creator = p.base.actor
    · simp [evalOp, role, mapEffect, SourceAtomicV5.mapEffect, SourceAtomicV5.mapLocals]
    · simp [evalOp, role]
  | read reference consume bindings =>
    cases found : lookupState p reference with
    | none => simp [evalOp, found, Bind.bind, Option.bind]
    | some state =>
      simp only [evalOp, found, Option.bind_some, mapEffect]
      dsimp only [Bind.bind, Option.bind, Pure.pure]
      split
      · rfl
      · simp only [SourceAtomicV5.mapEffect, SourceAtomicV5.fill_map, SourceAtomicV5.readRefs_map]
        cases fields : SourceAtomicV5.readRefs (SourceAtomicV5.fill valuation bindings effect.core.locals) state.fields <;>
          cases persistent : state.signature.persistent <;>
          simp [fields, persistent, mapEffect, SourceAtomicV5.mapEffect, mapFact, substitute, List.map_append,
            Bind.bind, Option.bind, Pure.pure]
  | create reference =>
    cases found : lookupState p reference with
    | none => simp [evalOp, found, Bind.bind, Option.bind]
    | some state =>
      simp only [evalOp, found, Option.bind_some, mapEffect]
      dsimp only [Bind.bind, Option.bind, Pure.pure]
      split
      · rfl
      · simp only [SourceAtomicV5.mapEffect, SourceAtomicV5.readRefs_map]
        cases fields : SourceAtomicV5.readRefs effect.core.locals state.fields <;>
          cases persistent : state.signature.persistent <;>
          simp [fields, persistent, mapEffect, SourceAtomicV5.mapEffect, mapFact, substitute, List.map_append,
            Bind.bind, Option.bind, Pure.pure]
  | register privateRef publicRef binder event =>
    cases priv : SourceAtomicV5.lookupKey p.base.keys privateRef <;>
      cases pubKey : SourceAtomicV5.lookupKey p.base.keys publicRef <;>
      simp only [evalOp, priv, pubKey, mapEffect] <;>
      dsimp only [Bind.bind, Option.bind, Pure.pure]
    all_goals try rfl
    split
    · rfl
    · simp [mapEffect, SourceAtomicV5.mapEffect, mapFact, substitute, List.map_append]

theorem evalOps_substitution (p : Program) (valuation ρ : Nat → MessageTheoryV4.Term) (ops) (effect) :
    evalOps p (fun n => substitute ρ (valuation n)) ops (mapEffect (substitute ρ) effect) =
      (evalOps p valuation ops effect).map (mapEffect (substitute ρ)) := by
  induction ops generalizing effect with
  | nil => rfl
  | cons op rest ih =>
    simp only [evalOps]
    split
    · rfl
    · rw [evalOp_substitution]
      cases evalOp p valuation op effect <;> simp_all

theorem evaluate_lowering (p : Program) (ρ : Nat → MessageTheoryV4.Term) :
    evaluate p ρ = (lower p).map (mapEffect (substitute ρ)) := by
  have initial : mapEffect (substitute ρ) {core := SourceAtomicV5.initialEffect p.base} =
      ({core := SourceAtomicV5.initialEffect p.base} : Effect) := by
    simp [mapEffect, SourceAtomicV5.initialEffect, SourceAtomicV5.mapEffect, SourceAtomicV5.mapLocals, mapFact,
      substitute, List.map_map, Function.comp_def]
  have same : (fun n => substitute ρ (symbolic p n)) = ρ := by
    funext n; simp [symbolic, substitute]
  have h := evalOps_substitution p (symbolic p) ρ p.operations {core := SourceAtomicV5.initialEffect p.base}
  rw [same, initial] at h
  unfold lower
  simp only [evaluate]
  rw [h]
  cases evaluated : evalOps p (symbolic p) p.operations {core := SourceAtomicV5.initialEffect p.base} with
  | none => rfl
  | some effect =>
    cases completion : p.completion
    · rfl
    · simpa only [Option.map_some, Option.bind_some, completion, if_true, same] using
        evalOp_substitution p (symbolic p) ρ (.core (.emit p.base.completion p.base.completionFields [])) effect

def StatesValid (states : List StateDecl) : Prop :=
  states.Pairwise (fun a b => a.reference ≠ b.reference ∧ a.signature ≠ b.signature) ∧
  ∀ state ∈ states, state.signature.arity = state.fields.length + 1 ∧
    state.signature.kind = .ordinary ∧ state.fields.Nodup

instance (states) : Decidable (StatesValid states) := by unfold StatesValid; infer_instance

def Matches (p : Program) (effect : Effect) (target : Rule MessageTheoryV4.Term) : Prop :=
  target.ruleId = p.base.ruleId ∧
  effect.linearPremises.Perm target.linearPremises ∧
  effect.linearConclusions.Perm target.linearConclusions ∧
  effect.persistentConclusions.Perm target.persistentConclusions ∧
  effect.freshBinders.Perm target.freshBinders ∧
  SourceAtomicV5.SameMembers effect.core.required target.persistentPremises ∧
  effect.core.inputs.Perm target.inputs ∧ effect.core.outputs.Perm target.outputs ∧
  effect.core.events.Perm target.events ∧ effect.core.guards.Perm target.equalities

instance (p effect target) : Decidable (Matches p effect target) := by unfold Matches; infer_instance

def checkB (p : Program) (target : Rule MessageTheoryV4.Term) : Bool :=
  decide (p.base.operations = [] ∧ SourceAtomicV5.KeysValid p.base.keys ∧ StatesValid p.states) &&
  match lower p with
  | none => false
  | some effect => decide (Matches p effect target)

theorem checkB_sound (checked : checkB p target = true) :
    SourceAtomicV5.KeysValid p.base.keys ∧ StatesValid p.states ∧
      ∃ effect, lower p = some effect ∧ Matches p effect target := by
  simp only [checkB, Bool.and_eq_true, decide_eq_true_eq] at checked
  refine ⟨checked.1.2.1, checked.1.2.2, ?_⟩
  cases lowered : lower p with
  | none => simp [lowered] at checked
  | some effect => exact ⟨effect, rfl, by simpa [lowered] using checked.2⟩

def Admissible (valuation : Nat → MessageTheoryV4.Term) (before : State MessageTheoryV4.Term)
    (effect : Effect) (remainder : List (Fact MessageTheoryV4.Term)) (names : List Nat) : Prop :=
  SourceAtomicV5.Admissible valuation before effect.core ∧
  before.linear.Perm (effect.linearPremises.map SourceAtomicV5.normalizeFact ++ remainder) ∧
  AssignsFresh valuation MessageTheoryV4.Term.freshName effect.freshBinders names ∧
  names.Nodup ∧ ∀ name ∈ names, name ∉ before.usedNames

def resultState (before : State MessageTheoryV4.Term) (effect : Effect)
    (remainder : List (Fact MessageTheoryV4.Term)) (names : List Nat) : State MessageTheoryV4.Term :=
  ⟨effect.linearConclusions.map SourceAtomicV5.normalizeFact ++ remainder,
    effect.persistentConclusions.map SourceAtomicV5.normalizeFact ++ before.persistent,
    effect.core.outputs.map normalize ++ before.knowledge, names ++ before.usedNames⟩

def Execution (p : Program) (valuation : Nat → MessageTheoryV4.Term)
    (before : State MessageTheoryV4.Term) (events : List (Fact MessageTheoryV4.Term))
    (after : State MessageTheoryV4.Term) : Prop :=
  ∃ effect remainder names, evaluate p valuation = some effect ∧
    Admissible valuation before effect remainder names ∧
    events = effect.core.events.map SourceAtomicV5.normalizeFact ∧
    after = resultState before effect remainder names

theorem checked_execution_simulates (checked : checkB p target = true)
    (execution : Execution p valuation before events after) :
    ∃ targetEvents next, Step sourceAlgebra [target] before targetEvents next ∧
      events.Perm targetEvents ∧ Equivalent after next := by
  obtain ⟨_, _, effect, lowered, correspondence⟩ := checkB_sound checked
  obtain ⟨runtime, remainder, names, evaluated, ready, rfl, rfl⟩ := execution
  rw [evaluate_lowering, lowered] at evaluated
  cases Option.some.inj evaluated
  rcases correspondence with ⟨_, lp, lc, pc, fresh, persistent, inputs, outputs, actions, guards⟩
  have inst (fact : Fact MessageTheoryV4.Term) :
      instFact sourceAlgebra valuation fact = SourceAtomicV5.normalizeFact (mapFact (substitute valuation) fact) := by
    cases fact
    simp [instFact, sourceAlgebra, SourceAtomicV5.normalizeFact, mapFact, List.map_map, Function.comp_def]
  have functions : instFact sourceAlgebra valuation =
      fun fact => SourceAtomicV5.normalizeFact (mapFact (substitute valuation) fact) := funext inst
  have targetLinear : before.linear.Perm (target.linearPremises.map (instFact sourceAlgebra valuation) ++ remainder) := by
    have mapped := (lp.map (instFact sourceAlgebra valuation)).append_right remainder
    rw [functions] at mapped
    exact ready.2.1.trans (by simpa [mapEffect, List.map_map, Function.comp_def, functions] using mapped)
  have targetPersistent : ∀ fact ∈ target.persistentPremises,
      instFact sourceAlgebra valuation fact ∈ before.persistent := by
    intro fact member
    rw [inst]
    exact ready.1.2.1 _ (List.mem_map.mpr ⟨fact, persistent.2 _ member, rfl⟩)
  have targetInputs : ∀ message ∈ target.inputs,
      DY sourceAlgebra before.knowledge (sourceAlgebra.instantiate valuation message) := by
    intro message member
    exact ready.1.2.2.1 _ (List.mem_map.mpr ⟨message, inputs.mem_iff.mpr member, rfl⟩)
  have targetGuards : ∀ pair ∈ target.equalities,
      sourceAlgebra.equal (sourceAlgebra.instantiate valuation pair.1) (sourceAlgebra.instantiate valuation pair.2) := by
    intro pair member
    have guard := ready.1.2.2.2 _ (List.mem_map.mpr ⟨pair, guards.mem_iff.mpr member, rfl⟩)
    simpa [sourceAlgebra, EqualModulo] using guard
  obtain ⟨targetNames, assignment, namesPerm⟩ := fresh_assignment_permute fresh ready.2.2.1
  have distinct : targetNames.Nodup := namesPerm.nodup_iff.mp ready.2.2.2.1
  have unused : ∀ name ∈ targetNames, name ∉ before.usedNames := by
    intro name member; exact ready.2.2.2.2 name (namesPerm.mem_iff.mpr member)
  have fired := Step.fire (a := sourceAlgebra) (rules := [target]) target valuation before remainder targetNames
    (by simp) targetLinear targetPersistent targetGuards targetInputs ready.1.1 assignment distinct unused
  refine ⟨_, _, fired, ?_, ?_⟩
  · have mapped := actions.map (instFact sourceAlgebra valuation)
    rw [functions] at mapped
    simpa [mapEffect, SourceAtomicV5.mapEffect, List.map_map, Function.comp_def, functions] using mapped
  · refine ⟨?_, ?_, ?_, namesPerm.append_right before.usedNames⟩
    · have mapped := (lc.map (instFact sourceAlgebra valuation)).append_right remainder
      rw [functions] at mapped
      simpa [resultState, mapEffect, List.map_map, Function.comp_def, functions] using mapped
    · have mapped := (pc.map (instFact sourceAlgebra valuation)).append_right before.persistent
      rw [functions] at mapped
      simpa [resultState, mapEffect, List.map_map, Function.comp_def, functions] using mapped
    · simpa [resultState, mapEffect, SourceAtomicV5.mapEffect, sourceAlgebra, List.map_map, Function.comp_def] using
        (outputs.map (sourceAlgebra.instantiate valuation)).append_right before.knowledge

theorem checked_execution_in_candidate (checked : checkB p (mapRule decode target) = true)
    (member : target ∈ candidate) (execution : Execution p valuation before events after) :
    ∃ targetEvents next, Step targetAlgebra candidate (mapState encode before) targetEvents next ∧
      (events.map (mapFact encode)).Perm targetEvents ∧ Equivalent (mapState encode after) next := by
  obtain ⟨batch, next, fired, observations, world⟩ := checked_execution_simulates checked execution
  have inverse : mapRule encode (mapRule decode target) = target := by
    cases target; simp [mapRule, mapFact, List.map_map, Function.comp_def]
  have encoded := map_step encode_hom fired
  rw [List.map_cons, List.map_nil, inverse] at encoded
  refine ⟨batch.map (mapFact encode), mapState encode next,
    SourceAtomicV5.step_rule_mono ?_ encoded, observations.map (mapFact encode), equivalent_map encode world⟩
  intro rule singleton
  simpa only [List.mem_singleton.mp singleton] using member

inductive SourceStep (programs : List Program) :
    State MessageTheoryV4.Term → List (Fact MessageTheoryV4.Term) → State MessageTheoryV4.Term → Prop
  | block (program : Program) (member : program ∈ programs)
      (execution : Execution program valuation before events after) : SourceStep programs before events after
  | attackerFresh (before : State MessageTheoryV4.Term) (name : Nat) (unused : name ∉ before.usedNames) :
      SourceStep programs before []
        ⟨before.linear, before.persistent, .freshName name :: before.knowledge, name :: before.usedNames⟩

inductive SourceRun (programs : List Program) :
    State MessageTheoryV4.Term → List (List (Fact MessageTheoryV4.Term)) → State MessageTheoryV4.Term → Prop
  | nil (state) : SourceRun programs state [] state
  | cons : SourceStep programs before events middle → SourceRun programs middle trace after →
      SourceRun programs before (events :: trace) after

def Checked (programs : List Program) (candidate : List (Rule TargetTerm)) : Prop :=
  ∀ program ∈ programs, ∃ rule ∈ candidate, checkB program (mapRule decode rule) = true

theorem step_simulates (checked : Checked programs candidate)
    (same : Equivalent (mapState encode before) alternate)
    (step : SourceStep programs before events after) :
    ∃ batch next, Step targetAlgebra candidate alternate batch next ∧
      (events.map (mapFact encode)).Perm batch ∧ Equivalent (mapState encode after) next := by
  cases step with
  | block program member execution =>
    obtain ⟨rule, present, valid⟩ := checked program member
    obtain ⟨batch, next, fired, observations, world⟩ := checked_execution_in_candidate valid present execution
    obtain ⟨rebased, actual, related⟩ := step_rebase same fired
    exact ⟨batch, rebased, actual, observations, equivalent_trans world related⟩
  | attackerFresh before name unused =>
    have fired := Step.attackerFresh (a := targetAlgebra) (rules := candidate) (mapState encode before) name unused
    obtain ⟨next, actual, related⟩ := step_rebase same fired
    exact ⟨[], next, actual, .refl _, related⟩

theorem finite_run_simulates (checked : Checked programs candidate)
    (same : Equivalent (mapState encode before) alternate)
    (run : SourceRun programs before trace after) :
    ∃ targetTrace next, Run targetAlgebra candidate alternate targetTrace next ∧
      BatchEquivalent (mapTrace encode trace) targetTrace ∧ Equivalent (mapState encode after) next := by
  induction run generalizing alternate with
  | nil state => exact ⟨[], alternate, .nil _, .nil, same⟩
  | cons step _ ih =>
    obtain ⟨batch, middle, fired, observations, world⟩ := step_simulates checked same step
    obtain ⟨rest, next, remaining, trace, final⟩ := ih world
    exact ⟨batch :: rest, next, .cons fired remaining, .cons observations trace, final⟩

end SylphTRFormal.SourceStatefulV6

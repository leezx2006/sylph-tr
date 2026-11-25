import SylphTRFormal.CanonicalTraceV4

/-! Source operations for a complete, stateless signature atomic block.
The interpreter consumes references and declared key identities, rather than
precomputed target expressions. Symbolic execution is the pure Lean lowering.
Receive premises and registered-key premises are checked at the atomic boundary.
Fresh allocation, state operations, scheduling and official Tamarin semantics
are outside this module. Event batches retain multiplicity and ordered arguments;
only their serialization order may differ. No security premise is manufactured.
-/
namespace SylphTRFormal.SourceAtomicV5
open MessageTheoryV4 AdversaryV4 CanonicalTraceV4

structure Key where
  reference : Nat
  owner : Nat
  identity : Nat
  publicKey : Bool
  signature : TamFactSig
  deriving DecidableEq, Repr

def lookupKey (keys : List Key) (ref : Nat) : Option Key :=
  keys.find? (fun key => key.reference == ref)

def lookup : List (Nat × MessageTheoryV4.Term) → Nat → Option MessageTheoryV4.Term
  | [], _ => none
  | (ref, value) :: rest, wanted => if ref = wanted then some value else lookup rest wanted

def readRefs (locals : List (Nat × MessageTheoryV4.Term)) : List Nat → Option (List MessageTheoryV4.Term)
  | [] => some []
  | ref :: rest => do return (← lookup locals ref) :: (← readRefs locals rest)

def pack : List MessageTheoryV4.Term → Option MessageTheoryV4.Term
  | [] => none
  | [value] => some value
  | value :: second :: rest => (pack (second :: rest)).map (.pair value)

inductive Op where
  | receive (receiver : Nat) (fields : List (Nat × Nat))
  | build (output : Nat) (fields : List Nat)
  | sign (keyRef binder message output : Nat)
  | verify (keyRef binder signature message output : Nat)
  | compare (left right : Nat)
  | emit (signature : TamFactSig) (fields verified : List Nat)
  | send (sender : Nat) (fields : List Nat)
  | terminate
  deriving DecidableEq, Repr

structure Effect where
  locals : List (Nat × MessageTheoryV4.Term) := []
  required : List (Fact MessageTheoryV4.Term) := []
  inputs : List MessageTheoryV4.Term := []
  outputs : List MessageTheoryV4.Term := []
  events : List (Fact MessageTheoryV4.Term) := []
  guards : List (MessageTheoryV4.Term × MessageTheoryV4.Term) := []
  verified : List Nat := []
  deriving DecidableEq, Repr

structure Program where
  ruleId : Nat
  actor : Nat
  keys : List Key
  equality : TamFactSig
  publicValues : List (Nat × Nat)
  operations : List Op
  completion : TamFactSig
  completionFields : List Nat
  deriving DecidableEq, Repr

def fill (valuation : Nat → MessageTheoryV4.Term) :
    List (Nat × Nat) → List (Nat × MessageTheoryV4.Term) → List (Nat × MessageTheoryV4.Term)
  | [], locals => locals
  | (ref, binder) :: rest, locals =>
      fill valuation rest (if (lookup locals ref).isSome then locals else (ref, valuation binder) :: locals)

def evalOp (p : Program) (valuation : Nat → MessageTheoryV4.Term) (op : Op) (s : Effect) : Option Effect :=
  match op with
  | .receive receiver fields =>
      if receiver != p.actor then none else do
        let locals := fill valuation fields s.locals
        let message ← pack (← readRefs locals (fields.map Prod.fst))
        return { s with locals := locals, inputs := s.inputs ++ [message] }
  | .build output fields => do
      let message ← pack (← readRefs s.locals fields)
      return { s with
        locals := (output, message) :: s.locals
        verified := s.verified.filter (fun ref => ref != output) }
  | .sign keyRef binder message output => do
      let key ← lookupKey p.keys keyRef
      if key.publicKey || key.owner != p.actor then none else do
        let message ← lookup s.locals message
        let material := valuation binder
        return { s with
          locals := (output, .sign message material) :: s.locals
          required := s.required ++ [⟨key.signature, [.publicName key.owner, material]⟩]
          verified := s.verified.filter (fun ref => ref != output) }
  | .verify keyRef binder signature message output => do
      let key ← lookupKey p.keys keyRef
      if !key.publicKey then none else do
        let signature ← lookup s.locals signature
        let message ← lookup s.locals message
        let result := MessageTheoryV4.Term.verify signature message (valuation binder)
        return { s with
          locals := (output, result) :: s.locals
          required := s.required ++ [⟨key.signature, [.publicName key.owner, valuation binder]⟩]
          events := s.events ++ [⟨p.equality, [result, .truth]⟩]
          guards := s.guards ++ [(result, .truth)]
          verified := output :: s.verified.filter (fun ref => ref != output) }
  | .compare left right => do
      let left ← lookup s.locals left
      let right ← lookup s.locals right
      return { s with
        events := s.events ++ [⟨p.equality, [left, right]⟩]
        guards := s.guards ++ [(left, right)] }
  | .emit signature fields verified =>
      if !(verified.all (fun ref => s.verified.contains ref)) then none else do
        let arguments ← readRefs s.locals fields
        return { s with events := s.events ++ [⟨signature, arguments⟩] }
  | .send sender fields =>
      if sender != p.actor then none else do
        let message ← pack (← readRefs s.locals fields)
        return { s with outputs := s.outputs ++ [message] }
  | .terminate => some s

def evalOps (p : Program) (valuation : Nat → MessageTheoryV4.Term) : List Op → Effect → Option Effect
  | [], s => some s
  | op :: rest, s =>
      if op = .terminate ∧ rest ≠ [] then none
      else (evalOp p valuation op s).bind (evalOps p valuation rest)

def initialEffect (p : Program) : Effect :=
  { locals := p.publicValues.map (fun (ref, atom) => (ref, .publicName atom)) }

def evaluate (p : Program) (valuation : Nat → MessageTheoryV4.Term) : Option Effect :=
  (evalOps p valuation p.operations (initialEffect p)).bind
    (evalOp p valuation (.emit p.completion p.completionFields []))

def symbolic (binder : Nat) : MessageTheoryV4.Term := .var binder .msg

def lower (p : Program) : Option Effect := evaluate p symbolic

def mapLocals (f : MessageTheoryV4.Term → MessageTheoryV4.Term) :
    List (Nat × MessageTheoryV4.Term) → List (Nat × MessageTheoryV4.Term) :=
  List.map (fun (ref, value) => (ref, f value))

def mapEffect (f : MessageTheoryV4.Term → MessageTheoryV4.Term) (s : Effect) : Effect :=
  ⟨mapLocals f s.locals, s.required.map (mapFact f), s.inputs.map f, s.outputs.map f,
    s.events.map (mapFact f), s.guards.map (fun (a, b) => (f a, f b)), s.verified⟩

theorem lookup_map (f : MessageTheoryV4.Term → MessageTheoryV4.Term) (locals) (ref) :
    lookup (mapLocals f locals) ref = (lookup locals ref).map f := by
  induction locals with
  | nil => rfl
  | cons pair rest ih =>
    rcases pair with ⟨key, value⟩
    by_cases h : key = ref
    · simp [mapLocals, lookup, h]
    · simpa only [mapLocals, List.map_cons, lookup, h, if_false] using ih

theorem readRefs_map (f : MessageTheoryV4.Term → MessageTheoryV4.Term) (locals) (refs) :
    readRefs (mapLocals f locals) refs = (readRefs locals refs).map (List.map f) := by
  induction refs with
  | nil => rfl
  | cons ref rest ih =>
    simp only [readRefs, lookup_map, ih]
    cases lookup locals ref <;> cases readRefs locals rest <;> rfl

theorem pack_substitution (ρ : Nat → MessageTheoryV4.Term) (values) :
    pack (values.map (substitute ρ)) = (pack values).map (substitute ρ) := by
  induction values with
  | nil => rfl
  | cons value rest ih =>
    cases rest with
    | nil => rfl
    | cons second tail =>
      simp only [List.map_cons, pack] at ih ⊢
      rw [ih]
      cases pack (second :: tail) <;> rfl

theorem fill_map (f : MessageTheoryV4.Term → MessageTheoryV4.Term) (valuation) (fields) (locals) :
    fill (fun n => f (valuation n)) fields (mapLocals f locals) = mapLocals f (fill valuation fields locals) := by
  induction fields generalizing locals with
  | nil => rfl
  | cons pair rest ih =>
    rcases pair with ⟨ref, binder⟩
    simp only [fill, lookup_map, Option.isSome_map]
    cases h : (lookup locals ref).isSome
    · simpa [h, mapLocals] using ih ((ref, valuation binder) :: locals)
    · simpa [h] using ih locals

theorem evalOp_substitution (p : Program) (ρ : Nat → MessageTheoryV4.Term) (valuation) (op) (s) :
    evalOp p (fun n => substitute ρ (valuation n)) op (mapEffect (substitute ρ) s) =
      (evalOp p valuation op s).map (mapEffect (substitute ρ)) := by
  cases op with
  | receive receiver fields =>
    by_cases role : receiver = p.actor
    · simp only [evalOp, role, bne_self_eq_false, Bool.false_eq_true, if_false]
      simp only [mapEffect, fill_map, readRefs_map]
      cases h : readRefs (fill valuation fields s.locals) (fields.map Prod.fst) with
      | none => simp [h]
      | some values =>
        simp only [Option.map_some, Option.bind_some, pack_substitution]
        cases hp : pack values <;> simp [pack_substitution, hp, mapEffect, mapLocals, h]
    · simp [evalOp, role]
  | build output fields =>
    simp only [evalOp, mapEffect, readRefs_map]
    cases readRefs s.locals fields with
    | none => rfl
    | some values =>
      simp only [Option.map_some, Option.bind_some, pack_substitution]
      cases hp : pack values <;> simp [pack_substitution, hp, mapEffect, mapLocals]
  | sign keyRef binder message output =>
    cases h : lookupKey p.keys keyRef with
    | none => simp [evalOp, h]
    | some key =>
      by_cases blocked : key.publicKey = true ∨ key.owner ≠ p.actor
      · simp [evalOp, h, blocked]
      · cases hm : lookup s.locals message <;>
          (simp only [evalOp, h, Option.bind_some, mapEffect]
           simp only [lookup_map, hm]
           simp [blocked, mapEffect, mapLocals, mapFact, substitute, List.map_append])
  | verify keyRef binder signature message output =>
    cases h : lookupKey p.keys keyRef with
    | none => simp [evalOp, h]
    | some key =>
      by_cases blocked : key.publicKey = false
      · simp [evalOp, h, blocked]
      · cases hs : lookup s.locals signature <;> cases hm : lookup s.locals message <;>
          (simp only [evalOp, h, Option.bind_some, mapEffect]
           simp only [lookup_map, hs, hm]
           simp [blocked, mapEffect, mapLocals, mapFact, substitute, List.map_append])
  | compare left right =>
    simp only [evalOp, mapEffect, lookup_map]
    cases lookup s.locals left <;> cases lookup s.locals right <;>
      simp [mapEffect, mapLocals, mapFact, substitute, List.map_append]
  | emit signature fields verified =>
    cases guard : verified.all (fun ref => s.verified.contains ref) with
    | true =>
      simp only [evalOp, mapEffect, guard, Bool.not_true, Bool.false_eq_true, if_false, readRefs_map]
      cases readRefs s.locals fields <;>
        simp [mapEffect, mapLocals, mapFact, substitute, List.map_append]
    | false =>
      simp only [evalOp, mapEffect, guard, Bool.not_false]
      rfl
  | send sender fields =>
    by_cases role : sender = p.actor
    · simp only [evalOp, role, bne_self_eq_false, Bool.false_eq_true, if_false, mapEffect, readRefs_map]
      cases readRefs s.locals fields with
      | none => rfl
      | some values =>
        simp only [Option.map_some, Option.bind_some, pack_substitution]
        cases hp : pack values <;> simp [pack_substitution, hp, mapEffect]
    · simp [evalOp, role]
  | terminate => rfl

theorem evalOps_substitution (p : Program) (ρ : Nat → MessageTheoryV4.Term) (valuation) (ops) (s) :
    evalOps p (fun n => substitute ρ (valuation n)) ops (mapEffect (substitute ρ) s) =
      (evalOps p valuation ops s).map (mapEffect (substitute ρ)) := by
  induction ops generalizing s with
  | nil => rfl
  | cons op rest ih =>
    simp only [evalOps]
    split
    · rfl
    · rw [evalOp_substitution]
      cases evalOp p valuation op s <;> simp_all

theorem evaluate_lowering (p : Program) (ρ : Nat → MessageTheoryV4.Term) :
    evaluate p ρ = (lower p).map (mapEffect (substitute ρ)) := by
  have initial : mapEffect (substitute ρ) (initialEffect p) = initialEffect p := by
    simp [initialEffect, mapEffect, mapLocals, mapFact, substitute,
      List.map_map, Function.comp_def]
  have h := evalOps_substitution p ρ symbolic p.operations (initialEffect p)
  have same : (fun n => substitute ρ (symbolic n)) = ρ := rfl
  rw [same, initial] at h
  unfold lower
  simp only [evaluate]
  rw [h]
  cases evalOps p symbolic p.operations (initialEffect p) with
  | none => rfl
  | some effect =>
    simpa only [Option.map_some, Option.bind_some, same] using
      evalOp_substitution p ρ symbolic (.emit p.completion p.completionFields []) effect

def KeysValid (keys : List Key) : Prop :=
  keys.Pairwise (fun a b => a.reference ≠ b.reference) ∧
  (∀ key ∈ keys, key.signature.arity = 2 ∧ key.signature.persistent = true ∧
    key.signature.kind = .ordinary ∧
    (key.publicKey = false → key.identity = key.reference) ∧
    (key.publicKey = true → ∃ signing ∈ keys, signing.publicKey = false ∧
      signing.reference = key.identity ∧ signing.owner = key.owner)) ∧
  ∀ a ∈ keys, ∀ b ∈ keys, (a.publicKey ≠ b.publicKey ∨ a.identity ≠ b.identity) →
    a.signature ≠ b.signature

instance (keys) : Decidable (KeysValid keys) := by unfold KeysValid; infer_instance

def SameMembers (left right : List (Fact MessageTheoryV4.Term)) : Prop :=
  (∀ fact ∈ left, fact ∈ right) ∧ (∀ fact ∈ right, fact ∈ left)

instance (left right) : Decidable (SameMembers left right) := by unfold SameMembers; infer_instance

def Matches (p : Program) (e : Effect) (target : Rule MessageTheoryV4.Term) : Prop :=
  target.ruleId = p.ruleId ∧ target.linearPremises = [] ∧ target.linearConclusions = [] ∧
  target.persistentConclusions = [] ∧ target.freshBinders = [] ∧
  SameMembers e.required target.persistentPremises ∧ e.inputs.Perm target.inputs ∧
  e.outputs.Perm target.outputs ∧ e.events.Perm target.events ∧ e.guards.Perm target.equalities

instance (p e target) : Decidable (Matches p e target) := by unfold Matches; infer_instance

def checkB (p : Program) (target : Rule MessageTheoryV4.Term) : Bool :=
  decide (KeysValid p.keys) && match lower p with
    | none => false
    | some e => decide (Matches p e target)

theorem checkB_sound (checked : checkB p target = true) :
    KeysValid p.keys ∧ ∃ e, lower p = some e ∧ Matches p e target := by
  simp only [checkB, Bool.and_eq_true, decide_eq_true_eq] at checked
  refine ⟨checked.1, ?_⟩
  cases h : lower p with
  | none => simp [h] at checked
  | some e => exact ⟨e, rfl, by simpa [h] using checked.2⟩

theorem lookupKey_reference (found : lookupKey keys ref = some key) : key.reference = ref := by
  have h := List.find?_some found
  exact of_decide_eq_true h

theorem distinct_registered_signatures (valid : KeysValid keys)
    (aMem : a ∈ keys) (bMem : b ∈ keys)
    (identity : a.publicKey ≠ b.publicKey ∨ a.identity ≠ b.identity) : a.signature ≠ b.signature :=
  valid.2.2 a aMem b bMem identity

theorem signing_uses_source_reference
    (executed : evalOp p valuation (.sign keyRef binder message output) before = some after) :
    ∃ key value, lookupKey p.keys keyRef = some key ∧ key.reference = keyRef ∧
      key.publicKey = false ∧ key.owner = p.actor ∧ lookup before.locals message = some value ∧
      after.locals = (output, .sign value (valuation binder)) :: before.locals ∧
      after.required = before.required ++ [⟨key.signature, [.publicName key.owner, valuation binder]⟩] := by
  cases found : lookupKey p.keys keyRef with
  | none => simp [evalOp, found] at executed
  | some key =>
    cases kind : key.publicKey with
    | true => simp [evalOp, found, kind] at executed
    | false =>
      by_cases owner : key.owner = p.actor
      · cases value : lookup before.locals message with
        | none => simp [evalOp, found, kind, owner, value] at executed
        | some term =>
          have result : { before with
              locals := (output, .sign term (valuation binder)) :: before.locals
              required := before.required ++ [⟨key.signature, [.publicName key.owner, valuation binder]⟩]
              verified := before.verified.filter (fun ref => ref != output) } = after := by
            simpa [evalOp, found, kind, owner, value] using executed
          cases result
          exact ⟨key, term, rfl, lookupKey_reference found, kind, owner, rfl, rfl, rfl⟩
      · simp [evalOp, found, kind, owner] at executed

theorem emission_requires_verification
    (executed : evalOp p valuation (.emit signature fields verified) before = some after) :
    ∀ ref ∈ verified, ref ∈ before.verified := by
  have ready : verified.all (fun ref => before.verified.contains ref) = true := by
    cases decision : verified.all (fun ref => before.verified.contains ref) with
    | true => rfl
    | false => simp only [evalOp, decision, Bool.not_false] at executed; contradiction
  intro ref member
  simpa using (List.all_eq_true.mp ready) ref member

def normalizeFact := mapFact normalize

def Admissible (ρ : Nat → MessageTheoryV4.Term) (before : State MessageTheoryV4.Term) (e : Effect) : Prop :=
  (∀ binder, variables (ρ binder) = []) ∧
  (∀ fact ∈ e.required, normalizeFact fact ∈ before.persistent) ∧
  (∀ message ∈ e.inputs, DY sourceAlgebra before.knowledge (normalize message)) ∧
  ∀ pair ∈ e.guards, EqualModulo pair.1 pair.2

def resultState (before : State MessageTheoryV4.Term) (e : Effect) : State MessageTheoryV4.Term :=
  { before with knowledge := e.outputs.map normalize ++ before.knowledge }

def Execution (p : Program) (ρ : Nat → MessageTheoryV4.Term) (before : State MessageTheoryV4.Term)
    (events : List (Fact MessageTheoryV4.Term)) (after : State MessageTheoryV4.Term) : Prop :=
  ∃ e, evaluate p ρ = some e ∧ Admissible ρ before e ∧
    events = e.events.map normalizeFact ∧ after = resultState before e

def SameWorld {α : Type} (left right : State α) : Prop :=
  left.linear = right.linear ∧ left.persistent = right.persistent ∧
  left.usedNames = right.usedNames ∧ left.knowledge.Perm right.knowledge

/- This theorem connects source reference execution to an actual V4 rule.
It is not an assumption of a compiler simulation, and needs no TargetSafe.
Key and network prerequisites remain explicit reachable-world obligations. -/
theorem checked_execution_simulates (checked : checkB p target = true)
    (execution : Execution p ρ before events after) :
    ∃ targetEvents targetAfter, Step sourceAlgebra [target] before targetEvents targetAfter ∧
      events.Perm targetEvents ∧ SameWorld after targetAfter := by
  obtain ⟨_, e, lowered, correspondence⟩ := checkB_sound checked
  obtain ⟨runtime, evaluated, ready, rfl, rfl⟩ := execution
  rw [evaluate_lowering, lowered] at evaluated
  cases Option.some.inj evaluated
  rcases correspondence with ⟨ruleId, lp, lc, pc, fresh, persistent, inputs, outputs, actions, guards⟩
  have inst (fact : Fact MessageTheoryV4.Term) :
      instFact sourceAlgebra ρ fact = normalizeFact (mapFact (substitute ρ) fact) := by
    cases fact
    simp [instFact, sourceAlgebra, normalizeFact, mapFact, List.map_map, Function.comp_def]
  have targetPersistent : ∀ fact ∈ target.persistentPremises, instFact sourceAlgebra ρ fact ∈ before.persistent := by
    intro fact mem
    rw [inst]
    exact ready.2.1 _ (List.mem_map.mpr ⟨fact, persistent.2 _ mem, rfl⟩)
  have targetInputs : ∀ message ∈ target.inputs, DY sourceAlgebra before.knowledge (sourceAlgebra.instantiate ρ message) := by
    intro message mem
    exact ready.2.2.1 _ (List.mem_map.mpr ⟨message, inputs.mem_iff.mpr mem, rfl⟩)
  have targetGuards : ∀ pair ∈ target.equalities,
      sourceAlgebra.equal (sourceAlgebra.instantiate ρ pair.1) (sourceAlgebra.instantiate ρ pair.2) := by
    intro pair mem
    have h := ready.2.2.2 _ (List.mem_map.mpr ⟨pair, guards.mem_iff.mpr mem, rfl⟩)
    simpa [sourceAlgebra, EqualModulo] using h
  have fired := Step.fire (a := sourceAlgebra) (rules := [target]) target ρ before before.linear []
    (by simp) (by simp [lp]) targetPersistent targetGuards targetInputs ready.1
    (by simpa [fresh] using (AssignsFresh.nil (ρ := ρ) (nameValue := sourceAlgebra.freshName)))
    (by simp) (by simp)
  refine ⟨_, _, fired, ?_, ?_⟩
  · have mapped := actions.map (instFact sourceAlgebra ρ)
    have functions : instFact sourceAlgebra ρ = fun fact => normalizeFact (mapFact (substitute ρ) fact) := funext inst
    rw [functions] at mapped
    simpa only [mapEffect, List.map_map, Function.comp_def, functions] using mapped
  · refine ⟨by simp [resultState, lc], by simp [resultState, pc], by simp [resultState], ?_⟩
    simpa [resultState, mapEffect, sourceAlgebra, List.map_map, Function.comp_def] using
      (outputs.map (sourceAlgebra.instantiate ρ)).append_right before.knowledge

theorem sameWorld_map (f : α → β) (same : SameWorld left right) :
    SameWorld (mapState f left) (mapState f right) := by
  rcases same with ⟨linear, persistent, names, knowledge⟩
  exact ⟨congrArg (List.map (mapFact f)) linear,
    congrArg (List.map (mapFact f)) persistent, names, knowledge.map f⟩

theorem checked_execution_simulates_encoded
    (checked : checkB p (mapRule decode target) = true)
    (execution : Execution p ρ before events after) :
    ∃ targetEvents targetAfter,
      Step targetAlgebra [target] (mapState encode before) targetEvents targetAfter ∧
      (events.map (mapFact encode)).Perm targetEvents ∧
      SameWorld (mapState encode after) targetAfter := by
  obtain ⟨targetEvents, targetAfter, step, observations, world⟩ :=
    checked_execution_simulates checked execution
  have inverse : mapRule encode (mapRule decode target) = target := by
    cases target
    simp [mapRule, mapFact, List.map_map, Function.comp_def]
  refine ⟨targetEvents.map (mapFact encode), mapState encode targetAfter, ?_,
    observations.map (mapFact encode), sameWorld_map encode world⟩
  simpa only [List.map_cons, List.map_nil, inverse] using map_step encode_hom step

theorem step_rule_mono (subset : ∀ rule ∈ small, rule ∈ large)
    (step : Step algebra small before events after) : Step algebra large before events after := by
  cases step with
  | fire rule valuation before remainder names member linear persistent guards inputs ground assignment distinct unused =>
    exact .fire rule valuation before remainder names (subset rule member) linear persistent guards
      inputs ground assignment distinct unused
  | attackerFresh before name unused => exact .attackerFresh before name unused

theorem checked_execution_in_candidate
    (checked : checkB p (mapRule decode target) = true)
    (member : target ∈ candidate)
    (execution : Execution p ρ before events after) :
    ∃ targetEvents targetAfter,
      Step targetAlgebra candidate (mapState encode before) targetEvents targetAfter ∧
      (events.map (mapFact encode)).Perm targetEvents ∧
      SameWorld (mapState encode after) targetAfter := by
  obtain ⟨targetEvents, targetAfter, step, observations, world⟩ :=
    checked_execution_simulates_encoded checked execution
  refine ⟨targetEvents, targetAfter, step_rule_mono ?_ step, observations, world⟩
  intro rule singleton
  simpa only [List.mem_singleton.mp singleton] using member

end SylphTRFormal.SourceAtomicV5

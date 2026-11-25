import SylphTRFormal.AuthenticationInputV6
import SylphTRFormal.SourceStatefulV6

/-! Whole named source contracts, independently interpreted at reference
addresses. A name map is an explicit injective alpha allocation, not a session
identity. The named evaluator below directly implements every admitted operation;
it does not invoke the numeric source evaluator. The checker compares complete
declarations and operation encodings with the actual program, and its soundness
theorem establishes equality of dynamic evaluation for every valuation/effect.
JSON parsing, the extraction of this named contract, and its rendering remain
outside Lean. Shared message, store, network and MSR primitives are explicit. -/
namespace SylphTRFormal.SourceContractV7
open MessageTheoryV4 CanonicalTraceV4 AdversaryV4 AuthenticationInputV6

structure Maps where
  values : ReferenceMap
  roles : ReferenceMap
  keys : ReferenceMap
  states : ReferenceMap
  binders : ReferenceMap
  atoms : ReferenceMap
  deriving DecidableEq, Repr

structure Key where
  name : String
  owner : String
  identity : String
  publicKey : Bool
  signature : TamFactSig
  deriving DecidableEq, Repr

structure StateDecl where
  name : String
  owner : String
  access : List String
  fields : List String
  signature : TamFactSig
  deriving DecidableEq, Repr

inductive Op where
  | receive (receiver : String) (fields : List (String × String))
  | build (output : String) (fields : List String)
  | sign (key binder message output : String)
  | verify (key binder signature message output : String)
  | compare (left right : String)
  | emit (signature : TamFactSig) (fields verified : List String)
  | send (sender : String) (fields : List String)
  | terminate
  | fresh (creator reference binder : String)
  | read (state : String) (consume : Bool) (bindings : List (String × String))
  | create (state : String)
  | register (privateRef publicRef binder : String) (event : TamFactSig)
  deriving DecidableEq, Repr

structure Program where
  maps : Maps
  ruleId : Nat
  actor : String
  keys : List Key
  states : List StateDecl
  equality : TamFactSig
  publicValues : List (String × String)
  operations : List Op
  completion : Bool
  completionSignature : TamFactSig
  completionFields : List String
  deriving DecidableEq, Repr

def traverse (f : α → Option β) : List α → Option (List β)
  | [] => some []
  | head :: tail => do return (← f head) :: (← traverse f tail)

def pairs (left right : ReferenceMap) (fields : List (String × String)) : Option (List (Nat × Nat)) :=
  traverse (fun (a, b) => do return (← resolve left a, ← resolve right b)) fields

def translateKey (maps : Maps) (key : Key) : Option SourceAtomicV5.Key := do
  return ⟨← resolve maps.keys key.name, ← resolve maps.roles key.owner,
    ← resolve maps.keys key.identity, key.publicKey, key.signature⟩

def translateState (maps : Maps) (state : StateDecl) : Option SourceStatefulV6.StateDecl := do
  return ⟨← resolve maps.states state.name, ← resolve maps.roles state.owner,
    ← translate maps.roles state.access, state.signature, ← translate maps.values state.fields⟩

def declarations (p : Program) : Option SourceStatefulV6.Program := do
  let actor ← resolve p.maps.roles p.actor
  let keys ← traverse (translateKey p.maps) p.keys
  let states ← traverse (translateState p.maps) p.states
  let publicValues ← pairs p.maps.values p.maps.atoms p.publicValues
  let completionFields ← translate p.maps.values p.completionFields
  return {base := {ruleId := p.ruleId, actor := actor, keys := keys, equality := p.equality, publicValues := publicValues, operations := [], completion := p.completionSignature, completionFields := completionFields}, states := states, operations := [], completion := p.completion}

def translateOp (maps : Maps) : Op → Option SourceStatefulV6.Op
  | .receive receiver fields => do
    return .core (.receive (← resolve maps.roles receiver) (← pairs maps.values maps.binders fields))
  | .build output fields => do return .core (.build (← resolve maps.values output) (← translate maps.values fields))
  | .sign key binder message output => do
    return .core (.sign (← resolve maps.keys key) (← resolve maps.binders binder)
      (← resolve maps.values message) (← resolve maps.values output))
  | .verify key binder signature message output => do
    return .core (.verify (← resolve maps.keys key) (← resolve maps.binders binder)
      (← resolve maps.values signature) (← resolve maps.values message) (← resolve maps.values output))
  | .compare left right => do return .core (.compare (← resolve maps.values left) (← resolve maps.values right))
  | .emit signature fields verified => do
    return .core (.emit signature (← translate maps.values fields) (← translate maps.values verified))
  | .send sender fields => do return .core (.send (← resolve maps.roles sender) (← translate maps.values fields))
  | .terminate => some (.core .terminate)
  | .fresh creator reference binder => do
    return .fresh (← resolve maps.roles creator) (← resolve maps.values reference) (← resolve maps.binders binder)
  | .read state consume bindings => do
    return .read (← resolve maps.states state) consume (← pairs maps.values maps.binders bindings)
  | .create state => do return .create (← resolve maps.states state)
  | .register privateRef publicRef binder event => do
    return .register (← resolve maps.keys privateRef) (← resolve maps.keys publicRef)
      (← resolve maps.binders binder) event

def translateOps (maps : Maps) := traverse (translateOp maps)

def mapsCheckB (maps : Maps) : Bool :=
  [maps.values, maps.roles, maps.keys, maps.states, maps.binders, maps.atoms].all mapCheckB

def checkB (p : Program) (actual : SourceStatefulV6.Program) : Bool :=
  mapsCheckB p.maps && match declarations p, translateOps p.maps p.operations with
    | some context, some operations => decide (actual = { context with operations := operations })
    | _, _ => false

/- Dynamic named semantics uses the same explicit numeric address store and
message algebra; every name is resolved at the operation boundary. The alpha
allocation may be arbitrary but cannot alias distinct declared names. Nothing
here identifies a variable spelling with a protocol session. -/
def evalOp (maps : Maps) (context : SourceStatefulV6.Program)
    (valuation : Nat → MessageTheoryV4.Term) (op : Op) (s : SourceStatefulV6.Effect) : Option SourceStatefulV6.Effect :=
  match op with
  | .receive receiver fields => do
    let receiver ← resolve maps.roles receiver
    let fields ← pairs maps.values maps.binders fields
    if receiver != context.base.actor then none else do
      let locals := SourceAtomicV5.fill valuation fields s.core.locals
      let message ← SourceAtomicV5.pack (← SourceAtomicV5.readRefs locals (fields.map Prod.fst))
      return {s with core := {s.core with locals := locals, inputs := s.core.inputs ++ [message]}}
  | .build output fields => do
    let output ← resolve maps.values output
    let fields ← translate maps.values fields
    let message ← SourceAtomicV5.pack (← SourceAtomicV5.readRefs s.core.locals fields)
    return {s with core := {s.core with locals := (output, message) :: s.core.locals, verified := s.core.verified.filter (fun ref => ref != output)}}
  | .sign key binder message output => do
    let keyRef ← resolve maps.keys key
    let binder ← resolve maps.binders binder
    let message ← resolve maps.values message
    let output ← resolve maps.values output
    let key ← SourceAtomicV5.lookupKey context.base.keys keyRef
    if key.publicKey || key.owner != context.base.actor then none else do
      let message ← SourceAtomicV5.lookup s.core.locals message
      let material := valuation binder
      return {s with core := {s.core with locals := (output, .sign message material) :: s.core.locals, required := s.core.required ++ [⟨key.signature, [.publicName key.owner, material]⟩], verified := s.core.verified.filter (fun ref => ref != output)}}
  | .verify key binder signature message output => do
    let keyRef ← resolve maps.keys key
    let binder ← resolve maps.binders binder
    let signature ← resolve maps.values signature
    let message ← resolve maps.values message
    let output ← resolve maps.values output
    let key ← SourceAtomicV5.lookupKey context.base.keys keyRef
    if !key.publicKey then none else do
      let signature ← SourceAtomicV5.lookup s.core.locals signature
      let message ← SourceAtomicV5.lookup s.core.locals message
      let result := MessageTheoryV4.Term.verify signature message (valuation binder)
      return {s with core := {s.core with locals := (output, result) :: s.core.locals, required := s.core.required ++ [⟨key.signature, [.publicName key.owner, valuation binder]⟩], events := s.core.events ++ [⟨context.base.equality, [result, .truth]⟩], guards := s.core.guards ++ [(result, .truth)], verified := output :: s.core.verified.filter (fun ref => ref != output)}}
  | .compare left right => do
    let left ← resolve maps.values left
    let right ← resolve maps.values right
    let left ← SourceAtomicV5.lookup s.core.locals left
    let right ← SourceAtomicV5.lookup s.core.locals right
    return {s with core := {s.core with events := s.core.events ++ [⟨context.base.equality, [left, right]⟩], guards := s.core.guards ++ [(left, right)]}}
  | .emit signature fields verified => do
    let fields ← translate maps.values fields
    let verified ← translate maps.values verified
    if !(verified.all (fun ref => s.core.verified.contains ref)) then none else do
      let arguments ← SourceAtomicV5.readRefs s.core.locals fields
      return {s with core := {s.core with events := s.core.events ++ [⟨signature, arguments⟩]}}
  | .send sender fields => do
    let sender ← resolve maps.roles sender
    let fields ← translate maps.values fields
    if sender != context.base.actor then none else do
      let message ← SourceAtomicV5.pack (← SourceAtomicV5.readRefs s.core.locals fields)
      return {s with core := {s.core with outputs := s.core.outputs ++ [message]}}
  | .terminate => some s
  | .fresh creator reference binder => do
    let creator ← resolve maps.roles creator
    let reference ← resolve maps.values reference
    let binder ← resolve maps.binders binder
    if creator != context.base.actor then none else
      some {s with core := {s.core with locals := (reference, valuation binder) :: s.core.locals, verified := s.core.verified.filter (fun ref => ref != reference)}, freshBinders := s.freshBinders ++ [binder]}
  | .read state consume bindings => do
    let reference ← resolve maps.states state
    let bindings ← pairs maps.values maps.binders bindings
    let state ← SourceStatefulV6.lookupState context reference
    if !state.access.contains context.base.actor || consume == state.signature.persistent ||
        bindings.map Prod.fst != state.fields then none else do
      let locals := SourceAtomicV5.fill valuation bindings s.core.locals
      let fields ← SourceAtomicV5.readRefs locals state.fields
      let fact : Fact MessageTheoryV4.Term := ⟨state.signature, .publicName state.owner :: fields⟩
      if state.signature.persistent then
        return {s with core := {s.core with locals := locals, required := s.core.required ++ [fact]}}
      else return {s with core := {s.core with locals := locals}, linearPremises := s.linearPremises ++ [fact]}
  | .create state => do
    let reference ← resolve maps.states state
    let state ← SourceStatefulV6.lookupState context reference
    if !state.access.contains context.base.actor then none else do
      let fields ← SourceAtomicV5.readRefs s.core.locals state.fields
      let fact : Fact MessageTheoryV4.Term := ⟨state.signature, .publicName state.owner :: fields⟩
      if state.signature.persistent then
        return {s with persistentConclusions := s.persistentConclusions ++ [fact]}
      else return {s with linearConclusions := s.linearConclusions ++ [fact]}
  | .register privateRef publicRef binder event => do
    let privateRef ← resolve maps.keys privateRef
    let publicRef ← resolve maps.keys publicRef
    let binder ← resolve maps.binders binder
    let privateKey ← SourceAtomicV5.lookupKey context.base.keys privateRef
    let publicKey ← SourceAtomicV5.lookupKey context.base.keys publicRef
    if privateKey.publicKey || !publicKey.publicKey || privateKey.owner != context.base.actor ||
        publicKey.owner != privateKey.owner || publicKey.identity != privateKey.reference then none else
      let material := valuation binder
      let owner := MessageTheoryV4.Term.publicName privateKey.owner
      return {s with core := {s.core with outputs := s.core.outputs ++ [.pk material], events := s.core.events ++ [⟨event, [owner]⟩]}, persistentConclusions := s.persistentConclusions ++ [⟨privateKey.signature, [owner, material]⟩, ⟨publicKey.signature, [owner, .pk material]⟩], freshBinders := s.freshBinders ++ [binder]}

def evalOps (maps : Maps) (context : SourceStatefulV6.Program) (valuation : Nat → MessageTheoryV4.Term) :
    List Op → SourceStatefulV6.Effect → Option SourceStatefulV6.Effect
  | [], effect => some effect
  | op :: rest, effect =>
    if op = .terminate ∧ rest ≠ [] then none
    else (evalOp maps context valuation op effect).bind (evalOps maps context valuation rest)

def complete (context : SourceStatefulV6.Program) (effect : SourceStatefulV6.Effect) : Option SourceStatefulV6.Effect :=
  if context.completion then do
    let arguments ← SourceAtomicV5.readRefs effect.core.locals context.base.completionFields
    return {effect with core := {effect.core with events := effect.core.events ++ [⟨context.base.completion, arguments⟩]}}
  else some effect

def evaluate (p : Program) (valuation : Nat → MessageTheoryV4.Term) : Option SourceStatefulV6.Effect := do
  let context ← declarations p
  let effect ← evalOps p.maps context valuation p.operations {core := SourceAtomicV5.initialEffect context.base}
  complete context effect

theorem operation_denotes (maps : Maps) (context : SourceStatefulV6.Program)
    (valuation : Nat → MessageTheoryV4.Term) (op : Op) (effect : SourceStatefulV6.Effect) :
    evalOp maps context valuation op effect =
      (translateOp maps op).bind (fun encoded => SourceStatefulV6.evalOp context valuation encoded effect) := by
  cases op <;>
    simp only [evalOp, translateOp, SourceStatefulV6.evalOp, SourceAtomicV5.evalOp,
      Bind.bind, Pure.pure, Option.bind_assoc, Option.bind_some, Option.map_bind, Option.map_some,
      Function.comp_def, apply_ite, Option.map_none]
  all_goals first | rfl | (split <;> rfl)

theorem translateOp_terminates (maps : Maps) (op : Op) (encoded : SourceStatefulV6.Op)
    (translated : translateOp maps op = some encoded) :
    (op = .terminate ↔ encoded = .core .terminate) := by
  by_cases stopped : op = .terminate
  · subst op
    simp only [translateOp, Option.some.injEq] at translated
    subst encoded
    simp
  · have encodedNot : encoded ≠ .core .terminate := by
      intro equal
      subst encoded
      cases op <;> simp_all [translateOp, Bind.bind, Pure.pure, Option.bind_eq_some_iff]
    exact iff_of_false stopped encodedNot

theorem translateOps_length (maps : Maps) (ops : List Op) (encoded : List SourceStatefulV6.Op)
    (translated : translateOps maps ops = some encoded) : ops.length = encoded.length := by
  induction ops generalizing encoded with
  | nil => simp [translateOps, traverse] at translated; subst encoded; rfl
  | cons op rest ih =>
    unfold translateOps at translated
    simp only [traverse, Bind.bind, Pure.pure] at translated
    cases current : translateOp maps op with
    | none => simp [current] at translated
    | some head =>
      cases remaining : traverse (translateOp maps) rest with
      | none => simp [current, remaining] at translated
      | some tail =>
        simp [current, remaining] at translated
        subst encoded
        simpa using ih tail remaining

theorem operations_denote (maps : Maps) (context : SourceStatefulV6.Program)
    (valuation : Nat → MessageTheoryV4.Term) (ops : List Op) (encoded : List SourceStatefulV6.Op)
    (translated : translateOps maps ops = some encoded) (effect : SourceStatefulV6.Effect) :
    evalOps maps context valuation ops effect = SourceStatefulV6.evalOps context valuation encoded effect := by
  induction ops generalizing encoded effect with
  | nil => simp [translateOps, traverse] at translated; subst encoded; rfl
  | cons op rest ih =>
    unfold translateOps at translated
    simp only [traverse, Bind.bind, Pure.pure] at translated
    cases current : translateOp maps op with
    | none => simp [current] at translated
    | some head =>
      cases remaining : traverse (translateOp maps) rest with
      | none => simp [current, remaining] at translated
      | some tail =>
        simp [current, remaining] at translated
        subst encoded
        have isTerminate := translateOp_terminates maps op head current
        have sameLength := translateOps_length maps rest tail remaining
        have nonempty : rest ≠ [] ↔ tail ≠ [] := by
          have empty : rest = [] ↔ tail = [] := by
            rw [← List.length_eq_zero_iff, ← List.length_eq_zero_iff, sameLength]
          exact not_congr empty
        simp only [evalOps, SourceStatefulV6.evalOps, isTerminate, nonempty]
        split
        · rfl
        · rw [operation_denotes, current]
          simp only [Option.bind_some]
          congr 1
          funext next
          exact ih tail remaining next

theorem numeric_operation_context (context : SourceStatefulV6.Program) (ops : List SourceStatefulV6.Op)
    (valuation : Nat → MessageTheoryV4.Term) (op : SourceStatefulV6.Op) (effect : SourceStatefulV6.Effect) :
    SourceStatefulV6.evalOp {context with operations := ops} valuation op effect =
      SourceStatefulV6.evalOp context valuation op effect := by
  cases op <;> rfl

theorem numeric_operations_context (context : SourceStatefulV6.Program) (ops body : List SourceStatefulV6.Op)
    (valuation : Nat → MessageTheoryV4.Term) (effect : SourceStatefulV6.Effect) :
    SourceStatefulV6.evalOps {context with operations := ops} valuation body effect =
      SourceStatefulV6.evalOps context valuation body effect := by
  induction body generalizing effect with
  | nil => rfl
  | cons op rest ih =>
    simp only [SourceStatefulV6.evalOps, numeric_operation_context]
    split
    · rfl
    · congr 1; funext next; exact ih next

theorem complete_denotes (context : SourceStatefulV6.Program) (valuation : Nat → MessageTheoryV4.Term)
    (effect : SourceStatefulV6.Effect) :
    complete context effect =
      if context.completion then
        SourceStatefulV6.evalOp context valuation
          (.core (.emit context.base.completion context.base.completionFields [])) effect
      else some effect := by
  simp only [complete, SourceStatefulV6.evalOp, SourceAtomicV5.evalOp, List.all_nil,
    Bool.not_true, Bool.false_eq_true, ↓reduceIte, Bind.bind, Pure.pure,
    Option.map_bind, Function.comp_def, Option.map_some]

theorem checkB_elim (p : Program) (actual : SourceStatefulV6.Program)
    (checked : checkB p actual = true) :
    mapsCheckB p.maps = true ∧ ∃ context ops,
      declarations p = some context ∧ translateOps p.maps p.operations = some ops ∧
      actual = {context with operations := ops} := by
  simp only [checkB, Bool.and_eq_true] at checked
  rcases checked with ⟨maps, checked⟩
  cases decl : declarations p with
  | none => simp [decl] at checked
  | some context =>
    cases ops : translateOps p.maps p.operations with
    | none => simp [decl, ops] at checked
    | some body =>
      refine ⟨maps, context, body, rfl, rfl, ?_⟩
      simpa [decl, ops] using checked

theorem checked_evaluate (p : Program) (actual : SourceStatefulV6.Program)
    (checked : checkB p actual = true) (valuation : Nat → MessageTheoryV4.Term) :
    evaluate p valuation = SourceStatefulV6.evaluate actual valuation := by
  obtain ⟨_, context, ops, decl, translated, same⟩ := checkB_elim p actual checked
  subst actual
  simp only [evaluate, decl, Bind.bind, Option.bind_some, SourceStatefulV6.evaluate]
  rw [operations_denote p.maps context valuation p.operations ops translated]
  simp only [numeric_operations_context]
  apply congrArg (Option.bind (SourceStatefulV6.evalOps context valuation ops {core := SourceAtomicV5.initialEffect context.base}))
  funext effect
  rw [complete_denotes context valuation effect]
  simp only [numeric_operation_context]

/-! Execution shares the explicitly declared message/MSR resource primitives,
but obtains its effects from the independently defined named evaluator. Both
directions below keep the complete state, each event batch and trace order. -/
def Execution (p : Program) (valuation : Nat → MessageTheoryV4.Term)
    (before : State MessageTheoryV4.Term) (events : List (Fact MessageTheoryV4.Term))
    (after : State MessageTheoryV4.Term) : Prop :=
  ∃ effect remainder names, evaluate p valuation = some effect ∧
    SourceStatefulV6.Admissible valuation before effect remainder names ∧
    events = effect.core.events.map SourceAtomicV5.normalizeFact ∧
    after = SourceStatefulV6.resultState before effect remainder names

theorem checked_execution_iff (p : Program) (actual : SourceStatefulV6.Program)
    (checked : checkB p actual = true) (valuation : Nat → MessageTheoryV4.Term)
    (before events after) :
    Execution p valuation before events after ↔
      SourceStatefulV6.Execution actual valuation before events after := by
  unfold Execution SourceStatefulV6.Execution
  rw [checked_evaluate p actual checked valuation]

inductive Step (programs : List Program) :
    State MessageTheoryV4.Term → List (Fact MessageTheoryV4.Term) → State MessageTheoryV4.Term → Prop
  | block (program : Program) (member : program ∈ programs)
      (execution : Execution program valuation before events after) : Step programs before events after
  | attackerFresh (before : State MessageTheoryV4.Term) (name : Nat) (unused : name ∉ before.usedNames) :
      Step programs before []
        ⟨before.linear, before.persistent, .freshName name :: before.knowledge, name :: before.usedNames⟩

inductive Run (programs : List Program) :
    State MessageTheoryV4.Term → List (List (Fact MessageTheoryV4.Term)) → State MessageTheoryV4.Term → Prop
  | nil (state) : Run programs state [] state
  | cons : Step programs before events middle → Run programs middle trace after →
      Run programs before (events :: trace) after

def listCheckB : List Program → List SourceStatefulV6.Program → Bool
  | [], [] => true
  | named :: names, actual :: actuals => checkB named actual && listCheckB names actuals
  | _, _ => false

theorem checked_member (named : List Program) (actual : List SourceStatefulV6.Program)
    (checked : listCheckB named actual = true) (p : Program) (member : p ∈ named) :
    ∃ a ∈ actual, checkB p a = true := by
  induction named generalizing actual with
  | nil => simp at member
  | cons head rest ih =>
    cases actual with
    | nil => simp [listCheckB] at checked
    | cons a tail =>
      simp only [listCheckB, Bool.and_eq_true] at checked
      rcases List.mem_cons.mp member with equal | present
      · subst p; exact ⟨a, List.mem_cons_self, checked.1⟩
      · obtain ⟨found, foundMember, valid⟩ := ih tail checked.2 present
        exact ⟨found, List.mem_cons_of_mem a foundMember, valid⟩

theorem checked_member_reverse (named : List Program) (actual : List SourceStatefulV6.Program)
    (checked : listCheckB named actual = true) (a : SourceStatefulV6.Program) (member : a ∈ actual) :
    ∃ p ∈ named, checkB p a = true := by
  induction named generalizing actual with
  | nil => cases actual <;> simp_all [listCheckB]
  | cons head rest ih =>
    cases actual with
    | nil => simp at member
    | cons first tail =>
      simp only [listCheckB, Bool.and_eq_true] at checked
      rcases List.mem_cons.mp member with equal | present
      · subst a; exact ⟨head, List.mem_cons_self, checked.1⟩
      · obtain ⟨found, foundMember, valid⟩ := ih tail checked.2 present
        exact ⟨found, List.mem_cons_of_mem head foundMember, valid⟩

theorem checked_step_iff (named : List Program) (actual : List SourceStatefulV6.Program)
    (checked : listCheckB named actual = true) (before events after) :
    Step named before events after ↔ SourceStatefulV6.SourceStep actual before events after := by
  constructor
  · intro step
    cases step with
    | block program member execution =>
      obtain ⟨a, present, valid⟩ := checked_member named actual checked program member
      exact .block a present ((checked_execution_iff program a valid _ _ _ _).mp execution)
    | attackerFresh before name unused => exact .attackerFresh before name unused
  · intro step
    cases step with
    | block program member execution =>
      obtain ⟨p, present, valid⟩ := checked_member_reverse named actual checked program member
      exact .block p present ((checked_execution_iff p program valid _ _ _ _).mpr execution)
    | attackerFresh before name unused => exact .attackerFresh before name unused

/-- Full finite execution correspondence; the hypothesis checks every program
in both lists, so omitting or adding a program cannot be hidden by membership. -/
theorem checked_run_iff (named : List Program) (actual : List SourceStatefulV6.Program)
    (checked : listCheckB named actual = true) (before trace after) :
    Run named before trace after ↔ SourceStatefulV6.SourceRun actual before trace after := by
  constructor
  · intro run
    induction run with
    | nil state => exact .nil state
    | cons step rest ih => exact .cons ((checked_step_iff named actual checked _ _ _).mp step) ih
  · intro run
    induction run with
    | nil state => exact .nil state
    | cons step rest ih => exact .cons ((checked_step_iff named actual checked _ _ _).mpr step) ih

/-- Arbitrary trace predicates, including the already defined exact formula,
transfer in both directions, rather than requiring authentication as a premise. -/
theorem checked_trace_property_iff (named : List Program) (actual : List SourceStatefulV6.Program)
    (checked : listCheckB named actual = true) (before : State MessageTheoryV4.Term)
    (property : List (List (Fact MessageTheoryV4.Term)) → Prop) :
    (∀ trace after, Run named before trace after → property trace) ↔
      (∀ trace after, SourceStatefulV6.SourceRun actual before trace after → property trace) := by
  constructor
  · intro holds trace after execution
    exact holds trace after ((checked_run_iff named actual checked before trace after).mpr execution)
  · intro holds trace after execution
    exact holds trace after ((checked_run_iff named actual checked before trace after).mp execution)

theorem checked_nonempty_execution_iff (named : List Program) (actual : List SourceStatefulV6.Program)
    (checked : listCheckB named actual = true) (before : State MessageTheoryV4.Term) :
    (∃ trace after, Run named before trace after ∧ trace ≠ []) ↔
      (∃ trace after, SourceStatefulV6.SourceRun actual before trace after ∧ trace ≠ []) := by
  constructor
  · rintro ⟨trace, after, execution, nonempty⟩
    exact ⟨trace, after, (checked_run_iff named actual checked before trace after).mp execution, nonempty⟩
  · rintro ⟨trace, after, execution, nonempty⟩
    exact ⟨trace, after, (checked_run_iff named actual checked before trace after).mpr execution, nonempty⟩

end SylphTRFormal.SourceContractV7

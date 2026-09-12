import TamarinSurfaceRuleExecution

/-!
A finite shared-pool trace runner for constructor-only rules extracted from
generated Tamarin models. Network delivery is explicit: an `Out` fact is
removed into a queue, and a selected queued message is later inserted as an
`In` fact. Narrow signature and asymmetric decryption equations check generated
`Eq` action guards. Optional encryption symbols are disabled by default.

This is not Tamarin's equational engine, adversary semantics, restriction
language, freshness model, search procedure, or multiset-rewrite semantics.
-/
set_option autoImplicit false
namespace SylphTRFormal.TamarinSurfaceTrace
open TamarinSurfaceSubstitution
open TamarinSurfaceRuleExecution

structure CryptoGuardPolicy where
  equalityFactSymbol : Nat
  trueAtom : Nat
  verifySymbol : Nat
  signSymbol : Nat
  publicKeySymbol : Nat
  encryptionSymbol : Option Nat := none
  decryptionSymbol : Option Nat := none
  deriving DecidableEq, Repr

def normalizeTerm (policy : CryptoGuardPolicy) : GroundTerm → GroundTerm
  | .atom slot => .atom slot
  | .app0 symbol => .app0 symbol
  | .app1 symbol first => .app1 symbol (normalizeTerm policy first)
  | .app2 symbol first second =>
      let normalizedFirst := normalizeTerm policy first
      let normalizedSecond := normalizeTerm policy second
      -- Signing remains a reserved constructor, even under a malformed policy.
      if policy.decryptionSymbol = some symbol ∧ symbol ≠ policy.signSymbol then
        match normalizedFirst with
        | .app2 encryptionSymbol plaintext (.app1 publicKeySymbol recipient) =>
            if policy.encryptionSymbol = some encryptionSymbol ∧
                publicKeySymbol = policy.publicKeySymbol ∧ recipient = normalizedSecond then
              plaintext
            else .app2 symbol normalizedFirst normalizedSecond
        | _ => .app2 symbol normalizedFirst normalizedSecond
      else .app2 symbol normalizedFirst normalizedSecond
  | .app3 symbol first second third =>
      let normalizedFirst := normalizeTerm policy first
      let normalizedSecond := normalizeTerm policy second
      let normalizedThird := normalizeTerm policy third
      if symbol = policy.verifySymbol then
        match normalizedFirst, normalizedSecond, normalizedThird with
        | .app2 signSymbol signedMessage signingKey, expectedMessage,
            .app1 publicKeySymbol publicKeyArgument =>
            if signSymbol = policy.signSymbol ∧
                publicKeySymbol = policy.publicKeySymbol ∧
                signedMessage = expectedMessage ∧
                signingKey = publicKeyArgument then
              .atom policy.trueAtom
            else
              .app3 symbol normalizedFirst normalizedSecond normalizedThird
        | _, _, _ => .app3 symbol normalizedFirst normalizedSecond normalizedThird
      else
        .app3 symbol normalizedFirst normalizedSecond normalizedThird

theorem normalize_matching_decryption (policy : CryptoGuardPolicy) (enc dec key : Nat)
    (message : GroundTerm)
    (encryption : policy.encryptionSymbol = some enc)
    (decryption : policy.decryptionSymbol = some dec)
    (distinct : enc ≠ dec) (notSigning : dec ≠ policy.signSymbol) :
    normalizeTerm policy (.app2 dec (.app2 enc message
      (.app1 policy.publicKeySymbol (.atom key))) (.atom key)) = normalizeTerm policy message := by
  simp [normalizeTerm, encryption, decryption, Ne.symm distinct, notSigning]

theorem normalize_wrong_decryption_stuck (policy : CryptoGuardPolicy) (enc dec key other : Nat)
    (message : GroundTerm)
    (encryption : policy.encryptionSymbol = some enc)
    (decryption : policy.decryptionSymbol = some dec)
    (distinct : enc ≠ dec) (notSigning : dec ≠ policy.signSymbol) (wrongKey : key ≠ other) :
    normalizeTerm policy (.app2 dec (.app2 enc message
      (.app1 policy.publicKeySymbol (.atom key))) (.atom other)) =
      .app2 dec (.app2 enc (normalizeTerm policy message)
        (.app1 policy.publicKeySymbol (.atom key))) (.atom other) := by
  simp [normalizeTerm, encryption, decryption, Ne.symm distinct, notSigning, wrongKey]

def guardFact (policy : CryptoGuardPolicy) (fact : GroundFact) : Bool :=
  if fact.symbol = policy.equalityFactSymbol then
    match fact.arguments with
    | [left, right] => normalizeTerm policy left == normalizeTerm policy right
    | _ => false
  else true

def guardsHold (policy : CryptoGuardPolicy) (actions : List GroundFact) : Bool :=
  actions.all (guardFact policy)

def executeRuleWithGuards (policy : CryptoGuardPolicy) (pool : FactPool)
    (rule : SurfaceRule) : Option RuleExecution := do
  let execution ← executeRule pool rule
  if guardsHold policy execution.actions then pure execution else none

def removeFirstFact (target : GroundFact) : FactPool → Option FactPool
  | [] => none
  | candidate :: rest =>
      if candidate = target then some rest
      else (removeFirstFact target rest).map (candidate :: ·)

def removeAt {α : Type} : Nat → List α → Option (α × List α)
  | _, [] => none
  | 0, first :: rest => some (first, rest)
  | index + 1, first :: rest => do
      let (selected, remaining) ← removeAt index rest
      pure (selected, first :: remaining)

structure TraceState where
  pool : FactPool
  queue : List GroundTerm
  actions : List GroundFact
  deriving DecidableEq, Repr

def hasActionSymbol (state : TraceState) (symbol : Nat) : Bool :=
  state.actions.any (fun action => action.symbol == symbol)

inductive TraceOp where
  | applyRule : Nat → TraceOp
  | enqueueOutput : Nat → GroundTerm → TraceOp
  | deliverPacket : Nat → Nat → TraceOp
  deriving DecidableEq, Repr

def stepTrace (policy : CryptoGuardPolicy) (rules : List SurfaceRule)
    (state : TraceState) (operation : TraceOp) : Option TraceState :=
  match operation with
  | .applyRule index => do
      let rule ← rules[index]?
      let execution ← executeRuleWithGuards policy state.pool rule
      pure ⟨execution.nextPool, state.queue, state.actions ++ execution.actions⟩
  | .enqueueOutput outputSymbol message => do
      let remaining ← removeFirstFact ⟨false, outputSymbol, [message]⟩ state.pool
      pure ⟨remaining, state.queue ++ [message], state.actions⟩
  | .deliverPacket inputSymbol index => do
      let (message, remaining) ← removeAt index state.queue
      pure ⟨state.pool ++ [⟨false, inputSymbol, [message]⟩], remaining, state.actions⟩

def runTrace (policy : CryptoGuardPolicy) (rules : List SurfaceRule) :
    List TraceOp → TraceState → Option TraceState
  | [], state => some state
  | operation :: rest, state => do
      let next ← stepTrace policy rules state operation
      runTrace policy rules rest next

theorem execute_rule_with_guards_sound (policy : CryptoGuardPolicy)
    (pool : FactPool) (rule : SurfaceRule)
    (accepted : (executeRuleWithGuards policy pool rule).isSome = true) :
    ∃ execution,
      executeRule pool rule = some execution ∧
      guardsHold policy execution.actions = true := by
  cases executed : executeRule pool rule with
  | none => simp [executeRuleWithGuards, executed] at accepted
  | some execution =>
      have guards : guardsHold policy execution.actions = true := by
        simpa [executeRuleWithGuards, executed] using accepted
      exact ⟨execution, rfl, guards⟩

theorem run_trace_sound (policy : CryptoGuardPolicy) (rules : List SurfaceRule)
    (operations : List TraceOp) (initial : TraceState)
    (accepted : (runTrace policy rules operations initial).isSome = true) :
    ∃ final, runTrace policy rules operations initial = some final := by
  cases result : runTrace policy rules operations initial with
  | none => simp [result] at accepted
  | some final => exact ⟨final, rfl⟩

end SylphTRFormal.TamarinSurfaceTrace

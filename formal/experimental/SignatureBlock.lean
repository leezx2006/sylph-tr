import Std
import SignatureCryptoTerms

/-!
Operational correspondence for arbitrary finite straight-line blocks over the
existing ground constructor fragment. Locals can be absent, assignments update
them, failed guards abort the block, and observations accumulate in order.

This formal target uses checked constructor destructors, NOT arbitrary Tamarin
rewriting. Python extraction/lowering, Tamarin substitutions, rule atomicity,
MSR state, fresh allocation, MAC/DH and a network adversary are separate duties.
Key availability is an explicit unchanged snapshot; it is not derived from an
owner name. This module is a specification, not a second production pipeline.
-/
set_option autoImplicit false
namespace SylphTRFormal.SignatureBlock
open SignatureCryptoTerms

structure KeyContext where
  privateKeys : List Key
  publicKeys : List Key

structure State (α : Type) where
  locals : Nat → Option α
  events : List (Nat × α)
  -- Typed internal success cells; not attacker-supplied message constants.
  -- Provenance across MSR state boundaries is still a separate obligation.
  verified : Nat → Bool := fun _ => false

def encodeState (state : State Message) : State Target :=
  ⟨fun n => (state.locals n).map encode, state.events.map (fun (label, m) => (label, encode m)), state.verified⟩

inductive SourceExpr where
  | ref : Nat → SourceExpr
  | atom : Nat → SourceExpr
  | pub : Key → SourceExpr
  | pair : SourceExpr → SourceExpr → SourceExpr
  | sign : SourceExpr → Key → SourceExpr
  | encrypt : SourceExpr → Key → SourceExpr
  | decrypt : SourceExpr → Key → SourceExpr
  | project : Bool → SourceExpr → SourceExpr

inductive TargetExpr where
  | ref : Nat → TargetExpr
  | atom : Nat → TargetExpr
  | registeredPublic : Key → TargetExpr
  | privateKey : Key → TargetExpr
  | binary : Symbol → TargetExpr → TargetExpr → TargetExpr
  | checkedDecrypt : TargetExpr → Key → TargetExpr
  | checkedProject : Bool → TargetExpr → TargetExpr

def sourceDecrypt (m : Message) (k : Key) : Option Message :=
  match m with
  | .encrypted plaintext recipient => if recipient = k then some plaintext else none
  | _ => none

def sourceProject (first : Bool) (m : Message) : Option Message :=
  match m with
  | .pair left right => some (if first then left else right)
  | _ => none

def targetProject (first : Bool) (t : Target) : Option Target :=
  match t with
  | .binary .pair left right => some (if first then left else right)
  | _ => none

def evalSource (ctx : KeyContext) (locals : Nat → Option Message) : SourceExpr → Option Message
  | .ref n => locals n
  | .atom n => some (.atom n)
  | .pub k => if k ∈ ctx.publicKeys then some (.pub k) else none
  | .pair a b => do return .pair (← evalSource ctx locals a) (← evalSource ctx locals b)
  | .sign m k => if k ∈ ctx.privateKeys then (evalSource ctx locals m).map (fun x => .signed x k) else none
  | .encrypt m k => if k ∈ ctx.publicKeys then (evalSource ctx locals m).map (fun x => .encrypted x k) else none
  | .decrypt m k => if k ∈ ctx.privateKeys then (evalSource ctx locals m).bind (fun x => sourceDecrypt x k) else none
  | .project first m => (evalSource ctx locals m).bind (sourceProject first)

def evalTarget (ctx : KeyContext) (locals : Nat → Option Target) : TargetExpr → Option Target
  | .ref n => locals n
  | .atom n => some (.atom n)
  | .registeredPublic k => if k ∈ ctx.publicKeys then some (.publicKey (.privateKey k)) else none
  | .privateKey k => if k ∈ ctx.privateKeys then some (.privateKey k) else none
  | .binary symbol a b => do return .binary symbol (← evalTarget ctx locals a) (← evalTarget ctx locals b)
  | .checkedDecrypt m k => if k ∈ ctx.privateKeys then (evalTarget ctx locals m).bind (fun x => decryptTarget x k) else none
  | .checkedProject first m => (evalTarget ctx locals m).bind (targetProject first)

def compileExpr : SourceExpr → TargetExpr
  | .ref n => .ref n
  | .atom n => .atom n
  | .pub k => .registeredPublic k
  | .pair a b => .binary .pair (compileExpr a) (compileExpr b)
  | .sign m k => .binary .sign (compileExpr m) (.privateKey k)
  | .encrypt m k => .binary .aenc (compileExpr m) (.registeredPublic k)
  | .decrypt m k => .checkedDecrypt (compileExpr m) k
  | .project first m => .checkedProject first (compileExpr m)

theorem decrypt_compilation (m : Message) (k : Key) :
    decryptTarget (encode m) k = (sourceDecrypt m k).map encode := by
  cases m <;> simp [sourceDecrypt, decryptTarget, encode]

theorem project_compilation (first : Bool) (m : Message) :
    targetProject first (encode m) = (sourceProject first m).map encode := by
  cases m <;> cases first <;> rfl

theorem eval_compilation (ctx : KeyContext) (locals : Nat → Option Message) (expr : SourceExpr) :
    evalTarget ctx (fun n => (locals n).map encode) (compileExpr expr) =
      (evalSource ctx locals expr).map encode := by
  induction expr with
  | ref n => rfl
  | atom n => rfl
  | pub k => simp [compileExpr, evalSource, evalTarget, encode]
  | pair a b ha hb =>
      simp only [compileExpr, evalSource, evalTarget, ha, hb]
      cases evalSource ctx locals a <;> cases evalSource ctx locals b <;> rfl
  | sign m k ih =>
      simp only [compileExpr, evalTarget, evalSource, ih]
      split <;> cases evalSource ctx locals m <;> rfl
  | encrypt m k ih =>
      simp only [compileExpr, evalTarget, evalSource, ih]
      split <;> cases evalSource ctx locals m <;> rfl
  | decrypt m k ih =>
      simp only [compileExpr, evalTarget, evalSource, ih]
      split
      · cases evalSource ctx locals m <;> simp [decrypt_compilation]
      · rfl
  | project first m ih =>
      simp only [compileExpr, evalTarget, evalSource, ih]
      cases evalSource ctx locals m <;> simp [project_compilation]

inductive SourceInstruction where
  | assign : Nat → SourceExpr → SourceInstruction
  | requireEqual : SourceExpr → SourceExpr → SourceInstruction
  | requireSignature : SourceExpr → SourceExpr → Key → SourceInstruction
  | verifyBind : Nat → SourceExpr → SourceExpr → Key → SourceInstruction
  | requireVerified : Nat → SourceInstruction
  | emit : Nat → SourceExpr → SourceInstruction

inductive TargetInstruction where
  | assign : Nat → TargetExpr → TargetInstruction
  | requireEqual : TargetExpr → TargetExpr → TargetInstruction
  | requireSignature : TargetExpr → TargetExpr → TargetExpr → TargetInstruction
  | verifyBind : Nat → TargetExpr → TargetExpr → TargetExpr → TargetInstruction
  | requireVerified : Nat → TargetInstruction
  | emit : Nat → TargetExpr → TargetInstruction

def compileInstruction : SourceInstruction → TargetInstruction
  | .assign n expr => .assign n (compileExpr expr)
  | .requireEqual a b => .requireEqual (compileExpr a) (compileExpr b)
  | .requireSignature m sig k => .requireSignature (compileExpr m) (compileExpr sig) (.registeredPublic k)
  | .verifyBind n m sig k => .verifyBind n (compileExpr m) (compileExpr sig) (.registeredPublic k)
  | .requireVerified n => .requireVerified n
  | .emit label expr => .emit label (compileExpr expr)

def assign {α : Type} (state : State α) (n : Nat) (value : α) : State α :=
  ⟨fun i => if i = n then some value else state.locals i, state.events,
    fun i => if i = n then false else state.verified i⟩

def markVerified {α : Type} (state : State α) (n : Nat) : State α :=
  ⟨fun i => if i = n then none else state.locals i, state.events,
    fun i => if i = n then true else state.verified i⟩

def observe {α : Type} (state : State α) (label : Nat) (value : α) : State α :=
  ⟨state.locals, state.events ++ [(label, value)], state.verified⟩

def stepSource (ctx : KeyContext) (op : SourceInstruction) (s : State Message) : Option (State Message) := do
  match op with
  | .assign n expr => return assign s n (← evalSource ctx s.locals expr)
  | .requireEqual a b =>
      let x ← evalSource ctx s.locals a
      let y ← evalSource ctx s.locals b
      if x = y then some s else none
  | .requireSignature m sig k =>
      let message ← evalSource ctx s.locals m
      let signature ← evalSource ctx s.locals sig
      if k ∈ ctx.publicKeys ∧ signature = .signed message k then some s else none
  | .verifyBind n m sig k =>
      let message ← evalSource ctx s.locals m
      let signature ← evalSource ctx s.locals sig
      if k ∈ ctx.publicKeys ∧ signature = .signed message k then some (markVerified s n) else none
  | .requireVerified n => if s.verified n then some s else none
  | .emit label expr => return observe s label (← evalSource ctx s.locals expr)

def stepTarget (ctx : KeyContext) (op : TargetInstruction) (s : State Target) : Option (State Target) := do
  match op with
  | .assign n expr => return assign s n (← evalTarget ctx s.locals expr)
  | .requireEqual a b =>
      let x ← evalTarget ctx s.locals a
      let y ← evalTarget ctx s.locals b
      if x = y then some s else none
  | .requireSignature m sig pub =>
      let message ← evalTarget ctx s.locals m
      let signature ← evalTarget ctx s.locals sig
      let key ← evalTarget ctx s.locals pub
      if verifyTarget message signature key then some s else none
  | .verifyBind n m sig pub =>
      let message ← evalTarget ctx s.locals m
      let signature ← evalTarget ctx s.locals sig
      let key ← evalTarget ctx s.locals pub
      if verifyTarget message signature key then some (markVerified s n) else none
  | .requireVerified n => if s.verified n then some s else none
  | .emit label expr => return observe s label (← evalTarget ctx s.locals expr)

theorem encode_assign (s : State Message) (n : Nat) (m : Message) :
    encodeState (assign s n m) = assign (encodeState s) n (encode m) := by
  unfold encodeState assign
  congr 1
  funext i
  by_cases h : i = n <;> simp [h]

theorem encode_observe (s : State Message) (label : Nat) (m : Message) :
    encodeState (observe s label m) = observe (encodeState s) label (encode m) := by
  simp [encodeState, observe]

theorem encode_markVerified (s : State Message) (n : Nat) :
    encodeState (markVerified s n) = markVerified (encodeState s) n := by
  unfold encodeState markVerified
  congr 1
  funext i
  by_cases h : i = n <;> simp [h]

theorem encoded_equal_iff (a b : Message) : encode a = encode b ↔ a = b :=
  ⟨fun h => encode_injective h, congrArg encode⟩

theorem verify_compilation (m sig : Message) (k : Key) :
    verifyTarget (encode m) (encode sig) (.publicKey (.privateKey k)) = true ↔ sig = .signed m k := by
  cases sig <;> simp [encode, verifyTarget, encoded_equal_iff]

theorem step_compilation (ctx : KeyContext) (op : SourceInstruction) (s : State Message) :
    stepTarget ctx (compileInstruction op) (encodeState s) = (stepSource ctx op s).map encodeState := by
  have he (e : SourceExpr) : evalTarget ctx (encodeState s).locals (compileExpr e) =
      (evalSource ctx s.locals e).map encode := eval_compilation ctx s.locals e
  cases op with
  | assign n expr =>
      simp only [compileInstruction, stepTarget, stepSource, he]
      cases evalSource ctx s.locals expr <;> simp [← encode_assign]
  | emit label expr =>
      simp only [compileInstruction, stepTarget, stepSource, he]
      cases evalSource ctx s.locals expr <;> simp [← encode_observe]
  | requireEqual a b =>
      simp only [compileInstruction, stepTarget, stepSource, he]
      cases evalSource ctx s.locals a <;> cases evalSource ctx s.locals b <;>
        simp [encoded_equal_iff]
  | requireSignature m sig k =>
      simp only [compileInstruction, stepTarget, stepSource, he, evalTarget]
      cases evalSource ctx s.locals m <;> cases evalSource ctx s.locals sig <;> simp
      split <;> simp_all [verify_compilation]
  | verifyBind n m sig k =>
      simp only [compileInstruction, stepTarget, stepSource, he, evalTarget]
      cases evalSource ctx s.locals m <;> cases evalSource ctx s.locals sig <;> simp
      split <;> simp_all [verify_compilation, ← encode_markVerified]
  | requireVerified n =>
      cases h : s.verified n <;> simp [compileInstruction, stepTarget, stepSource, encodeState, h]

def runSource (ctx : KeyContext) : List SourceInstruction → State Message → Option (State Message)
  | [], s => some s
  | op :: rest, s => (stepSource ctx op s).bind (runSource ctx rest)

def runTarget (ctx : KeyContext) : List TargetInstruction → State Target → Option (State Target)
  | [], s => some s
  | op :: rest, s => (stepTarget ctx op s).bind (runTarget ctx rest)

theorem run_compilation (ctx : KeyContext) (program : List SourceInstruction) (s : State Message) :
    runTarget ctx (program.map compileInstruction) (encodeState s) = (runSource ctx program s).map encodeState := by
  induction program generalizing s with
  | nil => rfl
  | cons op rest ih =>
      simp only [List.map_cons, runTarget, runSource, step_compilation]
      cases stepSource ctx op s <;> simp [ih]

theorem source_execution_preserved (ctx : KeyContext) (program : List SourceInstruction)
    (initial final : State Message) (success : runSource ctx program initial = some final) :
    runTarget ctx (program.map compileInstruction) (encodeState initial) = some (encodeState final) := by
  rw [run_compilation, success]
  rfl

theorem target_execution_reflected (ctx : KeyContext) (program : List SourceInstruction)
    (initial : State Message) (target : State Target)
    (success : runTarget ctx (program.map compileInstruction) (encodeState initial) = some target) :
    ∃ final, runSource ctx program initial = some final ∧ encodeState final = target := by
  rw [run_compilation] at success
  cases h : runSource ctx program initial with
  | none => simp [h] at success
  | some final =>
      simp only [h, Option.map_some, Option.some.injEq] at success
      exact ⟨final, rfl, success⟩

theorem run_failure_iff (ctx : KeyContext) (program : List SourceInstruction) (initial : State Message) :
    runTarget ctx (program.map compileInstruction) (encodeState initial) = none ↔
      runSource ctx program initial = none := by
  rw [run_compilation]
  simp

theorem verifyBind_success_iff (ctx : KeyContext) (s final : State Message)
    (n : Nat) (message signature : SourceExpr) (k : Key) :
    stepSource ctx (.verifyBind n message signature k) s = some final ↔
      ∃ m sig, evalSource ctx s.locals message = some m ∧
        evalSource ctx s.locals signature = some sig ∧
        k ∈ ctx.publicKeys ∧ sig = .signed m k ∧ final = markVerified s n := by
  cases hm : evalSource ctx s.locals message <;>
    cases hs : evalSource ctx s.locals signature <;> simp [stepSource, hm, hs]
  simp [and_assoc, eq_comm]

end SylphTRFormal.SignatureBlock

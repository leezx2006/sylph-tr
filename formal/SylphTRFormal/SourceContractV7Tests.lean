import SylphTRFormal.SourceContractV7

/-! Executable positive/negative specifications. These are theorem-level
checks of the bridge and its explicit evaluator, not real protocol proofs or
evidence of Tamarin execution. The actual public candidate is instantiated by
the production exporter independently of these small fixtures. -/
namespace SylphTRFormal.SourceContractV7Tests
open SourceContractV7 MessageTheoryV4 CanonicalTraceV4

def sig (name arity : Nat) (persistent := false) : TamFactSig :=
  ⟨name, arity, persistent, .ordinary⟩

def maps : Maps := {
  values := [("alice", 0), ("bob", 1), ("challenge", 2), ("message", 3), ("signature", 4), ("verified", 5)]
  roles := [("Alice", 0), ("Bob", 1)]
  keys := [("sk", 0), ("pk", 1)]
  states := [("Pending", 0)]
  binders := [("challenge", 0), ("private", 1), ("public", 2), ("received", 3)]
  atoms := [("Alice", 0), ("Bob", 1)] }

def named : Program := {
  maps := maps
  ruleId := 4
  actor := "Alice"
  keys := [⟨"sk", "Alice", "sk", false, sig 10 2 true⟩,
    ⟨"pk", "Alice", "sk", true, sig 11 2 true⟩]
  states := [⟨"Pending", "Alice", ["Alice"], ["challenge"], sig 12 2⟩]
  equality := sig 0 2
  publicValues := [("alice", "Alice"), ("bob", "Bob")]
  operations := [.fresh "Alice" "challenge" "challenge", .create "Pending", .send "Alice" ["challenge"]]
  completion := true
  completionSignature := sig 5 1
  completionFields := ["challenge"] }

/-- Written directly as a numeric fixture, never obtained with translateOp. -/
def actual : SourceStatefulV6.Program := {
  base := {ruleId := 4, actor := 0, keys := [⟨0, 0, 0, false, sig 10 2 true⟩, ⟨1, 0, 0, true, sig 11 2 true⟩], equality := sig 0 2, publicValues := [(0, 0), (1, 1)], operations := [], completion := sig 5 1, completionFields := [2]}
  states := [⟨0, 0, [0], sig 12 2, [2]⟩]
  operations := [.fresh 0 2 0, .create 0, .core (.send 0 [2])]
  completion := true }

def valuation : Nat → MessageTheoryV4.Term
  | 0 => .freshName 10
  | 1 => .freshName 11
  | 2 => .pk (.freshName 11)
  | _ => .freshName 12

def initial : SourceStatefulV6.Effect := {core := SourceAtomicV5.initialEffect actual.base}
def bound : SourceStatefulV6.Effect :=
  {core := {initial.core with locals := (2, .freshName 10) :: initial.core.locals}}

theorem fixture_checked : checkB named actual = true := by decide
theorem fixture_all_valuations (v : Nat → MessageTheoryV4.Term) :
    evaluate named v = SourceStatefulV6.evaluate actual v :=
  checked_evaluate named actual fixture_checked v

-- Complete declaration identity and operation order are mandatory.
example : checkB {named with actor := "Bob"} actual = false := by decide
example : checkB {named with actor := "Unknown"} actual = false := by decide
example : checkB {named with keys := []} actual = false := by decide
example : checkB {named with states := []} actual = false := by decide
example : checkB {named with publicValues := [("bob", "Alice"), ("alice", "Bob")]} actual = false := by decide
example : checkB {named with completion := false} actual = false := by decide
example : checkB {named with completionFields := []} actual = false := by decide
example : checkB {named with completionSignature := sig 6 1} actual = false := by decide
example : checkB {named with operations := named.operations.reverse} actual = false := by decide
example : checkB {named with operations := named.operations ++ [.terminate]} actual = false := by decide
example : checkB {named with maps := {maps with values := ("alias", 2) :: maps.values}} actual = false := by decide
example : checkB {named with maps := {maps with binders := ("other", 0) :: maps.binders}} actual = false := by decide
example : listCheckB [named] [actual] = true := by decide
example : listCheckB [named] [] = false := by decide
example : listCheckB [named] [actual, actual] = false := by decide
example : listCheckB [named, named] [actual] = false := by decide

-- Runtime receive preserves an already bound challenge, even if the incoming
-- binder names another value. Its input and future checks still use that value.
example : (evalOp maps actual valuation (.receive "Alice" [("challenge", "received")]) bound).map
    (fun e => SourceAtomicV5.lookup e.core.locals 2) = some (some (.freshName 10)) := by decide
example : (evalOp maps actual valuation (.receive "Alice" [("challenge", "received")]) initial).map
    (fun e => SourceAtomicV5.lookup e.core.locals 2) = some (some (.freshName 12)) := by decide
example : evalOp maps actual valuation (.receive "Bob" [("challenge", "received")]) initial = none := by decide
example : evalOp maps actual valuation (.receive "Alice" [("missing", "received")]) initial = none := by decide

example : (evalOp maps actual valuation (.build "message" ["alice", "bob", "challenge"]) bound).map
    (fun e => SourceAtomicV5.lookup e.core.locals 3) =
    some (some (.pair (.publicName 0) (.pair (.publicName 1) (.freshName 10)))) := by decide
example : (evalOp maps actual valuation (.build "message" ["bob", "alice", "challenge"]) bound).map
    (fun e => SourceAtomicV5.lookup e.core.locals 3) =
    some (some (.pair (.publicName 1) (.pair (.publicName 0) (.freshName 10)))) := by decide
example : evalOp maps actual valuation (.build "message" ["challenge"]) initial = none := by decide

def messageBound : SourceStatefulV6.Effect :=
  {bound with core := {bound.core with locals := (3, .pair (.publicName 0) (.freshName 10)) :: bound.core.locals}}
example : (evalOp maps actual valuation (.sign "sk" "private" "message" "signature") messageBound).map
    (fun e => e.core.required) = some [⟨sig 10 2 true, [.publicName 0, .freshName 11]⟩] := by decide
example : evalOp maps actual valuation (.sign "pk" "private" "message" "signature") messageBound = none := by decide
example : evalOp maps {actual with base := {actual.base with actor := 1}} valuation
    (.sign "sk" "private" "message" "signature") messageBound = none := by decide

def signed : SourceStatefulV6.Effect :=
  {messageBound with core := {messageBound.core with locals :=
    (4, .sign (.pair (.publicName 0) (.freshName 10)) (.freshName 11)) :: messageBound.core.locals}}
example : (evalOp maps actual valuation (.verify "pk" "public" "signature" "message" "verified") signed).map
    (fun e => e.core.verified) = some [5] := by decide
example : evalOp maps actual valuation (.verify "sk" "private" "signature" "message" "verified") signed = none := by decide
example : (evalOp maps actual valuation (.compare "alice" "bob") signed).map
    (fun e => e.core.guards) = some [(.publicName 0, .publicName 1)] := by decide
example : evalOp maps actual valuation (.compare "alice" "missing") signed = none := by decide

def verificationOps : List Op := [
  .verify "pk" "public" "signature" "message" "verified",
  .emit (sig 20 2) ["alice", "challenge"] ["verified"]]
example : (evalOps maps actual valuation verificationOps signed).isSome = true := by decide
example : evalOps maps actual valuation [
    .verify "pk" "public" "signature" "message" "verified",
    .build "verified" ["alice"], .emit (sig 20 2) ["alice", "challenge"] ["verified"]] signed = none := by decide
example : evalOp maps actual valuation (.emit (sig 20 2) ["alice", "challenge"] ["verified"]) signed = none := by decide

example : (evalOp maps actual valuation (.fresh "Alice" "challenge" "challenge") initial).map
    (fun e => e.freshBinders) = some [0] := by decide
example : evalOp maps actual valuation (.fresh "Bob" "challenge" "challenge") initial = none := by decide
example : (evalOp maps actual valuation (.create "Pending") bound).map
    (fun e => e.linearConclusions) = some [⟨sig 12 2, [.publicName 0, .freshName 10]⟩] := by decide
example : evalOp maps actual valuation (.create "Pending") initial = none := by decide
example : (evalOp maps actual valuation (.read "Pending" true [("challenge", "challenge")]) initial).map
    (fun e => e.linearPremises) = some [⟨sig 12 2, [.publicName 0, .freshName 10]⟩] := by decide
example : evalOp maps actual valuation (.read "Pending" false [("challenge", "challenge")]) initial = none := by decide
example : evalOp maps actual valuation (.read "Pending" true []) initial = none := by decide
example : evalOp maps actual valuation (.read "Pending" true [("alice", "challenge")]) initial = none := by decide
example : evalOp maps {actual with base := {actual.base with actor := 1}} valuation
    (.read "Pending" true [("challenge", "challenge")]) initial = none := by decide

def persistent : SourceStatefulV6.Program :=
  {actual with states := [⟨0, 0, [0], sig 12 2 true, [2]⟩]}
example : (evalOp maps persistent valuation (.read "Pending" false [("challenge", "challenge")]) initial).map
    (fun e => (e.core.required, e.linearPremises)) =
    some ([⟨sig 12 2 true, [.publicName 0, .freshName 10]⟩], []) := by decide
example : evalOp maps persistent valuation (.read "Pending" true [("challenge", "challenge")]) initial = none := by decide
example : (evalOp maps actual valuation (.send "Alice" ["challenge"]) bound).map
    (fun e => e.core.outputs) = some [.freshName 10] := by decide
example : evalOp maps actual valuation (.send "Bob" ["challenge"]) bound = none := by decide
example : evalOps maps actual valuation [.terminate] bound = some bound := by decide
example : evalOps maps actual valuation [.terminate, .send "Alice" ["challenge"]] bound = none := by decide

example : (evalOp maps actual valuation (.register "sk" "pk" "private" (sig 30 1)) initial).map
    (fun e => (e.core.outputs, e.persistentConclusions, e.freshBinders)) =
    some ([.pk (.freshName 11)], [⟨sig 10 2 true, [.publicName 0, .freshName 11]⟩,
      ⟨sig 11 2 true, [.publicName 0, .pk (.freshName 11)]⟩], [1]) := by decide
example : evalOp maps actual valuation (.register "pk" "sk" "private" (sig 30 1)) initial = none := by decide
example : evalOp maps {actual with base := {actual.base with keys :=
    [⟨0, 0, 0, false, sig 10 2 true⟩, ⟨1, 1, 0, true, sig 11 2 true⟩]}} valuation
    (.register "sk" "pk" "private" (sig 30 1)) initial = none := by decide

theorem fixture_run_correspondence (before trace after) :
    SourceContractV7.Run [named] before trace after ↔
      SourceStatefulV6.SourceRun [actual] before trace after :=
  checked_run_iff [named] [actual] (by decide) before trace after

#print axioms fixture_all_valuations
#print axioms fixture_run_correspondence

end SylphTRFormal.SourceContractV7Tests

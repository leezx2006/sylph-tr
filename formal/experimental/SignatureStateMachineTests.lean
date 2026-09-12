import SignatureStateMachine
open SylphTRFormal.SignatureCryptoTerms SylphTRFormal.SignatureBlock
open SylphTRFormal.SignatureStateFrames SylphTRFormal.SignatureStateMachine

def noInput : Nat → Option Message := fun _ => none
def signerKey : Key := ⟨0, 8⟩
def contexts : Nat → KeyContext := fun _ => ⟨[], [signerKey]⟩
def access : AccessPolicy := fun id => if id = 12 then [3, 4] else []
def initialMachine : Machine Message := ⟨⟨noInput, [], fun _ => false⟩, [], 3⟩
def received : Nat → Option Message := fun i =>
  if i = 0 then some (.atom 77) else if i = 1 then some (.signed (.atom 77) signerKey) else none
def savedHeader (persistent : Bool) : Header := ⟨12, 3, persistent⟩
def savedLayout : List Field := [.message 0, .verified 4]

def freshOnly : List SourceOp := [.fresh 6 (.atom 9001)]
example : (runSourceMachine access contexts freshOnly initialMachine).map
    (fun m => m.runtime.locals 6) = some (some (.atom 9001)) := by decide
example : (runTargetMachine access contexts (freshOnly.map compileOp) (encodeMachine initialMachine)).map
    (fun m => m.runtime.locals 6) = some (some (encode (.atom 9001))) := by decide

def transfer (persistent : Bool) : List SourceOp := [
  .enterRule 3 received,
  .block [.verifyBind 4 (.ref 0) (.ref 1) signerKey],
  .save (savedHeader persistent) savedLayout,
  .enterRule 4 noInput,
  .load 0 (savedHeader persistent) savedLayout,
  .block [.requireVerified 4, .emit 88 (.ref 0)]]

example : (runSourceMachine access contexts (transfer false) initialMachine).map
    (fun m => m.runtime.events) = some [(88, .atom 77)] := by decide
example : (runTargetMachine access contexts ((transfer false).map compileOp) (encodeMachine initialMachine)).map
    (fun m => m.runtime.events) = some [(88, encode (.atom 77))] := by decide
example : (runSourceMachine access contexts (transfer false) initialMachine).map
    (fun m => m.pool.length) = some 0 := by decide
example : (runSourceMachine access contexts (transfer true) initialMachine).map
    (fun m => m.pool.length) = some 1 := by decide
example : (runSourceMachine access contexts ((transfer false) ++ [.load 0 (savedHeader false) savedLayout]) initialMachine).isNone = true := by decide
example : (runSourceMachine access contexts ((transfer true) ++ [.load 0 (savedHeader true) savedLayout]) initialMachine).isSome = true := by decide
example : (runSourceMachine access contexts ((transfer true) ++ [.load 1 (savedHeader true) savedLayout]) initialMachine).isNone = true := by decide
example : (runSourceMachine access contexts ((transfer true) ++ [.enterRule 9 noInput, .load 0 (savedHeader true) savedLayout]) initialMachine).isNone = true := by decide
example : (runSourceMachine access contexts ((transfer true) ++ [.load 0 ⟨12, 9, true⟩ savedLayout]) initialMachine).isNone = true := by decide
example : (runSourceMachine access contexts ((transfer true) ++ [.load 0 (savedHeader false) savedLayout]) initialMachine).isNone = true := by decide
example : (runSourceMachine access contexts ((transfer true) ++ [.load 0 (savedHeader true) [.verified 4, .message 0]]) initialMachine).isNone = true := by decide
example : (runSourceMachine access contexts ((transfer true) ++ [.enterRule 4 noInput, .block [.requireVerified 4]]) initialMachine).isNone = true := by decide
example : (runSourceMachine access contexts [.enterRule 3 (fun _ => some (.atom 77)), .save (savedHeader false) [.verified 4]] initialMachine).isNone = true := by decide
example : (runSourceMachine access contexts [.enterRule 9 received, .save (savedHeader false) [.message 0]] initialMachine).isNone = true := by decide
example : selectFrame 1 ([10, 20, 30] : List Nat) = some (20, [10, 30]) := by decide
example : selectFrame 0 ([10, 10] : List Nat) = some (10, [10]) := by decide
example : selectFrame 2 ([10, 20] : List Nat) = none := by decide

#print axioms selectFrame_map
#print axioms selectFrame_length
#print axioms save_compilation
#print axioms load_compilation
#print axioms step_machine_compilation
#print axioms run_machine_compilation
#print axioms resume_checked_pool_compilation
#print axioms machine_failure_iff
#print axioms machine_target_reflected
#print axioms enterRule_clears_verification
#print axioms fresh_compilation

-- General resource guarantees, not just the concrete two-role example above.
example {α : Type} [DecidableEq α] (policy : AccessPolicy) (index : Nat) (header : Header)
    (layout : List Field) (before after : Machine α)
    (linear : header.persistent = false)
    (success : load policy index header layout before = some after) :
    after.pool.length + 1 = before.pool.length :=
  load_linear_length policy index header layout before after linear success

example {α : Type} [DecidableEq α] (policy : AccessPolicy) (index : Nat) (header : Header)
    (layout : List Field) (before after : Machine α)
    (persistent : header.persistent = true)
    (success : load policy index header layout before = some after) :
    after.pool = before.pool :=
  load_persistent_pool policy index header layout before after persistent success

#print axioms load_linear_length
#print axioms load_persistent_pool

-- Two premises sharing a variable must match, not overwrite its first value.
def sharedFrames (rightValue : Nat) : Machine Message :=
  ⟨⟨noInput, [], fun _ => false⟩,
   [⟨⟨12, 3, false⟩, [.message 0], [.message (.atom 10)]⟩,
    ⟨⟨13, 3, false⟩, [.message 0], [.message (.atom rightValue)]⟩], 3⟩
def sharedLoads : List SourceOp :=
  [.load 0 ⟨12, 3, false⟩ [.message 0], .load 0 ⟨13, 3, false⟩ [.message 0]]
example : (runSourceMachine (fun _ => [3]) contexts sharedLoads (sharedFrames 20)).isNone = true := by decide
example : (runTargetMachine (fun _ => [3]) contexts (sharedLoads.map compileOp)
    (encodeMachine (sharedFrames 20))).isNone = true := by decide
example : (runSourceMachine (fun _ => [3]) contexts sharedLoads (sharedFrames 10)).map
    (fun m => (m.runtime.locals 0, m.pool.length)) = some (some (.atom 10), 0) := by decide
example : (runSourceMachine (fun _ => [3]) contexts sharedLoads
    {sharedFrames 10 with runtime := ⟨fun n => if n = 0 then some (.atom 99) else none, [], fun _ => false⟩}).isNone = true := by decide

example {α : Type} [DecidableEq α] (policy : AccessPolicy) (index : Nat) (header : Header)
    (layout : List Field) (before after : Machine α)
    (success : load policy index header layout before = some after)
    (slot : Nat) (value : α) (bound : before.runtime.locals slot = some value) :
    after.runtime.locals slot = some value :=
  load_preserves_bound policy index header layout before after success slot value bound

#print axioms load_preserves_bound

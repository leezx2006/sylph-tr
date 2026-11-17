import SignatureCompilationCertificate

namespace SylphTRFormal.SignatureCompilationCertificate.Tests
open SignatureCryptoTerms SignatureBlock SignatureStateFrames SignatureStateMachine

-- Break caught: the checker must admit independently written faithful output.
def source : List SourceProgramOp := [
  .enterRule 0 3,
  .block [.assign 2 (.sign (.ref 1) ⟨0, 7⟩),
          .verifyBind 9 (.ref 1) (.ref 2) ⟨0, 7⟩, .requireVerified 9],
  .save ⟨4, 0, false⟩ [.message 1, .verified 9],
  .enterRule 0 5,
  .load 6 ⟨4, 0, false⟩ [.message 1, .verified 9],
  .block [.requireVerified 9, .emit 8 (.ref 1)]
]

def target : List TargetProgramOp := [
  .enterRule 0 3,
  .block [.assign 2 (.binary .sign (.ref 1) (.privateKey ⟨0, 7⟩)),
          .verifyBind 9 (.ref 1) (.ref 2) (.registeredPublic ⟨0, 7⟩), .requireVerified 9],
  .save ⟨4, 0, false⟩ [.message 1, .verified 9],
  .enterRule 0 5,
  .load 6 ⟨4, 0, false⟩ [.message 1, .verified 9],
  .block [.requireVerified 9, .emit 8 (.ref 1)]
]

example : checkProgram source target = true := by decide

-- Break caught: same-owner key substitution must not pass structural checking.
example : checkProgram [.block [.assign 2 (.sign (.ref 1) ⟨0, 7⟩)]]
    [.block [.assign 2 (.binary .sign (.ref 1) (.privateKey ⟨0, 8⟩))]] = false := by decide

-- Break caught: dropping the authentication guard cannot be hidden by one
-- favorable initial state on which the remaining emit would still succeed.
example : checkProgram [.block [.requireVerified 9, .emit 8 (.ref 1)]]
    [.block [.emit 8 (.ref 1)]] = false := by decide

-- Break caught: a linear state cannot be compiled into a persistent one.
example : checkProgram [.save ⟨4, 0, false⟩ [.message 1]]
    [.save ⟨4, 0, true⟩ [.message 1]] = false := by decide

-- Break caught: checked lists cover the whole declared segment, including tail.
example : checkProgram [.block [.emit 8 (.ref 1)], .fresh 2 (.atom 3)]
    [.block [.emit 8 (.ref 1)]] = false := by decide

-- Break caught: external input identity and selected state-instance identity
-- remain explicit syntax, not unchecked function equality assumptions.
example : checkProgram [.enterRule 0 3] [.enterRule 0 4] = false := by decide
example : checkProgram [.load 6 ⟨4, 0, false⟩ [.message 1]]
    [.load 7 ⟨4, 0, false⟩ [.message 1]] = false := by decide

-- The result is universally quantified over inputs, policies, key contexts and
-- initial machines. This theorem does not run or select a successful trace.
example (policy : AccessPolicy) (contexts : Nat → KeyContext)
    (inputs : Nat → Nat → Option Message) (indices : Nat → Nat)
    (initial : Machine Message) :
    runTargetMachine policy contexts
      (target.map (interpretTarget (fun i n => (inputs i n).map encode) indices))
      (encodeMachine initial) =
    (runSourceMachine policy contexts (source.map (interpretSource inputs indices)) initial).map encodeMachine :=
  checked_program_execution (by decide : checkProgram source target = true)
    policy contexts inputs indices initial

example (policy : AccessPolicy) (contexts : Nat → KeyContext)
    (inputs : Nat → Nat → Option Message) (indices : Nat → Nat)
    (initial : Machine Message) :
    runTargetMachine policy contexts
      (target.map (interpretTarget (fun i n => (inputs i n).map encode) indices))
      (encodeMachine initial) = none ↔
    runSourceMachine policy contexts (source.map (interpretSource inputs indices)) initial = none :=
  checked_program_failure_iff (by decide : checkProgram source target = true)
    policy contexts inputs indices initial

#print axioms checked_program_execution
#print axioms checked_program_failure_iff
#print axioms checked_program_target_reflected

end SylphTRFormal.SignatureCompilationCertificate.Tests

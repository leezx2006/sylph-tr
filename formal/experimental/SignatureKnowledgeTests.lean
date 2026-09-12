import SignatureKnowledge

set_option autoImplicit false

open SylphTRFormal.SignatureCryptoTerms
open SylphTRFormal.SignatureKnowledge

-- Ground development regressions. No Python or trace-refinement claim.
private def alice : Key := ⟨1, 10⟩
private def otherAliceKey : Key := ⟨1, 11⟩
private def secret : Message := .atom 100

-- Receiving an ordinary signature cannot license tuple extraction.
example : checkProgram [.signed secret alice] []
    [.first secret (.atom 200)] = false := by decide

-- A received ciphertext is not plaintext knowledge.
example : checkProgram [.encrypted secret alice] []
    [.pair secret (.atom 200)] = false := by decide

example : checkProgram [.encrypted secret alice] [otherAliceKey]
    [.decrypt secret alice] = false := by decide

example : checkProgram [.encrypted secret alice] [alice]
    [.decrypt secret alice, .pair secret secret] = true := by decide

example : checkProgram [.pair secret (.atom 200)] []
    [.first secret (.atom 200), .sign secret alice] = false := by decide

example : checkProgram [secret] [alice]
    [.publishKey alice, .encrypt secret alice, .sign (.encrypted secret alice) alice]
    = true := by decide

example (known : List Message) (keys : List Key) (program : List Step)
    (accepted : checkProgram known keys program = true) :
    ∀ m ∈ runMessages known program,
      Derives (encodeContext known keys) (encode m) :=
  accepted_program_sound known keys program accepted

#print axioms accepted_program_sound
#print axioms enabled_step_sound
#print axioms derivation_preserves_hidden_atom

example (n : Nat) (k : Key) :
    ¬ Derives [encode (.signed (.atom n) k)] (encode (.atom n)) :=
  ordinary_signature_does_not_reveal_atom n k

#print axioms ordinary_signature_does_not_reveal_atom

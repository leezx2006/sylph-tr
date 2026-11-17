import SignatureStateMachine

/-!
Result checking for concrete source/target PROGRAM PAIRS in the existing
experimental signature machine. The checker compares the entire structural
program, not the result of one execution. Its soundness theorem quantifies over
all encoded initial machines, access policies, key-context families, input
families and frame-selection families.

The small syntax below replaces function-valued enterRule inputs and selected
load indices by symbolic parameter IDs solely to make program equality
decidable. Interpretation reuses SignatureStateMachine unchanged; this is not a
new operational semantics. No assumption that a step preserves behavior is
added: the result follows from the existing concrete run_machine_compilation.

An exporter must independently extract source and actual target programs and
reject unsupported or uncovered operations. Passing this checker certifies the
given normalized program pair only. It does not establish Python extraction,
source scheduling/normalization, raw .spthy parsing, Tamarin MSR atomicity,
attacker closure, fresh allocation, initial-state reachability or protocol
security. Shared external inputs are explicit parameters, not an assumed
network simulation. A partial fragment is not a whole-protocol certificate.
-/
set_option autoImplicit false
namespace SylphTRFormal.SignatureCompilationCertificate
open SignatureCryptoTerms SignatureBlock SignatureStateFrames SignatureStateMachine

-- Syntax-only equality is computable; no equality on function-valued machine
-- states or external input environments is assumed.
deriving instance DecidableEq for TargetExpr
deriving instance DecidableEq for TargetInstruction

inductive SourceProgramOp where
  | block : List SourceInstruction → SourceProgramOp
  | enterRule : Nat → Nat → SourceProgramOp
  | fresh : Nat → Message → SourceProgramOp
  | save : Header → List Field → SourceProgramOp
  | load : Nat → Header → List Field → SourceProgramOp

inductive TargetProgramOp where
  | block : List TargetInstruction → TargetProgramOp
  | enterRule : Nat → Nat → TargetProgramOp
  | fresh : Nat → Target → TargetProgramOp
  | save : Header → List Field → TargetProgramOp
  | load : Nat → Header → List Field → TargetProgramOp
  deriving DecidableEq

def compileProgramOp : SourceProgramOp → TargetProgramOp
  | .block code => .block (code.map compileInstruction)
  | .enterRule actor inputId => .enterRule actor inputId
  | .fresh slot value => .fresh slot (encode value)
  | .save header layout => .save header layout
  | .load selectionId header layout => .load selectionId header layout

def interpretSource (inputs : Nat → Nat → Option Message) (frameIndices : Nat → Nat) :
    SourceProgramOp → SourceOp
  | .block code => .block code
  | .enterRule actor inputId => .enterRule actor (inputs inputId)
  | .fresh slot value => .fresh slot value
  | .save header layout => .save header layout
  | .load selectionId header layout => .load (frameIndices selectionId) header layout

def interpretTarget (inputs : Nat → Nat → Option Target) (frameIndices : Nat → Nat) :
    TargetProgramOp → TargetOp
  | .block code => .block code
  | .enterRule actor inputId => .enterRule actor (inputs inputId)
  | .fresh slot value => .fresh slot value
  | .save header layout => .save header layout
  | .load selectionId header layout => .load (frameIndices selectionId) header layout

def checkProgram (source : List SourceProgramOp) (target : List TargetProgramOp) : Bool :=
  decide (target = source.map compileProgramOp)

theorem checkProgram_iff (source : List SourceProgramOp) (target : List TargetProgramOp) :
    checkProgram source target = true ↔ target = source.map compileProgramOp := by
  simp [checkProgram]

theorem checkProgram_sound {source : List SourceProgramOp} {target : List TargetProgramOp}
    (checked : checkProgram source target = true) : target = source.map compileProgramOp :=
  (checkProgram_iff source target).mp checked

theorem checked_length {source : List SourceProgramOp} {target : List TargetProgramOp}
    (checked : checkProgram source target = true) : target.length = source.length := by
  rw [checkProgram_sound checked, List.length_map]

theorem interpret_compilation (inputs : Nat → Nat → Option Message) (frameIndices : Nat → Nat)
    (operation : SourceProgramOp) :
    interpretTarget (fun i n => (inputs i n).map encode) frameIndices (compileProgramOp operation) =
    compileOp (interpretSource inputs frameIndices operation) := by
  cases operation <;> rfl

theorem checked_program_translation {source : List SourceProgramOp} {target : List TargetProgramOp}
    (checked : checkProgram source target = true)
    (inputs : Nat → Nat → Option Message) (frameIndices : Nat → Nat) :
    target.map (interpretTarget (fun i n => (inputs i n).map encode) frameIndices) =
    (source.map (interpretSource inputs frameIndices)).map compileOp := by
  rw [checkProgram_sound checked]
  clear checked target
  induction source with
  | nil => rfl
  | cons operation rest ih => simp only [List.map_cons, interpret_compilation, ih]

theorem checked_program_execution {source : List SourceProgramOp} {target : List TargetProgramOp}
    (checked : checkProgram source target = true)
    (policy : AccessPolicy) (contexts : Nat → KeyContext)
    (inputs : Nat → Nat → Option Message) (frameIndices : Nat → Nat)
    (initial : Machine Message) :
    runTargetMachine policy contexts
      (target.map (interpretTarget (fun i n => (inputs i n).map encode) frameIndices))
      (encodeMachine initial) =
    (runSourceMachine policy contexts (source.map (interpretSource inputs frameIndices)) initial).map encodeMachine := by
  rw [checked_program_translation checked inputs frameIndices]
  exact run_machine_compilation policy contexts (source.map (interpretSource inputs frameIndices)) initial

theorem checked_program_failure_iff {source : List SourceProgramOp} {target : List TargetProgramOp}
    (checked : checkProgram source target = true)
    (policy : AccessPolicy) (contexts : Nat → KeyContext)
    (inputs : Nat → Nat → Option Message) (frameIndices : Nat → Nat)
    (initial : Machine Message) :
    runTargetMachine policy contexts
      (target.map (interpretTarget (fun i n => (inputs i n).map encode) frameIndices))
      (encodeMachine initial) = none ↔
    runSourceMachine policy contexts (source.map (interpretSource inputs frameIndices)) initial = none := by
  rw [checked_program_execution checked policy contexts inputs frameIndices initial]
  simp

theorem checked_program_source_preserved {source : List SourceProgramOp} {target : List TargetProgramOp}
    (checked : checkProgram source target = true)
    (policy : AccessPolicy) (contexts : Nat → KeyContext)
    (inputs : Nat → Nat → Option Message) (frameIndices : Nat → Nat)
    (initial final : Machine Message)
    (success : runSourceMachine policy contexts (source.map (interpretSource inputs frameIndices)) initial = some final) :
    runTargetMachine policy contexts
      (target.map (interpretTarget (fun i n => (inputs i n).map encode) frameIndices))
      (encodeMachine initial) = some (encodeMachine final) := by
  rw [checked_program_execution checked policy contexts inputs frameIndices initial, success]
  rfl

theorem checked_program_target_reflected {source : List SourceProgramOp} {target : List TargetProgramOp}
    (checked : checkProgram source target = true)
    (policy : AccessPolicy) (contexts : Nat → KeyContext)
    (inputs : Nat → Nat → Option Message) (frameIndices : Nat → Nat)
    (initial : Machine Message) (targetFinal : Machine Target)
    (success : runTargetMachine policy contexts
      (target.map (interpretTarget (fun i n => (inputs i n).map encode) frameIndices))
      (encodeMachine initial) = some targetFinal) :
    ∃ sourceFinal,
      runSourceMachine policy contexts (source.map (interpretSource inputs frameIndices)) initial = some sourceFinal ∧
      encodeMachine sourceFinal = targetFinal := by
  rw [checked_program_execution checked policy contexts inputs frameIndices initial] at success
  cases h : runSourceMachine policy contexts (source.map (interpretSource inputs frameIndices)) initial with
  | none => simp [h] at success
  | some sourceFinal =>
      simp only [h, Option.map_some, Option.some.injEq] at success
      exact ⟨sourceFinal, rfl, success⟩

end SylphTRFormal.SignatureCompilationCertificate

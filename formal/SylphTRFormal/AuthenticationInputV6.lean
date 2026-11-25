import SylphTRFormal.SourceAtomicV5

/-! A limited, independent named-reference connection.  The input list is the
ordered named fields read from the frozen declarations; the numeric list is
read from the actual source program.  Accepting the certificate preserves field
evaluation and tuple construction for every pair of corresponding runtime
environments.  JSON parsing and construction of these two lists remain Python
TCB; this module does not prove those parsers or protocol authentication. -/
namespace SylphTRFormal.AuthenticationInputV6
open MessageTheoryV4

abbrev ReferenceMap := List (String × Nat)

def resolve : ReferenceMap → String → Option Nat
  | [], _ => none
  | (name, reference) :: rest, wanted =>
      if name = wanted then some reference else resolve rest wanted

def translate (references : ReferenceMap) : List String → Option (List Nat)
  | [] => some []
  | name :: rest => do return (← resolve references name) :: (← translate references rest)

def mapCheckB (references : ReferenceMap) : Bool :=
  references.all fun left => references.all fun right =>
    decide ((left.1 = right.1 ↔ left.2 = right.2))

def checkB (references : ReferenceMap) (named : List String) (encoded : List Nat) : Bool :=
  mapCheckB references && decide (translate references named = some encoded)

def namedRead (environment : String → Option MessageTheoryV4.Term) :
    List String → Option (List MessageTheoryV4.Term)
  | [] => some []
  | name :: rest => do return (← environment name) :: (← namedRead environment rest)

def Corresponds (references : ReferenceMap) (named : String → Option MessageTheoryV4.Term)
    (numeric : List (Nat × MessageTheoryV4.Term)) : Prop :=
  ∀ name reference, resolve references name = some reference →
    named name = SourceAtomicV5.lookup numeric reference

theorem checkB_sound (checked : checkB references named encoded = true) :
    mapCheckB references = true ∧ translate references named = some encoded := by
  simpa only [checkB, Bool.and_eq_true, decide_eq_true_eq] using checked

theorem checked_identity_separation (checked : mapCheckB references = true)
    (leftMember : left ∈ references) (rightMember : right ∈ references) :
    left.1 = right.1 ↔ left.2 = right.2 := by
  have allRows := List.all_eq_true.mp checked left leftMember
  exact of_decide_eq_true (List.all_eq_true.mp allRows right rightMember)

theorem translated_fields_denote
    (translated : translate references fields = some encoded)
    (corresponding : Corresponds references named numeric) :
    namedRead named fields = SourceAtomicV5.readRefs numeric encoded := by
  induction fields generalizing encoded with
  | nil =>
      simp only [translate, Option.some.injEq] at translated
      subst encoded
      rfl
  | cons name rest ih =>
      cases found : resolve references name with
      | none => simp [translate, found] at translated
      | some reference =>
          cases tail : translate references rest with
          | none => simp [translate, found, tail] at translated
          | some refs =>
              simp [translate, found, tail] at translated
              subst encoded
              simp only [namedRead, SourceAtomicV5.readRefs]
              rw [corresponding name reference found, ih tail]

theorem checked_fields_denote (checked : checkB references fields encoded = true)
    (corresponding : Corresponds references named numeric) :
    namedRead named fields = SourceAtomicV5.readRefs numeric encoded :=
  translated_fields_denote (checkB_sound checked).2 corresponding

theorem checked_tuple_denotes (checked : checkB references fields encoded = true)
    (corresponding : Corresponds references named numeric) :
    (namedRead named fields).bind SourceAtomicV5.pack =
      (SourceAtomicV5.readRefs numeric encoded).bind SourceAtomicV5.pack := by
  rw [checked_fields_denote checked corresponding]

/- The relation can always be instantiated from the actual numeric locals;
the theorem is not contingent on the existence of a separately postulated
matching environment.  Rebinding numeric locals changes its named meaning. -/
def interpretNames (references : ReferenceMap) (numeric : List (Nat × MessageTheoryV4.Term))
    (name : String) : Option MessageTheoryV4.Term :=
  (resolve references name).bind (SourceAtomicV5.lookup numeric)

theorem interpreted_locals_correspond (references : ReferenceMap)
    (numeric : List (Nat × MessageTheoryV4.Term)) :
    Corresponds references (interpretNames references numeric) numeric := by
  intro name reference found
  simp [interpretNames, found]

theorem checked_interpreted_fields (checked : checkB references fields encoded = true)
    (numeric : List (Nat × MessageTheoryV4.Term)) :
    namedRead (interpretNames references numeric) fields = SourceAtomicV5.readRefs numeric encoded :=
  checked_fields_denote checked (interpreted_locals_correspond references numeric)

end SylphTRFormal.AuthenticationInputV6

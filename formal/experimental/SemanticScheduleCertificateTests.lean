import SemanticScheduleCertificate

open SylphTRFormal.SemanticScheduleCertificate

/- Boundary witnesses use literal input/output bodies. Changing the checker to
accept a dropped, duplicated, altered or wrongly ordered step must fail these
examples. This is sorting of construction records, not Tamarin firing order. -/

private def a : Step := ⟨0, [65, 10, 1]⟩
private def b : Step := ⟨1, [66, 20, 2]⟩
private def c : Step := ⟨2, [67, 30, 3]⟩
private def plain (order : List Nat) : Certificate := ⟨order, false, false⟩

-- The input contains the consumer first; only complete records may move.
example : check [b, a, c] [a, b, c] [⟨0, 1⟩, ⟨1, 2⟩]
    (plain [0, 1, 2]) = true := by decide
example : check [] [] [] (plain []) = true := by decide
example : check [a, b] [a] [] (plain [0]) = false := by decide
example : check [a, b] [a, a] [] (plain [0, 0]) = false := by decide
example : check [a, b] [a, ⟨1, [66, 20, 999]⟩] []
    (plain [0, 1]) = false := by decide
example : check [a, b] [a, b] [⟨1, 0⟩] (plain [0, 1]) = false := by decide
example : check [a, b] [a, b] [⟨0, 1⟩, ⟨1, 0⟩]
    (plain [0, 1]) = false := by decide
example : check [a, b] [a, b] [⟨0, 3⟩] (plain [0, 1]) = false := by decide
example : check [a] [a] [⟨0, 0⟩] (plain [0]) = false := by decide
example : check [a, b] [a, b] [] (plain [1, 0]) = false := by decide
example : check [a, ⟨0, [12]⟩] [a, ⟨0, [12]⟩] []
    (plain [0, 0]) = false := by decide
-- Even body-preserving records cannot turn an unproved normalization flag
-- into a full raw-input schedule certificate.
example : check [a, b] [a, b] [] ⟨[0, 1], true, false⟩ = false := by decide
example : check [a, b] [a, b] [] ⟨[0, 1], false, true⟩ = false := by decide
-- A non-stable topological order can be certified: optimality/stability are
-- not claimed, only the supplied dependency constraints.
example : check [a, b, c] [c, a, b] [⟨0, 1⟩] (plain [2, 0, 1]) = true := by decide

-- Axiom audit: these must not depend on sorryAx or project-specific axioms.
#print axioms removeOnce_sound
#print axioms permutationB_sound
#print axioms uniqueB_sound
#print axioms beforeB_sound
#print axioms check_sound
#print axioms check_preserves_bodies
#print axioms check_respects_declared_edges
#print axioms check_no_unproved_rewrites

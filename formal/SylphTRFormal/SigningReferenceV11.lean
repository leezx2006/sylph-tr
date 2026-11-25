import SylphTRFormal.ReferenceSyntaxV11

/-! Equations transcribed from the pinned signing/pairing signature. The
ambient carrier also has MAC for compatibility; `SigningOnly` excludes it.
The generated congruence below has no MAC constructor. Statements about the
admitted reference algebra explicitly restrict BOTH endpoints. This proves
term-algebra correspondence, not intruder deduction or official runs. -/
namespace SylphTRFormal.SigningReferenceV11
open MessageTheoryV4

def interpret (vars : SurfaceSyntaxV8.VarSort → String → Term) (atoms : String → Nat) :
    ReferenceSyntaxV11.Term → Option TargetTerm
  | .variable "" n => some (encode (vars .message n))
  | .variable "~" n => some (encode (vars .fresh n))
  | .variable "$" n => some (encode (vars .publicName n))
  | .publicName n => some (.publicConst (atoms n))
  | .constant "true" => some .trueConst
  | .unary n a => do
    let a ← interpret vars atoms a
    match n with
    | "pk" => some (.app1 .pk a) | "fst" => some (.app1 .fst a) | "snd" => some (.app1 .snd a)
    | _ => none
  | .binary n a b => do
    let a ← interpret vars atoms a; let b ← interpret vars atoms b
    match n with
    | "pair" => some (.tuple a b) | "sign" => some (.app2 .sign a b) | _ => none
  | .ternary "verify" a b c => do
    let a ← interpret vars atoms a; let b ← interpret vars atoms b; let c ← interpret vars atoms c
    some (.app3 .verify a b c)
  | _ => none

theorem interpretation_commutes (t : SurfaceSyntaxV8.Term) (vars) (atoms) :
    interpret vars atoms (ReferenceSyntaxV11.term t) = some (encode (SurfaceSyntaxV8.denote vars atoms t)) := by
  induction t with
  | «variable» s n => cases s <;> rfl
  | _ => simp_all [ReferenceSyntaxV11.term, interpret, SurfaceSyntaxV8.denote, encode]

def SigningOnly : TargetTerm → Prop
  | .variable _ _ | .publicConst _ | .freshConst _ | .trueConst => True
  | .tuple a b | .app2 .sign a b => SigningOnly a ∧ SigningOnly b
  | .app2 .mac _ _ => False
  | .app1 _ a => SigningOnly a
  | .app3 .verify a b c => SigningOnly a ∧ SigningOnly b ∧ SigningOnly c

inductive Equation : TargetTerm → TargetTerm → Prop where
  | refl (t) : Equation t t
  | symm : Equation a b → Equation b a
  | trans : Equation a b → Equation b c → Equation a c
  | pair : Equation a b → Equation c d → Equation (.tuple a c) (.tuple b d)
  | unary (f) : Equation a b → Equation (.app1 f a) (.app1 f b)
  | sign : Equation a b → Equation c d → Equation (.app2 .sign a c) (.app2 .sign b d)
  | verify : Equation a b → Equation c d → Equation e f → Equation (.app3 .verify a c e) (.app3 .verify b d f)
  | signing (m k) : Equation (.app3 .verify (.app2 .sign m k) m (.app1 .pk k)) .trueConst
  | firstPair (a b) : Equation (.app1 .fst (.tuple a b)) a
  | secondPair (a b) : Equation (.app1 .snd (.tuple a b)) b

theorem sound (h : Equation a b) : TargetEquation a b := by
  induction h with
  | refl => exact .refl _
  | symm _ ih => exact .symm ih
  | trans _ _ ia ib => exact .trans ia ib
  | pair _ _ ia ib => exact .tuple ia ib
  | unary f _ ih => exact .app1 f ih
  | sign _ _ ia ib => exact .app2 .sign ia ib
  | verify _ _ _ ia ib ic => exact .app3 .verify ia ib ic
  | signing => exact .signing _ _
  | firstPair => exact .firstPair _ _
  | secondPair => exact .secondPair _ _

theorem reduce_first (t) : Equation (.app1 .fst t) (reduceFirstTarget t) := by
  cases t <;> first | exact .firstPair _ _ | exact .refl _
theorem reduce_second (t) : Equation (.app1 .snd t) (reduceSecondTarget t) := by
  cases t <;> first | exact .secondPair _ _ | exact .refl _
theorem reduce_verify (s m k) : Equation (.app3 .verify s m k) (reduceVerifyTarget s m k) := by
  unfold reduceVerifyTarget
  split
  next a b c =>
    split
    next h => obtain ⟨rfl,rfl⟩ := h; exact .signing _ _
    next => exact .refl _
  next => exact .refl _

theorem normalization_derivable (t) (scope : SigningOnly t) : Equation t (normalizeTarget t) := by
  induction t with
  | «variable» | publicConst | freshConst | trueConst => exact .refl _
  | tuple a b ia ib => exact .pair (ia scope.1) (ib scope.2)
  | app1 f a ih =>
    cases f with
    | pk => exact .unary .pk (ih scope)
    | fst => exact .trans (.unary .fst (ih scope)) (reduce_first _)
    | snd => exact .trans (.unary .snd (ih scope)) (reduce_second _)
  | app2 f a b ia ib =>
    cases f with
    | mac => exact False.elim scope
    | sign => exact .sign (ia scope.1) (ib scope.2)
  | app3 f a b c ia ib ic =>
    cases f
    exact .trans (.verify (ia scope.1) (ib scope.2.1) (ic scope.2.2)) (reduce_verify _ _ _)

theorem equality_iff (ha : SigningOnly a) (hb : SigningOnly b) :
    Equation a b ↔ TargetEqualModulo a b := by
  constructor
  · intro h; exact (target_equal_modulo_iff_equation _ _).mpr (sound h)
  · intro h
    exact .trans (normalization_derivable a ha) (h ▸ Equation.symm (normalization_derivable b hb))

theorem source_equality_iff (ha : SigningOnly (encode a)) (hb : SigningOnly (encode b)) :
    Equation (encode a) (encode b) ↔ EqualModulo a b :=
  (equality_iff ha hb).trans (equations_correspond a b)

theorem substitution_closed (t) (ht : SigningOnly t) (rho : Nat → TargetTerm)
    (hr : ∀ n, SigningOnly (rho n)) : SigningOnly (substituteTarget rho t) := by
  induction t with
  | «variable» n s => exact hr n
  | publicConst | freshConst | trueConst => trivial
  | tuple a b ia ib => exact ⟨ia ht.1, ib ht.2⟩
  | app1 f a ih => exact ih ht
  | app2 f a b ia ib => cases f with
    | mac => exact False.elim ht
    | sign => exact ⟨ia ht.1, ib ht.2⟩
  | app3 f a b c ia ib ic => cases f; exact ⟨ia ht.1,ib ht.2.1,ic ht.2.2⟩

theorem substitution_bridge (rho : Nat → Term) (t : Term)
    (ht : SigningOnly (encode t)) (hr : ∀ n, SigningOnly (encode (rho n))) :
    substituteTarget (fun n => encode (rho n)) (encode t) = encode (substitute rho t) ∧
    SigningOnly (encode (substitute rho t)) := by
  refine ⟨substitution_commutes rho t, ?_⟩
  rw [← substitution_commutes]
  exact substitution_closed _ ht _ hr

/-- Every term of the ACTUAL V8 syntax lies in the signing algebra provided
its variable assignment does. This is an explicit carrier premise, not a
claim about closure of the as-yet-unconnected official intruder. -/
theorem surface_scope (t : SurfaceSyntaxV8.Term)
    (vars : SurfaceSyntaxV8.VarSort → String → Term) (atoms : String → Nat)
    (hv : ∀ s n, SigningOnly (encode (vars s n))) :
    SigningOnly (encode (SurfaceSyntaxV8.denote vars atoms t)) := by
  induction t with
  | «variable» s n => exact hv s n
  | atom | truth => trivial
  | pk k ih => exact ih
  | sign a b ia ib | pair a b ia ib => exact ⟨ia,ib⟩
  | verify a b c ia ib ic | triple a b c ia ib ic => exact ⟨ia,ib,ic⟩

theorem surface_equality (a b : SurfaceSyntaxV8.Term)
    (vars : SurfaceSyntaxV8.VarSort → String → Term) (atoms : String → Nat)
    (hv : ∀ s n, SigningOnly (encode (vars s n))) :
    Equation (encode (SurfaceSyntaxV8.denote vars atoms a)) (encode (SurfaceSyntaxV8.denote vars atoms b)) ↔
    EqualModulo (SurfaceSyntaxV8.denote vars atoms a) (SurfaceSyntaxV8.denote vars atoms b) :=
  source_equality_iff (surface_scope a vars atoms hv) (surface_scope b vars atoms hv)
end SylphTRFormal.SigningReferenceV11

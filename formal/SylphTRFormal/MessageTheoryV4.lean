import SylphTRFormal.TamarinConstruction

/-! The admitted signing signature, with distinct public/fresh names. Target
applications have their actual arities; in particular verify is not a binary
application containing a pair. Neither carrier contains arbitrary function
tags. This is a term-algebra bridge, not a claim about Tamarin's parser. -/
namespace SylphTRFormal.MessageTheoryV4

inductive Term where
  | var (binder : Nat) (sort : TamSort)
  | publicName (name : Nat)
  | freshName (name : Nat)
  | truth
  | pair (left right : Term)
  | first (argument : Term)
  | second (argument : Term)
  | pk (key : Term)
  | sign (message key : Term)
  | mac (message key : Term)
  | verify (signature message key : Term)
  deriving DecidableEq, Repr

inductive UnarySymbol where | pk | fst | snd deriving DecidableEq, Repr
inductive BinarySymbol where | sign | mac deriving DecidableEq, Repr
inductive TernarySymbol where | verify deriving DecidableEq, Repr

inductive TargetTerm where
  | variable (binder : Nat) (sort : TamSort)
  | publicConst (name : Nat)
  | freshConst (name : Nat)
  | trueConst
  | tuple (left right : TargetTerm)
  | app1 (symbol : UnarySymbol) (argument : TargetTerm)
  | app2 (symbol : BinarySymbol) (first second : TargetTerm)
  | app3 (symbol : TernarySymbol) (first second third : TargetTerm)
  deriving DecidableEq, Repr

def encode : Term → TargetTerm
  | .var n s => .variable n s
  | .publicName n => .publicConst n
  | .freshName n => .freshConst n
  | .truth => .trueConst
  | .pair a b => .tuple (encode a) (encode b)
  | .first a => .app1 .fst (encode a)
  | .second a => .app1 .snd (encode a)
  | .pk k => .app1 .pk (encode k)
  | .sign m k => .app2 .sign (encode m) (encode k)
  | .mac m k => .app2 .mac (encode m) (encode k)
  | .verify s m k => .app3 .verify (encode s) (encode m) (encode k)

def decode : TargetTerm → Term
  | .variable n s => .var n s
  | .publicConst n => .publicName n
  | .freshConst n => .freshName n
  | .trueConst => .truth
  | .tuple a b => .pair (decode a) (decode b)
  | .app1 .fst a => .first (decode a)
  | .app1 .snd a => .second (decode a)
  | .app1 .pk k => .pk (decode k)
  | .app2 .sign m k => .sign (decode m) (decode k)
  | .app2 .mac m k => .mac (decode m) (decode k)
  | .app3 .verify s m k => .verify (decode s) (decode m) (decode k)

@[simp] theorem decode_encode (t : Term) : decode (encode t) = t := by
  induction t <;> simp_all [encode, decode]

@[simp] theorem encode_decode (t : TargetTerm) : encode (decode t) = t := by
  induction t with
  | app1 f _ ih => cases f <;> simp_all [encode, decode]
  | app2 f _ _ ih₁ ih₂ => cases f <;> simp_all [encode, decode]
  | app3 f _ _ _ ih₁ ih₂ ih₃ => cases f; simp_all [encode, decode]
  | _ => simp_all [encode, decode]

theorem encode_injective : Function.Injective encode := by
  intro a b h; have := congrArg decode h; simpa using this

theorem encode_surjective : Function.Surjective encode := fun t => ⟨decode t, encode_decode t⟩

def substitute (ρ : Nat → Term) : Term → Term
  | .var n _ => ρ n
  | .publicName n => .publicName n
  | .freshName n => .freshName n
  | .truth => .truth
  | .pair a b => .pair (substitute ρ a) (substitute ρ b)
  | .first a => .first (substitute ρ a)
  | .second a => .second (substitute ρ a)
  | .pk k => .pk (substitute ρ k)
  | .sign m k => .sign (substitute ρ m) (substitute ρ k)
  | .mac m k => .mac (substitute ρ m) (substitute ρ k)
  | .verify s m k => .verify (substitute ρ s) (substitute ρ m) (substitute ρ k)

def substituteTarget (ρ : Nat → TargetTerm) : TargetTerm → TargetTerm
  | .variable n _ => ρ n
  | .publicConst n => .publicConst n
  | .freshConst n => .freshConst n
  | .trueConst => .trueConst
  | .tuple a b => .tuple (substituteTarget ρ a) (substituteTarget ρ b)
  | .app1 f a => .app1 f (substituteTarget ρ a)
  | .app2 f a b => .app2 f (substituteTarget ρ a) (substituteTarget ρ b)
  | .app3 f a b c => .app3 f (substituteTarget ρ a) (substituteTarget ρ b) (substituteTarget ρ c)

@[simp] theorem substitution_commutes (ρ : Nat → Term) (t : Term) :
    substituteTarget (fun n => encode (ρ n)) (encode t) = encode (substitute ρ t) := by
  induction t <;> simp_all [substitute, substituteTarget, encode]

def reduceVerify (s m k : Term) : Term :=
  match s, k with
  | .sign a b, .pk c => if a = m ∧ b = c then .truth else .verify s m k
  | _, _ => .verify s m k

def reduceVerifyTarget (s m k : TargetTerm) : TargetTerm :=
  match s, k with
  | .app2 .sign a b, .app1 .pk c =>
      if a = m ∧ b = c then .trueConst else .app3 .verify s m k
  | _, _ => .app3 .verify s m k

theorem reduce_verify_commutes (s m k : Term) :
    reduceVerifyTarget (encode s) (encode m) (encode k) = encode (reduceVerify s m k) := by
  cases s <;> cases k <;> simp [reduceVerify, reduceVerifyTarget, encode,
    encode_injective.eq_iff]
  split <;> rfl

def reduceFirst : Term → Term
  | .pair a _ => a
  | t => .first t

def reduceSecond : Term → Term
  | .pair _ b => b
  | t => .second t

def reduceFirstTarget : TargetTerm → TargetTerm
  | .tuple a _ => a
  | t => .app1 .fst t

def reduceSecondTarget : TargetTerm → TargetTerm
  | .tuple _ b => b
  | t => .app1 .snd t

theorem reduce_first_commutes (t : Term) :
    reduceFirstTarget (encode t) = encode (reduceFirst t) := by
  cases t <;> rfl

theorem reduce_second_commutes (t : Term) :
    reduceSecondTarget (encode t) = encode (reduceSecond t) := by
  cases t <;> rfl

def normalize : Term → Term
  | .var n s => .var n s
  | .publicName n => .publicName n
  | .freshName n => .freshName n
  | .truth => .truth
  | .pair a b => .pair (normalize a) (normalize b)
  | .first a => reduceFirst (normalize a)
  | .second a => reduceSecond (normalize a)
  | .pk k => .pk (normalize k)
  | .sign m k => .sign (normalize m) (normalize k)
  | .mac m k => .mac (normalize m) (normalize k)
  | .verify s m k => reduceVerify (normalize s) (normalize m) (normalize k)

def normalizeTarget : TargetTerm → TargetTerm
  | .variable n s => .variable n s
  | .publicConst n => .publicConst n
  | .freshConst n => .freshConst n
  | .trueConst => .trueConst
  | .tuple a b => .tuple (normalizeTarget a) (normalizeTarget b)
  | .app1 .pk a => .app1 .pk (normalizeTarget a)
  | .app1 .fst a => reduceFirstTarget (normalizeTarget a)
  | .app1 .snd a => reduceSecondTarget (normalizeTarget a)
  | .app2 f a b => .app2 f (normalizeTarget a) (normalizeTarget b)
  | .app3 .verify a b c => reduceVerifyTarget (normalizeTarget a) (normalizeTarget b) (normalizeTarget c)

@[simp] theorem normalization_commutes (t : Term) :
    normalizeTarget (encode t) = encode (normalize t) := by
  induction t <;> simp_all [normalize, normalizeTarget, encode, reduce_verify_commutes,
    reduce_first_commutes, reduce_second_commutes]

def EqualModulo (a b : Term) : Prop := normalize a = normalize b
def TargetEqualModulo (a b : TargetTerm) : Prop := normalizeTarget a = normalizeTarget b

theorem equations_correspond (a b : Term) :
    TargetEqualModulo (encode a) (encode b) ↔ EqualModulo a b := by
  simp [TargetEqualModulo, EqualModulo, encode_injective.eq_iff]

theorem signing_equation (m k : Term) : EqualModulo (.verify (.sign m k) m (.pk k)) .truth := by
  simp [EqualModulo, normalize, reduceVerify]

/- Independent equational presentation: the congruence generated by signing
and pair projection equations. Normal-form equality is sound and complete;
it is not merely postulated to be the intended equational relation. -/
inductive Equation : Term → Term → Prop
  | refl (t) : Equation t t
  | symm : Equation a b → Equation b a
  | trans : Equation a b → Equation b c → Equation a c
  | pair : Equation a b → Equation c d → Equation (.pair a c) (.pair b d)
  | first : Equation a b → Equation (.first a) (.first b)
  | second : Equation a b → Equation (.second a) (.second b)
  | pk : Equation a b → Equation (.pk a) (.pk b)
  | sign : Equation a b → Equation c d → Equation (.sign a c) (.sign b d)
  | mac : Equation a b → Equation c d → Equation (.mac a c) (.mac b d)
  | verify : Equation a b → Equation c d → Equation e f →
      Equation (.verify a c e) (.verify b d f)
  | signing (m k) : Equation (.verify (.sign m k) m (.pk k)) .truth
  | firstPair (a b) : Equation (.first (.pair a b)) a
  | secondPair (a b) : Equation (.second (.pair a b)) b

theorem reduce_first_equation (t : Term) : Equation (.first t) (reduceFirst t) := by
  cases t <;> first | exact .firstPair _ _ | exact .refl _

theorem reduce_second_equation (t : Term) : Equation (.second t) (reduceSecond t) := by
  cases t <;> first | exact .secondPair _ _ | exact .refl _

theorem reduce_verify_equation (s m k : Term) :
    Equation (.verify s m k) (reduceVerify s m k) := by
  unfold reduceVerify
  split
  next a b c =>
    split
    next h => obtain ⟨rfl, rfl⟩ := h; exact .signing _ _
    next => exact .refl _
  next => exact .refl _

theorem normalization_equation (t : Term) : Equation t (normalize t) := by
  induction t with
  | var _ _ | publicName _ | freshName _ | truth => exact .refl _
  | pair _ _ ia ib => exact .pair ia ib
  | first _ ih => exact .trans (.first ih) (reduce_first_equation _)
  | second _ ih => exact .trans (.second ih) (reduce_second_equation _)
  | pk _ ih => exact .pk ih
  | sign _ _ ia ib => exact .sign ia ib
  | mac _ _ ia ib => exact .mac ia ib
  | verify s m k ia ib ic =>
    exact .trans (.verify ia ib ic) (reduce_verify_equation _ _ _)

theorem equation_preserves_normalization (h : Equation a b) : normalize a = normalize b := by
  induction h with
  | refl _ => rfl
  | symm _ ih => exact ih.symm
  | trans _ _ ia ib => exact ia.trans ib
  | pair _ _ ia ib => simp [normalize, ia, ib]
  | first _ ih => simp [normalize, ih]
  | second _ ih => simp [normalize, ih]
  | pk _ ih => simp [normalize, ih]
  | sign _ _ ia ib => simp [normalize, ia, ib]
  | mac _ _ ia ib => simp [normalize, ia, ib]
  | verify _ _ _ ia ib ic => simp [normalize, ia, ib, ic]
  | signing m k => simp [normalize, reduceVerify]
  | firstPair a b => rfl
  | secondPair a b => rfl

theorem equal_modulo_iff_equation (a b : Term) : EqualModulo a b ↔ Equation a b := by
  constructor
  · intro h
    have right : Equation (normalize a) b := by
      rw [h]; exact .symm (normalization_equation b)
    exact .trans (normalization_equation a) right
  · exact equation_preserves_normalization

@[simp] theorem normalization_idempotent (t : Term) : normalize (normalize t) = normalize t :=
  (equation_preserves_normalization (normalization_equation t)).symm

inductive TargetEquation : TargetTerm → TargetTerm → Prop
  | refl (t) : TargetEquation t t
  | symm : TargetEquation a b → TargetEquation b a
  | trans : TargetEquation a b → TargetEquation b c → TargetEquation a c
  | tuple : TargetEquation a b → TargetEquation c d → TargetEquation (.tuple a c) (.tuple b d)
  | app1 (f) : TargetEquation a b → TargetEquation (.app1 f a) (.app1 f b)
  | app2 (f) : TargetEquation a b → TargetEquation c d → TargetEquation (.app2 f a c) (.app2 f b d)
  | app3 (f) : TargetEquation a b → TargetEquation c d → TargetEquation e g →
      TargetEquation (.app3 f a c e) (.app3 f b d g)
  | signing (m k) : TargetEquation (.app3 .verify (.app2 .sign m k) m (.app1 .pk k)) .trueConst
  | firstPair (a b) : TargetEquation (.app1 .fst (.tuple a b)) a
  | secondPair (a b) : TargetEquation (.app1 .snd (.tuple a b)) b

theorem encode_equation (h : Equation a b) : TargetEquation (encode a) (encode b) := by
  induction h with
  | refl _ => exact .refl _
  | symm _ ih => exact .symm ih
  | trans _ _ ia ib => exact .trans ia ib
  | pair _ _ ia ib => exact .tuple ia ib
  | first _ ih => exact .app1 .fst ih
  | second _ ih => exact .app1 .snd ih
  | pk _ ih => exact .app1 .pk ih
  | sign _ _ ia ib => exact .app2 .sign ia ib
  | mac _ _ ia ib => exact .app2 .mac ia ib
  | verify _ _ _ ia ib ic => exact .app3 .verify ia ib ic
  | signing m k => exact .signing _ _
  | firstPair a b => exact .firstPair _ _
  | secondPair a b => exact .secondPair _ _

theorem decode_equation (h : TargetEquation a b) : Equation (decode a) (decode b) := by
  induction h with
  | refl _ => exact .refl _
  | symm _ ih => exact .symm ih
  | trans _ _ ia ib => exact .trans ia ib
  | tuple _ _ ia ib => exact .pair ia ib
  | app1 f _ ih =>
    cases f with
    | pk => exact .pk ih
    | fst => exact .first ih
    | snd => exact .second ih
  | app2 f _ _ ia ib =>
    cases f with
    | sign => exact .sign ia ib
    | mac => exact .mac ia ib
  | app3 f _ _ _ ia ib ic => cases f; exact .verify ia ib ic
  | signing m k => exact .signing _ _
  | firstPair a b => exact .firstPair _ _
  | secondPair a b => exact .secondPair _ _

theorem equational_theories_correspond (a b : Term) :
    TargetEquation (encode a) (encode b) ↔ Equation a b := by
  constructor
  · intro h; simpa using decode_equation h
  · exact encode_equation

theorem target_equal_modulo_iff_equation (a b : TargetTerm) :
    TargetEqualModulo a b ↔ TargetEquation a b := by
  have h := (equations_correspond (decode a) (decode b)).trans
    ((equal_modulo_iff_equation _ _).trans (equational_theories_correspond _ _).symm)
  simpa using h

def variables : Term → List Nat
  | .var n _ => [n]
  | .pair a b | .sign a b | .mac a b => variables a ++ variables b
  | .pk a | .first a | .second a => variables a
  | .verify a b c => variables a ++ (variables b ++ variables c)
  | _ => []

def targetVariables : TargetTerm → List Nat
  | .variable n _ => [n]
  | .tuple a b | .app2 _ a b => targetVariables a ++ targetVariables b
  | .app1 _ a => targetVariables a
  | .app3 _ a b c => targetVariables a ++ (targetVariables b ++ targetVariables c)
  | _ => []

@[simp] theorem variables_commute (t : Term) : targetVariables (encode t) = variables t := by
  induction t <;> simp_all [encode, variables, targetVariables]

/- MAC is a separate free constructor. There is no destructor for its key,
and no signature-verification equation applies to a MAC. -/
theorem mac_equality_iff (m k m' k' : Term) :
    EqualModulo (.mac m k) (.mac m' k') ↔ EqualModulo m m' ∧ EqualModulo k k' := by
  simp [EqualModulo, normalize]

theorem mac_not_signature (m k m' k' : Term) :
    ¬ EqualModulo (.mac m k) (.sign m' k') := by
  simp [EqualModulo, normalize]

end SylphTRFormal.MessageTheoryV4

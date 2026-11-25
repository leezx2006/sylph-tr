import SylphTRFormal.SigningReferenceV11
import SylphTRFormal.AdversaryV4

/-! A ground signing/pairing reference language and deduction system.
Manually transcribed public-function/equational deduction, NOT the optimized
KU/KD implementation or an official MSR adequacy theorem. Fresh allocation is
a state transition, never a rule that guesses an honest fresh name.
The old core still has MAC: the new theorem is reference-to-core coverage. -/
namespace SylphTRFormal.ReferenceIntruderV12
open MessageTheoryV4

inductive Message where
  | publicName (n : Nat) | freshName (n : Nat) | truth
  | pair (a b : Message) | first (a : Message) | second (a : Message)
  | pk (k : Message) | sign (m k : Message) | verify (s m k : Message)
  deriving DecidableEq, Repr

def embed : Message → Term
  | .publicName n => .publicName n | .freshName n => .freshName n | .truth => .truth
  | .pair a b => .pair (embed a) (embed b)
  | .first a => .first (embed a) | .second a => .second (embed a)
  | .pk k => .pk (embed k) | .sign m k => .sign (embed m) (embed k)
  | .verify s m k => .verify (embed s) (embed m) (embed k)

def reify : Term → Option Message
  | .var _ _ | .mac _ _ => none
  | .publicName n => some (.publicName n) | .freshName n => some (.freshName n)
  | .truth => some .truth
  | .pair a b => do return .pair (← reify a) (← reify b)
  | .first a => do return .first (← reify a)
  | .second a => do return .second (← reify a)
  | .pk k => do return .pk (← reify k)
  | .sign m k => do return .sign (← reify m) (← reify k)
  | .verify s m k => do return .verify (← reify s) (← reify m) (← reify k)

@[simp] theorem reify_embed (m : Message) : reify (embed m) = some m := by
  induction m <;> simp_all [embed, reify]

theorem embed_injective : Function.Injective embed := by
  intro a b h
  exact Option.some.inj (by simpa using congrArg reify h)

@[simp] theorem embed_ground (m : Message) : variables (embed m) = [] := by
  induction m <;> simp_all [embed, variables]

theorem embed_signing (m : Message) : SigningReferenceV11.SigningOnly (encode (embed m)) := by
  induction m <;> simp_all [embed, encode, SigningReferenceV11.SigningOnly]

theorem reify_sound (t : Term) (h : reify t = some m) : embed m = t := by
  induction t generalizing m with
  | var | mac => simp [reify] at h
  | publicName | freshName | truth => simp [reify] at h; subst m; rfl
  | first a ih | second a ih | pk a ih =>
    cases ha : reify a <;> simp [reify, ha] at h
    next x => subst m; simp [embed, ih ha]
  | pair a b ia ib | sign a b ia ib =>
    cases ha : reify a <;> cases hb : reify b <;> simp [reify, ha, hb] at h
    next x y => subst m; simp [embed, ia ha, ib hb]
  | verify a b c ia ib ic =>
    cases ha : reify a <;> cases hb : reify b <;> cases hc : reify c <;> simp [reify, ha, hb, hc] at h
    next x y z => subst m; simp [embed, ia ha, ib hb, ic hc]

theorem reify_complete (t : Term) (ground : variables t = [])
    (scope : SigningReferenceV11.SigningOnly (encode t)) : ∃ m, reify t = some m := by
  induction t with
  | var => simp [variables] at ground
  | mac => exact False.elim scope
  | publicName n => exact ⟨.publicName n, rfl⟩
  | freshName n => exact ⟨.freshName n, rfl⟩
  | truth => exact ⟨.truth, rfl⟩
  | first a ih | second a ih | pk a ih =>
    obtain ⟨m, hm⟩ := ih ground scope
    simp [reify, hm]
  | pair a b ia ib | sign a b ia ib =>
    have g : variables a = [] ∧ variables b = [] := by simpa [variables] using ground
    obtain ⟨x,hx⟩ := ia g.1 scope.1
    obtain ⟨y,hy⟩ := ib g.2 scope.2
    simp [reify,hx,hy]
  | verify a b c ia ib ic =>
    have g : variables a = [] ∧ variables b = [] ∧ variables c = [] := by simpa [variables] using ground
    obtain ⟨x,hx⟩ := ia g.1 scope.1
    obtain ⟨y,hy⟩ := ib g.2.1 scope.2.1
    obtain ⟨z,hz⟩ := ic g.2.2 scope.2.2
    simp [reify,hx,hy,hz]

theorem representation_iff (t : Term) :
    (∃ m, embed m = t) ↔ variables t = [] ∧ SigningReferenceV11.SigningOnly (encode t) := by
  constructor
  · rintro ⟨m,rfl⟩; exact ⟨embed_ground m,embed_signing m⟩
  · rintro ⟨hg,hs⟩
    obtain ⟨m,hm⟩ := reify_complete t hg hs
    exact ⟨m,reify_sound t hm⟩

inductive Equation : Message → Message → Prop where
  | refl (t) : Equation t t
  | symm : Equation a b → Equation b a
  | trans : Equation a b → Equation b c → Equation a c
  | pair : Equation a b → Equation c d → Equation (.pair a c) (.pair b d)
  | first : Equation a b → Equation (.first a) (.first b)
  | second : Equation a b → Equation (.second a) (.second b)
  | pk : Equation a b → Equation (.pk a) (.pk b)
  | sign : Equation a b → Equation c d → Equation (.sign a c) (.sign b d)
  | verify : Equation a b → Equation c d → Equation e f → Equation (.verify a c e) (.verify b d f)
  | signing (m k) : Equation (.verify (.sign m k) m (.pk k)) .truth
  | firstPair (a b) : Equation (.first (.pair a b)) a
  | secondPair (a b) : Equation (.second (.pair a b)) b

theorem equation_sound (h : Equation a b) : MessageTheoryV4.Equation (embed a) (embed b) := by
  induction h with
  | refl => exact .refl _
  | symm _ ih => exact .symm ih
  | trans _ _ ia ib => exact .trans ia ib
  | pair _ _ ia ib => exact .pair ia ib
  | first _ ih => exact .first ih
  | second _ ih => exact .second ih
  | pk _ ih => exact .pk ih
  | sign _ _ ia ib => exact .sign ia ib
  | verify _ _ _ ia ib ic => exact .verify ia ib ic
  | signing => exact .signing _ _
  | firstPair => exact .firstPair _ _
  | secondPair => exact .secondPair _ _

theorem equation_modulo (h : Equation a b) : EqualModulo (embed a) (embed b) :=
  (equal_modulo_iff_equation _ _).mpr (equation_sound h)

def firstNormal : Message → Message
  | .pair a _ => a | t => .first t
def secondNormal : Message → Message
  | .pair _ b => b | t => .second t
def verifyNormal (s m k : Message) : Message :=
  match s,k with
  | .sign a b,.pk c => if a = m ∧ b = c then .truth else .verify s m k
  | _,_ => .verify s m k
def normal : Message → Message
  | .publicName n => .publicName n | .freshName n => .freshName n | .truth => .truth
  | .pair a b => .pair (normal a) (normal b)
  | .first a => firstNormal (normal a) | .second a => secondNormal (normal a)
  | .pk k => .pk (normal k) | .sign a b => .sign (normal a) (normal b)
  | .verify a b c => verifyNormal (normal a) (normal b) (normal c)

theorem first_commutes (m : Message) : embed (firstNormal m) = reduceFirst (embed m) := by
  cases m <;> rfl
theorem second_commutes (m : Message) : embed (secondNormal m) = reduceSecond (embed m) := by
  cases m <;> rfl
theorem verify_commutes (s m k : Message) :
    embed (verifyNormal s m k) = reduceVerify (embed s) (embed m) (embed k) := by
  cases s <;> cases k <;> simp [verifyNormal,reduceVerify,embed,embed_injective.eq_iff]
  split <;> rfl

theorem normalization_commutes (m : Message) : embed (normal m) = normalize (embed m) := by
  induction m <;> simp_all [normal,normalize,embed,first_commutes,second_commutes,verify_commutes]

theorem first_equation (m : Message) : Equation (.first m) (firstNormal m) := by
  cases m <;> first | exact .firstPair _ _ | exact .refl _
theorem second_equation (m : Message) : Equation (.second m) (secondNormal m) := by
  cases m <;> first | exact .secondPair _ _ | exact .refl _
theorem verify_equation (s m k : Message) : Equation (.verify s m k) (verifyNormal s m k) := by
  unfold verifyNormal
  split
  next a b c =>
    split
    next h => obtain ⟨rfl,rfl⟩ := h; exact .signing _ _
    next => exact .refl _
  next => exact .refl _

theorem normal_equation (m : Message) : Equation m (normal m) := by
  induction m with
  | publicName | freshName | truth => exact .refl _
  | pair a b ia ib => exact .pair ia ib
  | first a ih => exact .trans (.first ih) (first_equation _)
  | second a ih => exact .trans (.second ih) (second_equation _)
  | pk a ih => exact .pk ih
  | sign a b ia ib => exact .sign ia ib
  | verify a b c ia ib ic => exact .trans (.verify ia ib ic) (verify_equation _ _ _)

theorem equation_iff (a b : Message) : Equation a b ↔ EqualModulo (embed a) (embed b) := by
  constructor
  · exact equation_modulo
  · intro h
    have same : normal a = normal b := embed_injective (by simpa only [normalization_commutes,EqualModulo] using h)
    exact .trans (normal_equation a) (same ▸ Equation.symm (normal_equation b))

theorem normalization_closed (m : Message) :
    variables (normalize (embed m)) = [] ∧ SigningReferenceV11.SigningOnly (encode (normalize (embed m))) := by
  rw [← normalization_commutes]; exact ⟨embed_ground _,embed_signing _⟩

inductive Derives (known : List Message) : Message → Prop where
  | known : m ∈ known → Derives known m
  | publicName (n) : Derives known (.publicName n)
  | truth : Derives known .truth
  | pair : Derives known a → Derives known b → Derives known (.pair a b)
  | first : Derives known a → Derives known (.first a)
  | second : Derives known a → Derives known (.second a)
  | pk : Derives known a → Derives known (.pk a)
  | sign : Derives known a → Derives known b → Derives known (.sign a b)
  | verify : Derives known a → Derives known b → Derives known c → Derives known (.verify a b c)
  | equation : Derives known a → Equation a b → Derives known b

theorem deduction_sound (h : Derives known m) :
    AdversaryV4.DY AdversaryV4.sourceAlgebra (known.map embed) (embed m) := by
  induction h with
  | known h => exact .known (List.mem_map.mpr ⟨_,h,rfl⟩)
  | publicName n => exact .publicName n
  | truth => exact .truth
  | pair _ _ ia ib => exact .pair ia ib
  | first _ ih => exact .first ih
  | second _ ih => exact .second ih
  | pk _ ih => exact .pk ih
  | sign _ _ ia ib => exact .sign ia ib
  | verify _ _ _ ia ib ic => exact .verify ia ib ic
  | equation _ eq ih => exact .equation ih (equation_modulo eq)

theorem target_deduction_sound (h : Derives known m) :
    AdversaryV4.DY AdversaryV4.targetAlgebra ((known.map embed).map encode) (encode (embed m)) :=
  (AdversaryV4.deduction_corresponds _ _).mpr (deduction_sound h)

theorem deduction_closed (_h : Derives known m) :
    variables (embed m) = [] ∧ SigningReferenceV11.SigningOnly (encode (embed m)) :=
  ⟨embed_ground m,embed_signing m⟩

theorem project_left (h : Derives known (.pair a b)) : Derives known a :=
  .equation (.first h) (.firstPair _ _)
theorem project_right (h : Derives known (.pair a b)) : Derives known b :=
  .equation (.second h) (.secondPair _ _)
theorem knowledge_mono (included : ∀ t ∈ xs, t ∈ ys) (h : Derives xs m) : Derives ys m := by
  induction h with
  | known h => exact .known (included _ h)
  | publicName n => exact .publicName n
  | truth => exact .truth
  | pair _ _ ia ib => exact .pair ia ib
  | first _ ih => exact .first ih
  | second _ ih => exact .second ih
  | pk _ ih => exact .pk ih
  | sign _ _ ia ib => exact .sign ia ib
  | verify _ _ _ ia ib ic => exact .verify ia ib ic
  | equation _ eq ih => exact .equation ih eq

theorem no_mac_representation (a b : Term) : ¬ ∃ m, embed m = .mac a b := by
  rintro ⟨m,h⟩; cases m <;> cases h

theorem core_mac_counterexample :
    AdversaryV4.DY AdversaryV4.sourceAlgebra [] (.mac (.publicName 0) (.publicName 1)) ∧
    ¬ ∃ m, embed m = .mac (.publicName 0) (.publicName 1) :=
  ⟨.mac (.publicName 0) (.publicName 1),no_mac_representation _ _⟩
end SylphTRFormal.ReferenceIntruderV12

import SylphTRFormal.MessageTheoryV4

namespace SylphTRFormal.AdversaryV4
open MessageTheoryV4

/- An algebra supplies concrete syntax operations, instantiation and equations.
The MSR semantics is parametric in this interface; the concrete source and
target instances below are defined independently. -/
structure Algebra (α : Type) where
  publicName : Nat → α
  freshName : Nat → α
  truth : α
  pair : α → α → α
  first : α → α
  second : α → α
  pk : α → α
  sign : α → α → α
  mac : α → α → α
  verify : α → α → α → α
  instantiate : (Nat → α) → α → α
  ground : α → Prop
  equal : α → α → Prop

def sourceAlgebra : Algebra MessageTheoryV4.Term :=
  ⟨MessageTheoryV4.Term.publicName, MessageTheoryV4.Term.freshName, .truth,
    MessageTheoryV4.Term.pair, MessageTheoryV4.Term.first, MessageTheoryV4.Term.second,
    MessageTheoryV4.Term.pk, MessageTheoryV4.Term.sign, MessageTheoryV4.Term.mac,
    MessageTheoryV4.Term.verify, (fun ρ t => normalize (substitute ρ t)),
    fun t => variables t = [], EqualModulo⟩

def targetAlgebra : Algebra TargetTerm :=
  ⟨TargetTerm.publicConst, TargetTerm.freshConst, .trueConst, TargetTerm.tuple,
    TargetTerm.app1 .fst, TargetTerm.app1 .snd,
    TargetTerm.app1 .pk, TargetTerm.app2 .sign, TargetTerm.app2 .mac, TargetTerm.app3 .verify,
    (fun ρ t => normalizeTarget (substituteTarget ρ t)),
    fun t => targetVariables t = [], TargetEqualModulo⟩

structure Hom (a : Algebra α) (b : Algebra β) (f : α → β) : Prop where
  publicName : ∀ n, f (a.publicName n) = b.publicName n
  freshName : ∀ n, f (a.freshName n) = b.freshName n
  truth : f a.truth = b.truth
  pair : ∀ x y, f (a.pair x y) = b.pair (f x) (f y)
  first : ∀ x, f (a.first x) = b.first (f x)
  second : ∀ x, f (a.second x) = b.second (f x)
  pk : ∀ x, f (a.pk x) = b.pk (f x)
  sign : ∀ x y, f (a.sign x y) = b.sign (f x) (f y)
  mac : ∀ x y, f (a.mac x y) = b.mac (f x) (f y)
  verify : ∀ x y z, f (a.verify x y z) = b.verify (f x) (f y) (f z)
  instantiate : ∀ ρ t, b.instantiate (fun n => f (ρ n)) (f t) = f (a.instantiate ρ t)
  ground : ∀ t, b.ground (f t) ↔ a.ground t
  equal : ∀ x y, b.equal (f x) (f y) ↔ a.equal x y

theorem encode_hom : Hom sourceAlgebra targetAlgebra encode where
  publicName _ := rfl
  freshName _ := rfl
  truth := rfl
  pair _ _ := rfl
  first _ := rfl
  second _ := rfl
  pk _ := rfl
  sign _ _ := rfl
  mac _ _ := rfl
  verify _ _ _ := rfl
  instantiate ρ t := by
    simp [sourceAlgebra, targetAlgebra, substitution_commutes]
  ground t := by simp [sourceAlgebra, targetAlgebra]
  equal := equations_correspond

theorem inverse_hom {α β : Type} {a : Algebra α} {b : Algebra β} {f : α → β}
    (h : Hom a b f) (g : β → α)
    (gf : ∀ x, g (f x) = x) (fg : ∀ y, f (g y) = y) : Hom b a g where
  publicName n := by rw [← h.publicName n, gf]
  freshName n := by rw [← h.freshName n, gf]
  truth := by rw [← h.truth, gf]
  pair x y := by rw [← fg x, ← fg y, ← h.pair, gf, gf, gf]
  first x := by rw [← fg x, ← h.first, gf, gf]
  second x := by rw [← fg x, ← h.second, gf, gf]
  pk x := by rw [← fg x, ← h.pk, gf, gf]
  sign x y := by rw [← fg x, ← fg y, ← h.sign, gf, gf, gf]
  mac x y := by rw [← fg x, ← fg y, ← h.mac, gf, gf, gf]
  verify x y z := by rw [← fg x, ← fg y, ← fg z, ← h.verify, gf, gf, gf, gf]
  instantiate ρ t := by
    have mapped := h.instantiate (fun n => g (ρ n)) (g t)
    have same : (fun n => f (g (ρ n))) = ρ := funext (fun n => fg (ρ n))
    rw [same, fg] at mapped
    rw [mapped, gf]
  ground t := by rw [← h.ground, fg]
  equal x y := by rw [← h.equal, fg, fg]

theorem decode_hom : Hom targetAlgebra sourceAlgebra decode :=
  inverse_hom encode_hom decode decode_encode encode_decode

/- All public names (including names not mentioned by the protocol) are
available. Fresh names are obtained only from knowledge or explicit fresh
steps. No constructor/projection extracts the private key of a signature. -/
inductive DY (a : Algebra α) (known : List α) : α → Prop
  | known : t ∈ known → DY a known t
  | publicName (n : Nat) : DY a known (a.publicName n)
  | truth : DY a known a.truth
  | pair : DY a known x → DY a known y → DY a known (a.pair x y)
  | left : DY a known (a.pair x y) → DY a known x
  | right : DY a known (a.pair x y) → DY a known y
  | first : DY a known x → DY a known (a.first x)
  | second : DY a known x → DY a known (a.second x)
  | pk : DY a known x → DY a known (a.pk x)
  | sign : DY a known x → DY a known y → DY a known (a.sign x y)
  | mac : DY a known x → DY a known y → DY a known (a.mac x y)
  | verify : DY a known x → DY a known y → DY a known z → DY a known (a.verify x y z)
  | equation : DY a known x → a.equal x y → DY a known y

/- Disclosure is an actual addition to adversary knowledge. In particular it
does not merely annotate a trace, and it does not exempt authentication goals.
This consequence concerns the explicit symbolic algebra, not computational
signature security or a claim that the full protocol is safe. -/
theorem disclosed_key_enables_signing (message : DY a known payload)
    (disclosed : key ∈ known) : DY a known (a.sign payload key) := by
  exact .sign message (.known disclosed)

theorem disclosed_key_enables_mac (message : DY a known payload)
    (disclosed : key ∈ known) : DY a known (a.mac payload key) := by
  exact .mac message (.known disclosed)

theorem map_deduction (h : Hom a b f) (d : DY a known t) :
    DY b (known.map f) (f t) := by
  induction d with
  | known member => exact .known (List.mem_map.mpr ⟨_, member, rfl⟩)
  | publicName n => rw [h.publicName]; exact .publicName n
  | truth => rw [h.truth]; exact .truth
  | pair _ _ ix iy => rw [h.pair]; exact .pair ix iy
  | left _ ih => exact .left (by simpa only [h.pair] using ih)
  | right _ ih => exact .right (by simpa only [h.pair] using ih)
  | first _ ih => rw [h.first]; exact .first ih
  | second _ ih => rw [h.second]; exact .second ih
  | pk _ ih => rw [h.pk]; exact .pk ih
  | sign _ _ ix iy => rw [h.sign]; exact .sign ix iy
  | mac _ _ ix iy => rw [h.mac]; exact .mac ix iy
  | verify _ _ _ ix iy iz => rw [h.verify]; exact .verify ix iy iz
  | equation _ equal ih => exact .equation ih ((h.equal _ _).mpr equal)

@[simp] theorem map_decode_encode (xs : List MessageTheoryV4.Term) : (xs.map encode).map decode = xs := by
  simp [List.map_map, Function.comp_def]

theorem deduction_corresponds (known : List MessageTheoryV4.Term) (t : MessageTheoryV4.Term) :
    DY targetAlgebra (known.map encode) (encode t) ↔ DY sourceAlgebra known t := by
  constructor
  · intro h; simpa [List.map_map, Function.comp_def] using map_deduction decode_hom h
  · exact map_deduction encode_hom

end SylphTRFormal.AdversaryV4

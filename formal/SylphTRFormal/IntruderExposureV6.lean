import SylphTRFormal.AdversaryV4

/-! Exposure and signature-origin lemmas for the existing active DY attacker.
Ordinary signatures and public keys hide their contents; pairs do not. The
world invariant supplying the premises remains explicit, not an axiom. -/
namespace SylphTRFormal.IntruderExposureV6
open MessageTheoryV4 AdversaryV4

/- An input itself and its recursively paired fields are already available to
the active attacker. This relation never opens an opaque signature or key. -/
def pairInputContainsB (wanted : MessageTheoryV4.Term) : MessageTheoryV4.Term → Bool
  | .pair left right => decide (wanted = .pair left right) ||
      pairInputContainsB wanted left || pairInputContainsB wanted right
  | term => decide (wanted = term)

theorem pair_input_projection (contained : pairInputContainsB wanted input = true)
    (derived : DY sourceAlgebra known (sourceAlgebra.instantiate valuation input)) :
    DY sourceAlgebra known (sourceAlgebra.instantiate valuation wanted) := by
  induction input with
  | pair left right first second =>
    simp only [pairInputContainsB, Bool.or_eq_true, decide_eq_true_eq] at contained
    rcases contained with (rfl | leftMember) | rightMember
    · exact derived
    · exact first leftMember (.left derived)
    · exact second rightMember (.right derived)
  | _ =>
    simp only [pairInputContainsB, decide_eq_true_eq] at contained
    simpa only [contained] using derived

def exposed : MessageTheoryV4.Term → List Nat
  | .freshName name => [name]
  | .pair left right => exposed left ++ exposed right
  | _ => []

def signatures : MessageTheoryV4.Term → List (MessageTheoryV4.Term × MessageTheoryV4.Term)
  | .sign message key => [(message,key)]
  | .pair left right => signatures left ++ signatures right
  | _ => []

def exposure (term : MessageTheoryV4.Term) := exposed (normalize term)
def visibleSignatures (term : MessageTheoryV4.Term) := signatures (normalize term)

@[simp] theorem exposure_normalize (term : MessageTheoryV4.Term) : exposure (normalize term) = exposure term := by
  simp [exposure]

theorem first_exposure (present : name ∈ exposure (.first term)) : name ∈ exposure term := by
  unfold exposure at present ⊢
  simp only [normalize] at present
  cases value : normalize term <;> simp [reduceFirst, exposed, value] at present ⊢
  exact Or.inl present

theorem second_exposure (present : name ∈ exposure (.second term)) : name ∈ exposure term := by
  unfold exposure at present ⊢
  simp only [normalize] at present
  cases value : normalize term <;> simp [reduceSecond, exposed, value] at present ⊢
  exact Or.inr present

theorem first_signature (present : pair ∈ visibleSignatures (.first term)) : pair ∈ visibleSignatures term := by
  unfold visibleSignatures at present ⊢
  simp only [normalize] at present
  cases value : normalize term <;> simp [reduceFirst, signatures, value] at present ⊢
  exact Or.inl present

theorem second_signature (present : pair ∈ visibleSignatures (.second term)) : pair ∈ visibleSignatures term := by
  unfold visibleSignatures at present ⊢
  simp only [normalize] at present
  cases value : normalize term <;> simp [reduceSecond, signatures, value] at present ⊢
  exact Or.inr present

theorem verify_exposure_empty (signature message key : MessageTheoryV4.Term) :
    exposure (.verify signature message key) = [] := by
  unfold exposure
  simp only [normalize]
  unfold reduceVerify
  split
  · split <;> rfl
  · rfl

theorem verify_signatures_empty (signature message key : MessageTheoryV4.Term) :
    visibleSignatures (.verify signature message key) = [] := by
  unfold visibleSignatures
  simp only [normalize]
  unfold reduceVerify
  split
  · split <;> rfl
  · rfl

theorem deduction_exposure (allowed : Nat → Prop)
    (knownSafe : ∀ term ∈ known, ∀ name ∈ exposure term, allowed name)
    (derived : DY sourceAlgebra known term) : ∀ name ∈ exposure term, allowed name := by
  induction derived with
  | known present => exact knownSafe _ present
  | publicName => simp [exposure, exposed, sourceAlgebra, normalize]
  | truth => simp [exposure, exposed, sourceAlgebra, normalize]
  | pair _ _ first second =>
    intro name present
    rcases List.mem_append.mp present with left | right
    · exact first name left
    · exact second name right
  | left _ ih => intro name present; exact ih name (List.mem_append_left _ present)
  | right _ ih => intro name present; exact ih name (List.mem_append_right _ present)
  | first _ ih => intro name present; exact ih name (first_exposure present)
  | second _ ih => intro name present; exact ih name (second_exposure present)
  | pk => simp [exposure, exposed, sourceAlgebra, normalize]
  | sign => simp [exposure, exposed, sourceAlgebra, normalize]
  | mac => simp [exposure, exposed, sourceAlgebra, normalize]
  | verify => simp only [sourceAlgebra, verify_exposure_empty, List.not_mem_nil, false_implies, implies_true]
  | equation _ equivalent ih =>
    have same : exposure _ = exposure _ := congrArg exposed equivalent
    rw [← same]
    exact ih

theorem private_not_deducible (knownSafe : ∀ term ∈ known, name ∉ exposure term) :
    ¬ DY sourceAlgebra known (.freshName name) := by
  intro derived
  have allowed : ∀ term ∈ known, ∀ candidate ∈ exposure term, candidate ≠ name := by
    intro term present candidate exposedName same
    subst candidate
    exact knownSafe term present exposedName
  have impossible := deduction_exposure (fun candidate => candidate ≠ name) allowed derived name (by simp [exposure, exposed, normalize])
  exact impossible rfl

theorem deduction_signature_origin (origin : MessageTheoryV4.Term → Prop)
    (keySecret : ¬ DY sourceAlgebra known (.freshName keyName))
    (knownOrigin : ∀ term ∈ known, ∀ message,
      (message,.freshName keyName) ∈ visibleSignatures term → origin message)
    (derived : DY sourceAlgebra known term) :
    ∀ message, (message,.freshName keyName) ∈ visibleSignatures term → origin message := by
  induction derived with
  | known present => exact knownOrigin _ present
  | publicName => simp [visibleSignatures, signatures, sourceAlgebra, normalize]
  | truth => simp [visibleSignatures, signatures, sourceAlgebra, normalize]
  | pair _ _ first second =>
    intro message present
    rcases List.mem_append.mp present with left | right
    · exact first message left
    · exact second message right
  | left _ ih => intro message present; exact ih message (List.mem_append_left _ present)
  | right _ ih => intro message present; exact ih message (List.mem_append_right _ present)
  | first _ ih => intro message present; exact ih message (first_signature present)
  | second _ ih => intro message present; exact ih message (second_signature present)
  | pk => simp [visibleSignatures, signatures, sourceAlgebra, normalize]
  | mac => simp [visibleSignatures, signatures, sourceAlgebra, normalize]
  | sign messageDerived keyDerived _ _ =>
    intro message present
    have shape := List.mem_singleton.mp present
    have material : normalize _ = .freshName keyName := (congrArg Prod.snd shape).symm
    apply False.elim
    exact keySecret (.equation keyDerived (by simpa [sourceAlgebra, EqualModulo, normalize] using material))
  | verify => simp only [sourceAlgebra, verify_signatures_empty, List.not_mem_nil, false_implies, implies_true]
  | equation _ equivalent ih =>
    have same : visibleSignatures _ = visibleSignatures _ := congrArg signatures equivalent
    rw [← same]
    exact ih

theorem target_private_not_deducible
    (knownSafe : ∀ term ∈ known, name ∉ exposure (decode term)) :
    ¬ DY targetAlgebra known (.freshConst name) := by
  intro derived
  apply private_not_deducible (known := known.map decode) ?_ (map_deduction decode_hom derived)
  intro term present
  obtain ⟨target, selected, rfl⟩ := List.mem_map.mp present
  exact knownSafe target selected

theorem mac_does_not_disclose_key (payload : MessageTheoryV4.Term) (keyName : Nat) :
    ¬ DY sourceAlgebra [.mac payload (.freshName keyName)] (.freshName keyName) := by
  apply private_not_deducible
  intro term present
  have same := List.mem_singleton.mp present
  subst term
  simp [exposure, exposed, normalize]

end SylphTRFormal.IntruderExposureV6

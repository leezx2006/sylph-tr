import SylphTRFormal.ReferenceIntruderV12
import SylphTRFormal.RuleCoreV9

/-! Ground sorted substitutions for the admitted signing terms. The core's
total Nat-indexed substitution is unchanged. Scope is a rule identity plus
local binder, never a session identifier. Official raw name extraction and
general unification remain outside this theorem. -/
namespace SylphTRFormal.SortedSubstitutionV12
open MessageTheoryV4 ReferenceIntruderV12

def fits : TamSort → Message → Bool
  | .msg, _ => true
  | .fresh, .freshName _ => true
  | .pub, .publicName _ => true
  | _, _ => false

def termSort : Term → TamSort
  | .var _ s => s | .publicName _ => .pub | .freshName _ => .fresh | _ => .msg

def legalB (rho : Nat → Message) : Term → Bool
  | .var n s => fits s (rho n)
  | .publicName _ | .freshName _ | .truth => true
  | .pair a b | .sign a b => legalB rho a && legalB rho b
  | .first a | .second a | .pk a => legalB rho a
  | .verify a b c => legalB rho a && legalB rho b && legalB rho c
  | .mac _ _ => false

theorem sorted_substitution (t : Term) (checked : legalB rho t = true) :
    ∃ m, embed m = substitute (fun n => embed (rho n)) t ∧ fits (termSort t) m = true := by
  induction t with
  | var n s => exact ⟨rho n,rfl,checked⟩
  | publicName n => exact ⟨.publicName n,rfl,rfl⟩
  | freshName n => exact ⟨.freshName n,rfl,rfl⟩
  | truth => exact ⟨.truth,rfl,rfl⟩
  | mac => simp [legalB] at checked
  | first a ih =>
    obtain ⟨x,hx,_⟩ := ih checked
    exact ⟨.first x,by simp [embed,substitute,hx],rfl⟩
  | second a ih =>
    obtain ⟨x,hx,_⟩ := ih checked
    exact ⟨.second x,by simp [embed,substitute,hx],rfl⟩
  | pk a ih =>
    obtain ⟨x,hx,_⟩ := ih checked
    exact ⟨.pk x,by simp [embed,substitute,hx],rfl⟩
  | pair a b ia ib =>
    have h : legalB rho a = true ∧ legalB rho b = true := by simpa [legalB] using checked
    obtain ⟨x,hx,_⟩ := ia h.1
    obtain ⟨y,hy,_⟩ := ib h.2
    exact ⟨.pair x y,by simp [embed,substitute,hx,hy],rfl⟩
  | sign a b ia ib =>
    have h : legalB rho a = true ∧ legalB rho b = true := by simpa [legalB] using checked
    obtain ⟨x,hx,_⟩ := ia h.1
    obtain ⟨y,hy,_⟩ := ib h.2
    exact ⟨.sign x y,by simp [embed,substitute,hx,hy],rfl⟩
  | verify a b c ia ib ic =>
    have h : (legalB rho a = true ∧ legalB rho b = true) ∧ legalB rho c = true := by simpa [legalB] using checked
    obtain ⟨x,hx,_⟩ := ia h.1.1
    obtain ⟨y,hy,_⟩ := ib h.1.2
    obtain ⟨z,hz,_⟩ := ic h.2
    exact ⟨.verify x y z,by simp [embed,substitute,hx,hy,hz],rfl⟩

theorem substitution_ground_and_scope (checked : legalB rho t = true) :
    variables (substitute (fun n => embed (rho n)) t) = [] ∧
    SigningReferenceV11.SigningOnly (encode (substitute (fun n => embed (rho n)) t)) := by
  obtain ⟨m,hm,_⟩ := sorted_substitution t checked
  rw [← hm]; exact ⟨embed_ground m,embed_signing m⟩

theorem sorted_encoding_commutes (checked : legalB rho t = true) :
    ∃ m, substituteTarget (fun n => encode (embed (rho n))) (encode t) = encode (embed m) ∧
      fits (termSort t) m = true := by
  obtain ⟨m,hm,hs⟩ := sorted_substitution t checked
  exact ⟨m,by rw [substitution_commutes,← hm],hs⟩

def atomsB (rows : List (String × Nat)) : Bool := rows.all fun a => rows.all fun b =>
  decide (a.1 = b.1 ↔ a.2 = b.2)

theorem atom_identity (checked : atomsB rows = true) (ha : a ∈ rows) (hb : b ∈ rows) :
    a.1 = b.1 ↔ a.2 = b.2 :=
  of_decide_eq_true (List.all_eq_true.mp (List.all_eq_true.mp checked a ha) b hb)

theorem scoped_variable_identity (checked : RuleCoreV9.variablesB vars = true)
    (ha : a ∈ vars) (hb : b ∈ vars)
    (same : (leftRule,a.binder) = (rightRule,b.binder)) :
    leftRule = rightRule ∧ a.name = b.name ∧ a.sort = b.sort := by
  have binders := congrArg Prod.snd same
  have separated := RuleCoreV9.variables_separated checked ha hb
  have names := separated.1.mpr binders
  exact ⟨congrArg Prod.fst same,names,separated.2 names⟩

theorem public_fresh_disjoint (a b : Nat) : embed (.publicName a) ≠ embed (.freshName b) := by
  intro h; cases h

theorem different_rule_scopes (different : left ≠ right) :
    (left,n) ≠ (right,n) := by
  intro h; exact different (congrArg Prod.fst h)

def templateB (vars : List RuleCoreV9.Variable) : Term → Bool
  | .var n s => vars.any fun v => decide (v.binder = n ∧ RuleCoreV9.sortCode v.sort = s)
  | .publicName _ | .freshName _ | .truth => true
  | .pair a b | .sign a b => templateB vars a && templateB vars b
  | .first a | .second a | .pk a => templateB vars a
  | .verify a b c => templateB vars a && templateB vars b && templateB vars c
  | .mac _ _ => false

def valuesB (vars : List RuleCoreV9.Variable) (rho : Nat → Message) : Bool :=
  vars.all fun v => fits (RuleCoreV9.sortCode v.sort) (rho v.binder)

theorem template_sorted (t : Term) (shape : templateB vars t = true)
    (values : valuesB vars rho = true) : legalB rho t = true := by
  induction t with
  | var n s =>
    obtain ⟨v,hv,h⟩ := List.any_eq_true.mp shape
    have eq := of_decide_eq_true h
    have fit := List.all_eq_true.mp values v hv
    simpa [legalB,eq.1,eq.2] using fit
  | _ => simp_all [templateB,legalB]

theorem normal_preserves_sort (m : Message) (h : fits s m = true) : fits s (normal m) = true := by
  cases s <;> cases m <;> simp_all [fits,normal]

theorem normalized_substitution (checked : legalB rho t = true) :
    ∃ m, embed m = normalize (substitute (fun n => embed (rho n)) t) ∧ fits (termSort t) m = true := by
  obtain ⟨m,hm,hs⟩ := sorted_substitution t checked
  exact ⟨normal m,by rw [ReferenceIntruderV12.normalization_commutes,hm],normal_preserves_sort m hs⟩
end SylphTRFormal.SortedSubstitutionV12

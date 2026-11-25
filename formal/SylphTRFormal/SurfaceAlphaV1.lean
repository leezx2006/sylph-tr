import SylphTRFormal.CanonicalBridgeV1

/-! Rule-local renaming of the existing sorted surface term. This proves an
invertible representation transformation, not official Tamarin equivalence or
correctness of Python parsing/named-variable allocation. The closed production
instance also checks equality of the independently encoded actual inventories. -/
namespace SylphTRFormal.SurfaceAlphaV1
open CanonicalBridgeV1

variable {f g : TamSort → Nat → Nat}

def rename (f : TamSort → Nat → Nat) : SurfaceTerm → SurfaceTerm
  | .var n sort => .var (f sort n) sort
  | .atom n => .atom n
  | .pair a b => .pair (rename f a) (rename f b)
  | .app1 k a => .app1 k (rename f a)
  | .app2 k a b => .app2 k (rename f a) (rename f b)
  | .app3 k a b c => .app3 k (rename f a) (rename f b) (rename f c)

theorem rename_round_trip (inverse : ∀ s n, g s (f s n) = n) (term : SurfaceTerm) :
    rename g (rename f term) = term := by
  induction term <;> simp_all [rename]

theorem rename_injective (inverse : ∀ s n, g s (f s n) = n)
    (same : rename f left = rename f right) : left = right := by
  have restored := congrArg (rename g) same
  simpa only [rename_round_trip inverse] using restored

def renameFact (f : TamSort → Nat → Nat) (fact : SurfaceFact) : SurfaceFact :=
  { fact with arguments := fact.arguments.map (rename f) }

theorem fact_round_trip (inverse : ∀ s n, g s (f s n) = n) (fact : SurfaceFact) :
    renameFact g (renameFact f fact) = fact := by
  cases fact
  simp [renameFact, List.map_map, Function.comp_def, rename_round_trip inverse]

theorem fact_headers_unchanged (f : TamSort → Nat → Nat) (fact : SurfaceFact) :
    (renameFact f fact).rule = fact.rule ∧
    (renameFact f fact).position = fact.position ∧
    (renameFact f fact).signature = fact.signature := ⟨rfl, rfl, rfl⟩

theorem checked_same_lowering (checked : decide (actual = normalized) = true) :
    lower actual = lower normalized := congrArg lower (of_decide_eq_true checked)

end SylphTRFormal.SurfaceAlphaV1

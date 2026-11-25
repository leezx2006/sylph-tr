import SylphTRFormal.CanonicalTraceV4

/-! Trace predicates for the explicitly defined MSR core. Same-batch running
and commit may be admitted; ordered arguments and time indices are preserved.
These theorems do not yet interpret the emitted Tamarin formula syntax. -/
namespace SylphTRFormal.PropertySemanticsV4
open MessageTheoryV4 AdversaryV4 CanonicalTraceV4

def Occurs (event : Fact α) (index : Nat) (trace : List (List (Fact α))) : Prop :=
  event ∈ ((trace)[index]?).getD []

theorem fact_encode_injective : Function.Injective (mapFact encode) := by
  intro a b h; have := congrArg (mapFact decode) h; simpa using this

theorem occurs_corresponds (event : Fact MessageTheoryV4.Term) (index : Nat)
    (trace : List (List (Fact MessageTheoryV4.Term))) :
    Occurs (mapFact encode event) index (mapTrace encode trace) ↔ Occurs event index trace := by
  induction trace generalizing index with
  | nil => simp [Occurs, mapTrace]
  | cons batch rest ih =>
    cases index with
    | zero => simp [Occurs, mapTrace, List.mem_map, fact_encode_injective.eq_iff]
    | succ i => exact ih i

def Authentication (sameBatch : Bool) (commit running : TamFactSig)
    (trace : List (List (Fact α))) : Prop :=
  ∀ index arguments, Occurs ⟨commit, arguments⟩ index trace →
    ∃ witness, (witness < index ∨ (sameBatch = true ∧ witness = index)) ∧
      Occurs ⟨running, arguments⟩ witness trace

theorem authentication_corresponds (trace : List (List (Fact MessageTheoryV4.Term))) :
    Authentication sameBatch commit running (mapTrace encode trace) ↔
      Authentication sameBatch commit running trace := by
  constructor
  · intro h index arguments occurs
    obtain ⟨witness, order, event⟩ := h index (arguments.map encode)
      ((occurs_corresponds ⟨commit, arguments⟩ index trace).mpr occurs)
    exact ⟨witness, order, (occurs_corresponds ⟨running, arguments⟩ witness trace).mp event⟩
  · intro h index arguments occurs
    have decoded : Occurs ⟨commit, arguments.map decode⟩ index trace := by
      apply (occurs_corresponds ⟨commit, arguments.map decode⟩ index trace).mp
      simpa [mapFact, List.map_map, Function.comp_def] using occurs
    obtain ⟨witness, order, event⟩ := h index (arguments.map decode) decoded
    refine ⟨witness, order, ?_⟩
    have mapped := (occurs_corresponds ⟨running, arguments.map decode⟩ witness trace).mpr event
    simpa [mapFact, List.map_map, Function.comp_def] using mapped

def UniqueCommit (commit : TamFactSig) (trace : List (List (Fact α))) : Prop :=
  ∀ first second arguments, Occurs ⟨commit, arguments⟩ first trace →
    Occurs ⟨commit, arguments⟩ second trace → first = second

theorem unique_commit_corresponds (trace : List (List (Fact MessageTheoryV4.Term))) :
    UniqueCommit commit (mapTrace encode trace) ↔ UniqueCommit commit trace := by
  constructor
  · intro h first second arguments a b
    exact h first second (arguments.map encode)
      ((occurs_corresponds _ _ _).mpr a) ((occurs_corresponds _ _ _).mpr b)
  · intro h first second arguments a b
    have decodeOccurrence : ∀ i, Occurs ⟨commit, arguments⟩ i (mapTrace encode trace) →
        Occurs ⟨commit, arguments.map decode⟩ i trace := by
      intro i event
      apply (occurs_corresponds _ _ _).mp
      simpa [mapFact, List.map_map, Function.comp_def] using event
    exact h first second (arguments.map decode) (decodeOccurrence _ a) (decodeOccurrence _ b)

/- Both universal and existential predicates transfer. No security result for
an individual protocol is asserted without an actual predicate proof. -/
theorem universal_property_transfer (h : checkB source target = true)
    (sourceProperty : List (List (Fact MessageTheoryV4.Term)) → Prop)
    (targetProperty : List (List (Fact TargetTerm)) → Prop)
    (propertyCorresponds : ∀ t, targetProperty (mapTrace encode t) ↔ sourceProperty t) :
    (∀ t after, Run targetAlgebra target (initialState _) t after → targetProperty t) ↔
    (∀ t after, Run sourceAlgebra source (initialState _) t after → sourceProperty t) := by
  rw [checkB_sound h]
  constructor
  · intro safe t after run
    exact (propertyCorresponds t).mp (safe _ _ (map_run encode_hom run))
  · intro safe t after run
    have p := (propertyCorresponds (mapTrace decode t)).mpr
      (safe _ _ (target_run_reflects source run))
    simpa using p

theorem existential_property_transfer (h : checkB source target = true)
    (sourceProperty : List (List (Fact MessageTheoryV4.Term)) → Prop)
    (targetProperty : List (List (Fact TargetTerm)) → Prop)
    (propertyCorresponds : ∀ t, targetProperty (mapTrace encode t) ↔ sourceProperty t) :
    (∃ t after, Run targetAlgebra target (initialState _) t after ∧ targetProperty t) ↔
    (∃ t after, Run sourceAlgebra source (initialState _) t after ∧ sourceProperty t) := by
  rw [checkB_sound h]
  constructor
  · rintro ⟨t, after, run, p⟩
    refine ⟨mapTrace decode t, mapState decode after, target_run_reflects source run, ?_⟩
    apply (propertyCorresponds _).mp
    simpa using p
  · rintro ⟨t, after, run, p⟩
    exact ⟨mapTrace encode t, mapState encode after, map_run encode_hom run,
      (propertyCorresponds t).mpr p⟩

end SylphTRFormal.PropertySemanticsV4

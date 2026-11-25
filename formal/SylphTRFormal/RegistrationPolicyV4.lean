import SylphTRFormal.CanonicalTraceV4

/- Exact event-batch uniqueness semantics for explicitly declared registration
restrictions. A batch is one transition timestamp; repeated identical events
within a batch do not create a second timestamp. This does not parse Tamarin
formulas: the source/actual restriction binding is checked independently. -/
namespace SylphTRFormal.RegistrationPolicyV4
open CanonicalTraceV4 MessageTheoryV4 AdversaryV4

def DifferentRegistrations (ids : List Nat) (left right : List (Fact α)) : Prop :=
  ∀ x ∈ left, ∀ y ∈ right, x.signature.name ∈ ids →
    y.signature.name = x.signature.name → x.arguments ≠ y.arguments

def UniqueRegistrations (ids : List Nat) (trace : List (List (Fact α))) : Prop :=
  trace.Pairwise (DifferentRegistrations ids)

@[simp] theorem different_registrations_map (ids : List Nat)
    (left right : List (Fact MessageTheoryV4.Term)) :
    DifferentRegistrations ids (left.map (mapFact encode)) (right.map (mapFact encode)) ↔
      DifferentRegistrations ids left right := by
  constructor
  · intro h x hx y hy registered same equal
    exact h (mapFact encode x) (List.mem_map.mpr ⟨x,hx,rfl⟩)
      (mapFact encode y) (List.mem_map.mpr ⟨y,hy,rfl⟩) registered same
      (congrArg (List.map encode) equal)
  · intro h x hx y hy registered same equal
    obtain ⟨sx, hsx, rfl⟩ := List.mem_map.mp hx
    obtain ⟨sy, hsy, rfl⟩ := List.mem_map.mp hy
    apply h sx hsx sy hsy registered same
    have decoded := congrArg (List.map decode) equal
    simpa [mapFact, List.map_map, Function.comp_def] using decoded

@[simp] theorem unique_registrations_map (ids : List Nat)
    (trace : List (List (Fact MessageTheoryV4.Term))) :
    UniqueRegistrations ids (mapTrace encode trace) ↔ UniqueRegistrations ids trace := by
  induction trace with
  | nil => simp [UniqueRegistrations, mapTrace]
  | cons batch rest ih =>
    simpa [UniqueRegistrations, mapTrace, List.pairwise_cons] using
      (and_congr (Iff.rfl : (∀ other ∈ rest, DifferentRegistrations ids batch other) ↔
        (∀ other ∈ rest, DifferentRegistrations ids batch other)) ih)

theorem restricted_reachable_trace_equivalence (h : checkB source target = true)
    (ids : List Nat) (trace : List (List (Fact TargetTerm))) :
    ((∃ after, Run targetAlgebra target (initialState _) trace after) ∧ UniqueRegistrations ids trace) ↔
      ∃ sourceTrace after, Run sourceAlgebra source (initialState _) sourceTrace after ∧
        UniqueRegistrations ids sourceTrace ∧ mapTrace encode sourceTrace = trace := by
  constructor
  · rintro ⟨run, policy⟩
    obtain ⟨sourceTrace,after,run,same⟩ := (reachable_trace_equivalence h trace).mp run
    refine ⟨sourceTrace,after,run,?_,same⟩
    apply (unique_registrations_map ids sourceTrace).mp
    simpa [same] using policy
  · rintro ⟨sourceTrace,after,run,policy,rfl⟩
    exact ⟨(reachable_trace_equivalence h _).mpr ⟨sourceTrace,after,run,rfl⟩,
      (unique_registrations_map ids sourceTrace).mpr policy⟩

end SylphTRFormal.RegistrationPolicyV4

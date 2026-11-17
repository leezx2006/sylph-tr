import SylphTRRefinement.Trace

/-!
# Observable trace refinement

`ObservableRefines A B πA πB` means every trace admitted by layer A has an
observationally equal witness admitted by layer B. Thus A has no observable
behaviour outside B.
-/

namespace SylphTR

def ObservableRefines
    {TraceA : Type u} {TraceB : Type v} {Observation : Type w}
    (admittedA : TraceA → Prop) (admittedB : TraceB → Prop)
    (projectA : TraceA → Observation) (projectB : TraceB → Observation) : Prop :=
  ∀ traceA, admittedA traceA →
    ∃ traceB, admittedB traceB ∧ projectA traceA = projectB traceB

def ObservableEquivalent
    {TraceA : Type u} {TraceB : Type v} {Observation : Type w}
    (admittedA : TraceA → Prop) (admittedB : TraceB → Prop)
    (projectA : TraceA → Observation) (projectB : TraceB → Observation) : Prop :=
  ObservableRefines admittedA admittedB projectA projectB ∧
  ObservableRefines admittedB admittedA projectB projectA

def ObservationPropertyHolds
    {TraceA : Type u} {Observation : Type v}
    (admitted : TraceA → Prop) (project : TraceA → Observation)
    (property : Observation → Prop) : Prop :=
  ∀ trace, admitted trace → property (project trace)

theorem observableRefines_refl
    {TraceA : Type u} {Observation : Type v}
    (admitted : TraceA → Prop) (project : TraceA → Observation) :
    ObservableRefines admitted admitted project project := by
  intro trace htrace
  exact ⟨trace, htrace, rfl⟩

theorem ObservableRefines.trans
    {TraceA : Type u} {TraceB : Type v} {TraceC : Type w}
    {Observation : Type x}
    {admittedA : TraceA → Prop} {admittedB : TraceB → Prop}
    {admittedC : TraceC → Prop}
    {projectA : TraceA → Observation} {projectB : TraceB → Observation}
    {projectC : TraceC → Observation}
    (refinesAB : ObservableRefines admittedA admittedB projectA projectB)
    (refinesBC : ObservableRefines admittedB admittedC projectB projectC) :
    ObservableRefines admittedA admittedC projectA projectC := by
  intro traceA htraceA
  obtain ⟨traceB, htraceB, hab⟩ := refinesAB traceA htraceA
  obtain ⟨traceC, htraceC, hbc⟩ := refinesBC traceB htraceB
  exact ⟨traceC, htraceC, hab.trans hbc⟩

theorem property_transfer
    {TraceA : Type u} {TraceB : Type v} {Observation : Type w}
    {admittedA : TraceA → Prop} {admittedB : TraceB → Prop}
    {projectA : TraceA → Observation} {projectB : TraceB → Observation}
    {property : Observation → Prop}
    (refinesAB : ObservableRefines admittedA admittedB projectA projectB)
    (holdsB : ObservationPropertyHolds admittedB projectB property) :
    ObservationPropertyHolds admittedA projectA property := by
  intro traceA htraceA
  obtain ⟨traceB, htraceB, heq⟩ := refinesAB traceA htraceA
  rw [heq]
  exact holdsB traceB htraceB

end SylphTR

import SylphTRRefinement.Simulation

/-!
# Finite-visible weak bisimulation

This module gives a relational semantics for systems containing silent steps.
`WeakVisibleStep` quotients a finite sequence consisting of zero or more silent
steps, one visible step, and zero or more silent steps into one observable
transition.

The resulting theorem is deliberately scoped to finite visible traces. Pure
divergence and termination are protected only when they are represented by a
visible observation in the system being instantiated.
-/

namespace SylphTR

inductive Label (Observation : Type u) where
  | silent
  | visible (observation : Observation)
  deriving DecidableEq, Repr

inductive SilentClosure
    {State : Type u} {Observation : Type v}
    (step : State → Label Observation → State → Prop) : State → State → Prop where
  | refl (state : State) : SilentClosure step state state
  | tail {start middle finish : State} :
      SilentClosure step start middle →
      step middle .silent finish →
      SilentClosure step start finish

inductive WeakVisibleStep
    {State : Type u} {Observation : Type v}
    (step : State → Label Observation → State → Prop) :
    State → Observation → State → Prop where
  | intro {start before after finish : State} {observation : Observation} :
      SilentClosure step start before →
      step before (.visible observation) after →
      SilentClosure step after finish →
      WeakVisibleStep step start observation finish

def FiniteVisibleWeakBisimulation
    {StateA : Type u} {StateB : Type v} {Observation : Type w}
    (stepA : StateA → Label Observation → StateA → Prop)
    (stepB : StateB → Label Observation → StateB → Prop)
    (relate : StateA → StateB → Prop) : Prop :=
  (∀ {stateA stateB observation nextA},
      relate stateA stateB →
      WeakVisibleStep stepA stateA observation nextA →
      ∃ nextB,
        WeakVisibleStep stepB stateB observation nextB ∧ relate nextA nextB) ∧
  (∀ {stateA stateB observation nextB},
      relate stateA stateB →
      WeakVisibleStep stepB stateB observation nextB →
      ∃ nextA,
        WeakVisibleStep stepA stateA observation nextA ∧ relate nextA nextB)

def SaturatedWeakStep
    {State : Type u} {Observation : Type v}
    (step : State → Label Observation → State → Prop)
    (start : State) : Label Observation → State → Prop
  | .silent, finish => SilentClosure step start finish
  | .visible observation, finish =>
      WeakVisibleStep step start observation finish

def SaturatedWeakBisimulation
    {StateA : Type u} {StateB : Type v} {Observation : Type w}
    (stepA : StateA → Label Observation → StateA → Prop)
    (stepB : StateB → Label Observation → StateB → Prop)
    (relate : StateA → StateB → Prop) : Prop :=
  (∀ {stateA stateB label nextA},
      relate stateA stateB →
      SaturatedWeakStep stepA stateA label nextA →
      ∃ nextB,
        SaturatedWeakStep stepB stateB label nextB ∧ relate nextA nextB) ∧
  (∀ {stateA stateB label nextB},
      relate stateA stateB →
      SaturatedWeakStep stepB stateB label nextB →
      ∃ nextA,
        SaturatedWeakStep stepA stateA label nextA ∧ relate nextA nextB)

theorem saturatedWeakBisimulation_to_finiteVisible
    {StateA : Type u} {StateB : Type v} {Observation : Type w}
    {stepA : StateA → Label Observation → StateA → Prop}
    {stepB : StateB → Label Observation → StateB → Prop}
    {relate : StateA → StateB → Prop}
    (bisimulation : SaturatedWeakBisimulation stepA stepB relate) :
    FiniteVisibleWeakBisimulation stepA stepB relate := by
  constructor
  · intro stateA stateB observation nextA related visibleStep
    have weakStep : SaturatedWeakStep stepA stateA (.visible observation) nextA :=
      visibleStep
    obtain ⟨nextB, matchingStep, relatedNext⟩ :=
      bisimulation.1 related weakStep
    exact ⟨nextB, matchingStep, relatedNext⟩
  · intro stateA stateB observation nextB related visibleStep
    have weakStep : SaturatedWeakStep stepB stateB (.visible observation) nextB :=
      visibleStep
    obtain ⟨nextA, matchingStep, relatedNext⟩ :=
      bisimulation.2 related weakStep
    exact ⟨nextA, matchingStep, relatedNext⟩

theorem weakBisimulation_forward_simulation
    {StateA : Type u} {StateB : Type v} {Observation : Type w}
    {stepA : StateA → Label Observation → StateA → Prop}
    {stepB : StateB → Label Observation → StateB → Prop}
    {relate : StateA → StateB → Prop}
    (bisimulation : FiniteVisibleWeakBisimulation stepA stepB relate) :
    StepSimulation
      (WeakVisibleStep stepA)
      (WeakVisibleStep stepB)
      relate id id := by
  intro stateA stateB observation nextA related step
  obtain ⟨nextB, matchingStep, relatedNext⟩ :=
    bisimulation.1 related step
  exact ⟨observation, nextB, matchingStep, rfl, relatedNext⟩

theorem weakBisimulation_reverse_simulation
    {StateA : Type u} {StateB : Type v} {Observation : Type w}
    {stepA : StateA → Label Observation → StateA → Prop}
    {stepB : StateB → Label Observation → StateB → Prop}
    {relate : StateA → StateB → Prop}
    (bisimulation : FiniteVisibleWeakBisimulation stepA stepB relate) :
    StepSimulation
      (WeakVisibleStep stepB)
      (WeakVisibleStep stepA)
      (fun stateB stateA => relate stateA stateB) id id := by
  intro stateB stateA observation nextB related step
  obtain ⟨nextA, matchingStep, relatedNext⟩ :=
    bisimulation.2 related step
  exact ⟨observation, nextA, matchingStep, rfl, relatedNext⟩

theorem weakBisimulation_implies_finite_trace_equivalence
    {StateA : Type u} {StateB : Type v} {Observation : Type w}
    {stepA : StateA → Label Observation → StateA → Prop}
    {stepB : StateB → Label Observation → StateB → Prop}
    {relate : StateA → StateB → Prop}
    {initialA : StateA} {initialB : StateB}
    (bisimulation : FiniteVisibleWeakBisimulation stepA stepB relate)
    (initiallyRelated : relate initialA initialB) :
    ObservableEquivalent
      (ReachableTrace (WeakVisibleStep stepA) initialA)
      (ReachableTrace (WeakVisibleStep stepB) initialB)
      (observeTrace id)
      (observeTrace id) := by
  constructor
  · exact reachable_trace_refinement
      (weakBisimulation_forward_simulation bisimulation)
      initiallyRelated
  · exact reachable_trace_refinement
      (weakBisimulation_reverse_simulation bisimulation)
      initiallyRelated

theorem saturatedWeakBisimulation_implies_finite_trace_equivalence
    {StateA : Type u} {StateB : Type v} {Observation : Type w}
    {stepA : StateA → Label Observation → StateA → Prop}
    {stepB : StateB → Label Observation → StateB → Prop}
    {relate : StateA → StateB → Prop}
    {initialA : StateA} {initialB : StateB}
    (bisimulation : SaturatedWeakBisimulation stepA stepB relate)
    (initiallyRelated : relate initialA initialB) :
    ObservableEquivalent
      (ReachableTrace (WeakVisibleStep stepA) initialA)
      (ReachableTrace (WeakVisibleStep stepB) initialB)
      (observeTrace id)
      (observeTrace id) := by
  exact weakBisimulation_implies_finite_trace_equivalence
    (saturatedWeakBisimulation_to_finiteVisible bisimulation)
    initiallyRelated

end SylphTR

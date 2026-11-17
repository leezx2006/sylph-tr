import SylphTRRefinement.Refinement

/-!
# Lifting a single-step simulation to finite traces
-/

namespace SylphTR

def StepSimulation
    {StateA : Type u} {StateB : Type v}
    {EventA : Type w} {EventB : Type x} {Observation : Type y}
    (stepA : StateA → EventA → StateA → Prop)
    (stepB : StateB → EventB → StateB → Prop)
    (relate : StateA → StateB → Prop)
    (observeA : EventA → Observation) (observeB : EventB → Observation) : Prop :=
  ∀ {stateA stateB eventA nextA},
    relate stateA stateB →
    stepA stateA eventA nextA →
    ∃ eventB nextB,
      stepB stateB eventB nextB ∧
      observeA eventA = observeB eventB ∧
      relate nextA nextB

theorem execution_forward_simulation
    {StateA : Type u} {StateB : Type v}
    {EventA : Type w} {EventB : Type x} {Observation : Type y}
    {stepA : StateA → EventA → StateA → Prop}
    {stepB : StateB → EventB → StateB → Prop}
    {relate : StateA → StateB → Prop}
    {observeA : EventA → Observation} {observeB : EventB → Observation}
    (simulation : StepSimulation stepA stepB relate observeA observeB)
    {startA finishA : StateA} {startB : StateB} {eventsA : Trace EventA}
    (initiallyRelated : relate startA startB)
    (executionA : Execution stepA startA eventsA finishA) :
    ∃ eventsB finishB,
      Execution stepB startB eventsB finishB ∧
      observeTrace observeA eventsA = observeTrace observeB eventsB ∧
      relate finishA finishB := by
  induction executionA generalizing startB with
  | nil state =>
      exact ⟨[], startB, Execution.nil startB, rfl, initiallyRelated⟩
  | @cons startA middleA finishA eventA eventsA firstStep remainingSteps ih =>
      obtain ⟨eventB, middleB, matchingStep, sameObservation, relatedMiddle⟩ :=
        simulation initiallyRelated firstStep
      obtain ⟨eventsB, finishB, matchingExecution, sameTrace, relatedFinish⟩ :=
        ih relatedMiddle
      refine ⟨eventB :: eventsB, finishB,
        Execution.cons matchingStep matchingExecution, ?_, relatedFinish⟩
      change observeA eventA :: observeTrace observeA eventsA =
        observeB eventB :: observeTrace observeB eventsB
      rw [sameObservation, sameTrace]

theorem reachable_trace_refinement
    {StateA : Type u} {StateB : Type v}
    {EventA : Type w} {EventB : Type x} {Observation : Type y}
    {stepA : StateA → EventA → StateA → Prop}
    {stepB : StateB → EventB → StateB → Prop}
    {relate : StateA → StateB → Prop}
    {observeA : EventA → Observation} {observeB : EventB → Observation}
    {initialA : StateA} {initialB : StateB}
    (simulation : StepSimulation stepA stepB relate observeA observeB)
    (initiallyRelated : relate initialA initialB) :
    ObservableRefines
      (ReachableTrace stepA initialA)
      (ReachableTrace stepB initialB)
      (observeTrace observeA)
      (observeTrace observeB) := by
  intro eventsA htraceA
  obtain ⟨finishA, executionA⟩ := htraceA
  obtain ⟨eventsB, finishB, executionB, sameTrace, _⟩ :=
    execution_forward_simulation simulation initiallyRelated executionA
  exact ⟨eventsB, ⟨finishB, executionB⟩, sameTrace⟩

end SylphTR

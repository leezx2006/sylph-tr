import SylphTRRefinement.WeakBisimulation

/-!
# Relational privacy transfer

Unary implementation-to-model trace inclusion is not sufficient to preserve
observational equivalence: two implementations may choose disjoint subsets of
the same model behaviours. This module machine-checks that counterexample and
then states the sufficient two-sided/relational conditions.
-/

namespace SylphTR

theorem ObservableEquivalent.symm
    {TraceA : Type u} {TraceB : Type v} {Observation : Type w}
    {admittedA : TraceA → Prop} {admittedB : TraceB → Prop}
    {projectA : TraceA → Observation} {projectB : TraceB → Observation}
    (equivalent : ObservableEquivalent admittedA admittedB projectA projectB) :
    ObservableEquivalent admittedB admittedA projectB projectA :=
  ⟨equivalent.2, equivalent.1⟩

theorem ObservableEquivalent.trans
    {TraceA : Type u} {TraceB : Type v} {TraceC : Type w}
    {Observation : Type x}
    {admittedA : TraceA → Prop} {admittedB : TraceB → Prop}
    {admittedC : TraceC → Prop}
    {projectA : TraceA → Observation} {projectB : TraceB → Observation}
    {projectC : TraceC → Observation}
    (equivalentAB : ObservableEquivalent admittedA admittedB projectA projectB)
    (equivalentBC : ObservableEquivalent admittedB admittedC projectB projectC) :
    ObservableEquivalent admittedA admittedC projectA projectC := by
  exact ⟨equivalentAB.1.trans equivalentBC.1,
    equivalentBC.2.trans equivalentAB.2⟩

namespace UnaryCounterexample

def symbolicTraces (_ : Bool) : Prop := True

def leftImplementation (observation : Bool) : Prop := observation = false

def rightImplementation (observation : Bool) : Prop := observation = true

theorem symbolic_worlds_equivalent :
    ObservableEquivalent symbolicTraces symbolicTraces id id := by
  exact ⟨observableRefines_refl symbolicTraces id,
    observableRefines_refl symbolicTraces id⟩

theorem left_refines_symbolic :
    ObservableRefines leftImplementation symbolicTraces id id := by
  intro observation admitted
  exact ⟨observation, True.intro, rfl⟩

theorem right_refines_symbolic :
    ObservableRefines rightImplementation symbolicTraces id id := by
  intro observation admitted
  exact ⟨observation, True.intro, rfl⟩

theorem implementations_are_distinguishable :
    ¬ ObservableEquivalent leftImplementation rightImplementation id id := by
  intro equivalent
  obtain ⟨rightObservation, admittedRight, sameObservation⟩ :=
    equivalent.1 false rfl
  have falseEqualsTrue : false = true := sameObservation.trans admittedRight
  cases falseEqualsTrue

def eraseObservation (_ : Bool) : Unit := ()

theorem implementations_equivalent_after_erasure :
    ObservableEquivalent
      leftImplementation rightImplementation eraseObservation eraseObservation := by
  constructor
  · intro observation admitted
    exact ⟨true, rfl, rfl⟩
  · intro observation admitted
    exact ⟨false, rfl, rfl⟩

theorem coarse_observation_can_hide_a_leak :
    ObservableEquivalent
        leftImplementation rightImplementation eraseObservation eraseObservation ∧
      ¬ ObservableEquivalent leftImplementation rightImplementation id id := by
  exact ⟨implementations_equivalent_after_erasure,
    implementations_are_distinguishable⟩

theorem unary_refinement_is_insufficient :
    ObservableEquivalent symbolicTraces symbolicTraces id id ∧
    ObservableRefines leftImplementation symbolicTraces id id ∧
    ObservableRefines rightImplementation symbolicTraces id id ∧
    ¬ ObservableEquivalent leftImplementation rightImplementation id id := by
  exact ⟨symbolic_worlds_equivalent, left_refines_symbolic,
    right_refines_symbolic, implementations_are_distinguishable⟩

end UnaryCounterexample

theorem implementation_privacy_transfer
    {ImplementationLeftTrace : Type u} {ModelLeftTrace : Type v}
    {ModelRightTrace : Type w} {ImplementationRightTrace : Type x}
    {Observation : Type y}
    {trEL : ImplementationLeftTrace → Prop}
    {trML : ModelLeftTrace → Prop}
    {trMR : ModelRightTrace → Prop}
    {trER : ImplementationRightTrace → Prop}
    {πEL : ImplementationLeftTrace → Observation}
    {πML : ModelLeftTrace → Observation}
    {πMR : ModelRightTrace → Observation}
    {πER : ImplementationRightTrace → Observation}
    (leftConformance : ObservableEquivalent trEL trML πEL πML)
    (symbolicPrivacy : ObservableEquivalent trML trMR πML πMR)
    (rightConformance : ObservableEquivalent trER trMR πER πMR) :
    ObservableEquivalent trEL trER πEL πER := by
  exact (leftConformance.trans symbolicPrivacy).trans rightConformance.symm

theorem implementation_privacy_of_weak_bisimulations
    {ImplementationLeftState : Type u} {ModelLeftState : Type v}
    {ModelRightState : Type w} {ImplementationRightState : Type x}
    {Observation : Type y}
    {stepEL : ImplementationLeftState → Label Observation →
      ImplementationLeftState → Prop}
    {stepML : ModelLeftState → Label Observation → ModelLeftState → Prop}
    {stepMR : ModelRightState → Label Observation → ModelRightState → Prop}
    {stepER : ImplementationRightState → Label Observation →
      ImplementationRightState → Prop}
    {relELML : ImplementationLeftState → ModelLeftState → Prop}
    {relMLMR : ModelLeftState → ModelRightState → Prop}
    {relERMR : ImplementationRightState → ModelRightState → Prop}
    {initialEL : ImplementationLeftState} {initialML : ModelLeftState}
    {initialMR : ModelRightState} {initialER : ImplementationRightState}
    (leftConformance :
      FiniteVisibleWeakBisimulation stepEL stepML relELML)
    (symbolicPrivacy :
      FiniteVisibleWeakBisimulation stepML stepMR relMLMR)
    (rightConformance :
      FiniteVisibleWeakBisimulation stepER stepMR relERMR)
    (initialLeftConformance : relELML initialEL initialML)
    (initialSymbolicPrivacy : relMLMR initialML initialMR)
    (initialRightConformance : relERMR initialER initialMR) :
    ObservableEquivalent
      (ReachableTrace (WeakVisibleStep stepEL) initialEL)
      (ReachableTrace (WeakVisibleStep stepER) initialER)
      (observeTrace id)
      (observeTrace id) := by
  apply implementation_privacy_transfer
  · exact weakBisimulation_implies_finite_trace_equivalence
      leftConformance initialLeftConformance
  · exact weakBisimulation_implies_finite_trace_equivalence
      symbolicPrivacy initialSymbolicPrivacy
  · exact weakBisimulation_implies_finite_trace_equivalence
      rightConformance initialRightConformance

def FourLayerRelationalRefinement
    {ImplementationLeftState : Type u} {ModelLeftState : Type v}
    {ModelRightState : Type w} {ImplementationRightState : Type x}
    {Observation : Type y}
    (stepEL : ImplementationLeftState → Label Observation →
      ImplementationLeftState → Prop)
    (stepML : ModelLeftState → Label Observation → ModelLeftState → Prop)
    (stepMR : ModelRightState → Label Observation → ModelRightState → Prop)
    (stepER : ImplementationRightState → Label Observation →
      ImplementationRightState → Prop)
    (relate : ImplementationLeftState → ModelLeftState → ModelRightState →
      ImplementationRightState → Prop) : Prop :=
  (∀ {stateEL stateML stateMR stateER label nextEL},
      relate stateEL stateML stateMR stateER →
      SaturatedWeakStep stepEL stateEL label nextEL →
      ∃ nextML nextMR nextER,
        SaturatedWeakStep stepML stateML label nextML ∧
        SaturatedWeakStep stepMR stateMR label nextMR ∧
        SaturatedWeakStep stepER stateER label nextER ∧
        relate nextEL nextML nextMR nextER) ∧
  (∀ {stateEL stateML stateMR stateER label nextER},
      relate stateEL stateML stateMR stateER →
      SaturatedWeakStep stepER stateER label nextER →
      ∃ nextEL nextML nextMR,
        SaturatedWeakStep stepEL stateEL label nextEL ∧
        SaturatedWeakStep stepML stateML label nextML ∧
        SaturatedWeakStep stepMR stateMR label nextMR ∧
        relate nextEL nextML nextMR nextER)

def ImplementationProjection
    {ImplementationLeftState : Type u} {ModelLeftState : Type v}
    {ModelRightState : Type w} {ImplementationRightState : Type x}
    (relate : ImplementationLeftState → ModelLeftState → ModelRightState →
      ImplementationRightState → Prop) :
    ImplementationLeftState → ImplementationRightState → Prop :=
  fun stateEL stateER => ∃ stateML stateMR, relate stateEL stateML stateMR stateER

theorem fourLayerRelationalRefinement_projects_to_bisimulation
    {ImplementationLeftState : Type u} {ModelLeftState : Type v}
    {ModelRightState : Type w} {ImplementationRightState : Type x}
    {Observation : Type y}
    {stepEL : ImplementationLeftState → Label Observation →
      ImplementationLeftState → Prop}
    {stepML : ModelLeftState → Label Observation → ModelLeftState → Prop}
    {stepMR : ModelRightState → Label Observation → ModelRightState → Prop}
    {stepER : ImplementationRightState → Label Observation →
      ImplementationRightState → Prop}
    {relate : ImplementationLeftState → ModelLeftState → ModelRightState →
      ImplementationRightState → Prop}
    (square : FourLayerRelationalRefinement
      stepEL stepML stepMR stepER relate) :
    SaturatedWeakBisimulation stepEL stepER (ImplementationProjection relate) := by
  constructor
  · intro stateEL stateER label nextEL projected step
    obtain ⟨stateML, stateMR, related⟩ := projected
    obtain ⟨nextML, nextMR, nextER, _, _, matchingStep, relatedNext⟩ :=
      square.1 related step
    exact ⟨nextER, matchingStep, ⟨nextML, nextMR, relatedNext⟩⟩
  · intro stateEL stateER label nextER projected step
    obtain ⟨stateML, stateMR, related⟩ := projected
    obtain ⟨nextEL, nextML, nextMR, matchingStep, _, _, relatedNext⟩ :=
      square.2 related step
    exact ⟨nextEL, matchingStep, ⟨nextML, nextMR, relatedNext⟩⟩

theorem four_layer_refinement_implies_implementation_privacy
    {ImplementationLeftState : Type u} {ModelLeftState : Type v}
    {ModelRightState : Type w} {ImplementationRightState : Type x}
    {Observation : Type y}
    {stepEL : ImplementationLeftState → Label Observation →
      ImplementationLeftState → Prop}
    {stepML : ModelLeftState → Label Observation → ModelLeftState → Prop}
    {stepMR : ModelRightState → Label Observation → ModelRightState → Prop}
    {stepER : ImplementationRightState → Label Observation →
      ImplementationRightState → Prop}
    {relate : ImplementationLeftState → ModelLeftState → ModelRightState →
      ImplementationRightState → Prop}
    {initialEL : ImplementationLeftState} {initialML : ModelLeftState}
    {initialMR : ModelRightState} {initialER : ImplementationRightState}
    (square : FourLayerRelationalRefinement
      stepEL stepML stepMR stepER relate)
    (initiallyRelated : relate initialEL initialML initialMR initialER) :
    ObservableEquivalent
      (ReachableTrace (WeakVisibleStep stepEL) initialEL)
      (ReachableTrace (WeakVisibleStep stepER) initialER)
      (observeTrace id)
      (observeTrace id) := by
  apply saturatedWeakBisimulation_implies_finite_trace_equivalence
    (fourLayerRelationalRefinement_projects_to_bisimulation square)
  exact ⟨initialML, initialMR, initiallyRelated⟩

end SylphTR

import SylphTRRefinement.Simulation

/-!
# A minimal role-local compiler fragment

This is an executable-sized witness that the simulation framework is not only
an assumption wrapper. A core DSL rule is compiled into a Tamarin-shaped rule
with wrapped state and action constructors. The compiler preserves each
observable event exactly.

This fragment intentionally excludes shared state, compromise, equations,
terminal elimination, and silent/actionless steps. Those extensions require
separate theorems.
-/

namespace SylphTR.CoreFragment

structure Rule (State : Type u) (Event : Type v) where
  source : State
  event : Event
  target : State

inductive DslStep {State : Type u} {Event : Type v}
    (rules : List (Rule State Event)) : State → Event → State → Prop where
  | apply (rule : Rule State Event) (present : rule ∈ rules) :
      DslStep rules rule.source rule.event rule.target

structure TamarinState (State : Type u) where
  value : State

structure TamarinAction (Event : Type u) where
  value : Event

inductive TamarinStep {State : Type u} {Event : Type v}
    (rules : List (Rule State Event)) :
    TamarinState State → TamarinAction Event → TamarinState State → Prop where
  | apply (rule : Rule State Event) (present : rule ∈ rules) :
      TamarinStep rules
        ⟨rule.source⟩ ⟨rule.event⟩ ⟨rule.target⟩

def StateRelation {State : Type u} : State → TamarinState State → Prop :=
  fun dslState tamarinState => tamarinState.value = dslState

def observeDsl {Event : Type u} : Event → Event := id

def observeTamarin {Event : Type u} : TamarinAction Event → Event :=
  fun action => action.value

theorem compiler_step_simulation
    {State : Type u} {Event : Type v}
    (rules : List (Rule State Event)) :
    SylphTR.StepSimulation
      (DslStep rules)
      (TamarinStep rules)
      StateRelation
      observeDsl
      observeTamarin := by
  intro stateA stateB eventA nextA related sourceStep
  cases sourceStep with
  | apply rule present =>
      cases stateB with
      | mk value =>
          simp [StateRelation] at related
          subst value
          exact ⟨⟨rule.event⟩, ⟨rule.target⟩,
            TamarinStep.apply rule present, rfl, rfl⟩

theorem compiler_trace_refinement
    {State : Type u} {Event : Type v}
    (rules : List (Rule State Event)) (initial : State) :
    SylphTR.ObservableRefines
      (SylphTR.ReachableTrace (DslStep rules) initial)
      (SylphTR.ReachableTrace (TamarinStep rules) ⟨initial⟩)
      (SylphTR.observeTrace observeDsl)
      (SylphTR.observeTrace observeTamarin) := by
  apply SylphTR.reachable_trace_refinement (compiler_step_simulation rules)
  rfl

end SylphTR.CoreFragment

/-!
# Finite traces and labelled transition systems

The first formalization deliberately uses finite traces. This is sufficient
for the executable protocol runs and safety-property transfer considered by
the initial Paper C fragment. Infinite/liveness traces remain a separate
proof obligation.
-/

namespace SylphTR

abbrev Trace (Event : Type u) := List Event
abbrev TraceSet (Event : Type u) := Trace Event → Prop

inductive Execution {State : Type u} {Event : Type v}
    (step : State → Event → State → Prop) :
    State → Trace Event → State → Prop where
  | nil (state : State) : Execution step state [] state
  | cons {start middle finish : State} {event : Event} {events : Trace Event} :
      step start event middle →
      Execution step middle events finish →
      Execution step start (event :: events) finish

def ReachableTrace {State : Type u} {Event : Type v}
    (step : State → Event → State → Prop) (initial : State) : TraceSet Event :=
  fun events => ∃ finish, Execution step initial events finish

def observeTrace {Event : Type u} {Observation : Type v}
    (observe : Event → Observation) (events : Trace Event) : Trace Observation :=
  events.map observe

end SylphTR

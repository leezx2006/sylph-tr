import SylphTRRefinement.Refinement

/-!
# Paper C end-to-end composition theorem

The definitions below directly encode the proposed equations:

* πT(TrT) ≈ πD(TrD)
* πI(TrI) ≼ πT(TrT)
* πE(TrE) ≼ πI(TrI)

The theorem proves the conditional conclusion only: implementation traces
refine DSL traces, and every observation property established for DSL traces
is inherited by implementation traces.
-/

namespace SylphTR

theorem end_to_end_refinement
    {DslTrace : Type u} {TamarinTrace : Type v}
    {IoTrace : Type w} {ImplementationTrace : Type x}
    {Observation : Type y}
    {trD : DslTrace → Prop} {trT : TamarinTrace → Prop}
    {trI : IoTrace → Prop} {trE : ImplementationTrace → Prop}
    {πD : DslTrace → Observation} {πT : TamarinTrace → Observation}
    {πI : IoTrace → Observation} {πE : ImplementationTrace → Observation}
    (dslTamarin : ObservableEquivalent trD trT πD πT)
    (ioTamarin : ObservableRefines trI trT πI πT)
    (implementationIo : ObservableRefines trE trI πE πI) :
    ObservableRefines trE trD πE πD := by
  exact implementationIo.trans (ioTamarin.trans dslTamarin.2)

theorem end_to_end_property_transfer
    {DslTrace : Type u} {TamarinTrace : Type v}
    {IoTrace : Type w} {ImplementationTrace : Type x}
    {Observation : Type y}
    {trD : DslTrace → Prop} {trT : TamarinTrace → Prop}
    {trI : IoTrace → Prop} {trE : ImplementationTrace → Prop}
    {πD : DslTrace → Observation} {πT : TamarinTrace → Observation}
    {πI : IoTrace → Observation} {πE : ImplementationTrace → Observation}
    {property : Observation → Prop}
    (dslTamarin : ObservableEquivalent trD trT πD πT)
    (ioTamarin : ObservableRefines trI trT πI πT)
    (implementationIo : ObservableRefines trE trI πE πI)
    (holdsAtDsl : ObservationPropertyHolds trD πD property) :
    ObservationPropertyHolds trE πE property := by
  apply property_transfer
    (end_to_end_refinement dslTamarin ioTamarin implementationIo)
    holdsAtDsl

end SylphTR

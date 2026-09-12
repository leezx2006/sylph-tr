import Std
import SignatureCryptoTerms

/-!
Concrete encoding of finite observed event traces, not a proof that Python
or a Tamarin rule system produces those traces. Field vectors have already
been placed in the declared correspondence order. Preservation of arbitrary
named-field permutations, honest protocol behavior, compromises, and event
placement in rules are separate obligations. No encryption/signature equation
is being assumed to authenticate unrelated observations.
-/
set_option autoImplicit false
namespace SylphTRFormal.EventArgumentCorrespondence
open SignatureCryptoTerms

inductive ObservationKind where
  | running | commit | other
  deriving DecidableEq

structure Observation (α : Type) where
  kind : ObservationKind
  arguments : List α
  deriving DecidableEq

def encodeObservation (event : Observation Message) : Observation Target :=
  ⟨event.kind, event.arguments.map encode⟩

def encodeTrace (trace : List (Observation Message)) : List (Observation Target) :=
  trace.map encodeObservation

def noninjectiveAgreement {α : Type} (trace : List (Observation α)) : Prop :=
  ∀ i : Fin trace.length, trace[i].kind = .commit →
    ∃ j : Fin trace.length, j.val < i.val ∧ trace[j].kind = .running ∧
      trace[j].arguments = trace[i].arguments

def weakWitness {α : Type} (trace : List (Observation α)) : Prop :=
  ∀ i : Fin trace.length, trace[i].kind = .commit →
    ∃ j : Fin trace.length, j.val < i.val ∧ trace[j].kind = .running

instance {α : Type} [DecidableEq α] (trace : List (Observation α)) :
    Decidable (noninjectiveAgreement trace) := by unfold noninjectiveAgreement; infer_instance
instance {α : Type} (trace : List (Observation α)) :
    Decidable (weakWitness trace) := by unfold weakWitness; infer_instance

theorem encoded_arguments_equal_iff (left right : List Message) :
    left.map encode = right.map encode ↔ left = right := by
  constructor
  · intro same
    induction left generalizing right with
    | nil => cases right <;> simp_all
    | cons a rest ih =>
      cases right with
      | nil => simp at same
      | cons b tail =>
        have parts := List.cons.inj same
        have head := encode_injective parts.1
        have tailSame := ih tail parts.2
        cases head
        cases tailSame
        rfl
  · intro same; subst right; rfl

theorem encoded_agreement_iff (trace : List (Observation Message)) :
    noninjectiveAgreement (encodeTrace trace) ↔ noninjectiveAgreement trace := by
  simp [noninjectiveAgreement, encodeTrace, encodeObservation, encoded_arguments_equal_iff,
    Fin.forall_iff, Fin.exists_iff, Fin.getElem_fin]

theorem agreement_implies_weak_witness {α : Type} (trace : List (Observation α))
    (agreement : noninjectiveAgreement trace) : weakWitness trace := by
  intro i isCommit
  obtain ⟨j, earlier, running, _⟩ := agreement i isCommit
  exact ⟨j, earlier, running⟩

end SylphTRFormal.EventArgumentCorrespondence

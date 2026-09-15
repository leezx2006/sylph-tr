import EventArgumentCorrespondence
open SylphTRFormal.SignatureCryptoTerms SylphTRFormal.EventArgumentCorrespondence

example (a b : List Message) : a.map encode = b.map encode ↔ a = b :=
  encoded_arguments_equal_iff a b
example (trace : List (Observation Message)) :
    noninjectiveAgreement (encodeTrace trace) ↔ noninjectiveAgreement trace :=
  encoded_agreement_iff trace

def wrongDelivery : List (Observation Message) :=
  [⟨.running, [.atom 1, .atom 2]⟩, ⟨.commit, [.atom 1, .atom 3]⟩]

example : weakWitness wrongDelivery := by decide
example : ¬noninjectiveAgreement wrongDelivery := by decide

#print axioms SylphTRFormal.EventArgumentCorrespondence.encoded_arguments_equal_iff
#print axioms SylphTRFormal.EventArgumentCorrespondence.encoded_agreement_iff
#print axioms SylphTRFormal.EventArgumentCorrespondence.agreement_implies_weak_witness

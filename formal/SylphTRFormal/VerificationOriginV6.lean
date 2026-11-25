import SylphTRFormal.KeySecrecyV6

/-! A checked verification site links an actual network input, equality guard,
and registered public-key premise. Successful verification under a non-exposed
registered key implies an identical signed message was already visible in the
pre-state knowledge. This does not yet associate that signature with a Running
event, prove authentication, or identify the core with official Tamarin. -/
namespace SylphTRFormal.VerificationOriginV6
open CanonicalTraceV4 MessageTheoryV4 AdversaryV4 RegistryProvenanceV6 IntruderExposureV6

structure Site where
  signature : MessageTheoryV4.Term
  message : MessageTheoryV4.Term
  publicKey : MessageTheoryV4.Term
  deriving DecidableEq, Repr

/- Only pair projections are allowed. In particular this cannot extract a
message or a private key from an ordinary opaque signature. -/
def inputContainsB := pairInputContainsB

def publicPremise (registration : Registration) (site : Site) : Fact MessageTheoryV4.Term :=
  ⟨registration.publicSig, [.publicName registration.owner, site.publicKey]⟩

def checkB (registration : Registration) (rule : Rule MessageTheoryV4.Term) (site : Site) : Bool :=
  rule.inputs.any (inputContainsB site.signature) &&
  decide ((.verify site.signature site.message site.publicKey, .truth) ∈ rule.equalities) &&
  decide (publicPremise registration site ∈ rule.persistentPremises)

theorem checkB_sound (checked : checkB registration rule site = true) :
    (∃ input ∈ rule.inputs, inputContainsB site.signature input = true) ∧
    (.verify site.signature site.message site.publicKey, .truth) ∈ rule.equalities ∧
    publicPremise registration site ∈ rule.persistentPremises := by
  simpa only [checkB, Bool.and_eq_true, List.any_eq_true, decide_eq_true_eq,
    and_assoc] using checked

theorem input_projection (contained : inputContainsB wanted input = true)
    (derived : DY sourceAlgebra known (sourceAlgebra.instantiate valuation input)) :
    DY sourceAlgebra known (sourceAlgebra.instantiate valuation wanted) :=
  pair_input_projection contained derived

theorem successful_verification_shape
    (verified : EqualModulo (.verify signature message (.pk (.freshName name))) .truth) :
    normalize signature = .sign (normalize message) (.freshName name) := by
  simp only [EqualModulo, normalize] at verified
  cases shape : normalize signature <;> simp only [shape, reduceVerify] at verified
  all_goals try contradiction
  split at verified
  · rename_i same
    rw [same.1, same.2]
  · contradiction

theorem prior_signature_of_verified
    (secret : ¬ DY sourceAlgebra known (.freshName name))
    (derived : DY sourceAlgebra known signature)
    (verified : EqualModulo (.verify signature message (.pk (.freshName name))) .truth) :
    ∃ prior ∈ known, (normalize message, .freshName name) ∈ visibleSignatures prior := by
  have shape := successful_verification_shape verified
  apply deduction_signature_origin
    (fun value => ∃ prior ∈ known, (value, .freshName name) ∈ visibleSignatures prior)
    secret (fun term present value visible => ⟨term, present, visible⟩) derived
  simp [visibleSignatures, shape, signatures]

theorem public_key_has_private_companion
    (checked : RegistryProvenanceV6.checkB rules registration = true)
    (run : Run sourceAlgebra rules (initialState _) trace before)
    (present : (⟨registration.publicSig, [.publicName registration.owner, key]⟩ :
      Fact MessageTheoryV4.Term) ∈ before.persistent) :
    ∃ name ∈ before.usedNames, key = .pk (.freshName name) ∧
      privateFact registration (.freshName name) ∈ before.persistent := by
  obtain ⟨name, used, shape, privateMember, _⟩ :=
    checked_initial_origin checked run present (Or.inr rfl)
  rcases shape with privateShape | publicShape
  · have same := congrArg Fact.signature privateShape
    exact False.elim ((RegistryProvenanceV6.checkB_sound checked).1 same.symm)
  · have same : key = .pk (.freshName name) := by
      simpa [publicFact] using congrArg Fact.arguments publicShape
    exact ⟨name, used, same, privateMember⟩

/- All runtime premises below are the actual fire premises of the checked rule;
the finite site checker selects the network input, guard and public-key fact.
No signature origin or authentication conclusion is assumed. -/
theorem checked_verification_has_prior_signature
    (secrecy : KeySecrecyV6.checkB rules registration = true)
    (checked : checkB registration rule site = true)
    (run : Run sourceAlgebra rules (initialState _) trace before)
    (persistent : ∀ fact ∈ rule.persistentPremises,
      instFact sourceAlgebra valuation fact ∈ before.persistent)
    (guards : ∀ pair ∈ rule.equalities,
      sourceAlgebra.equal (sourceAlgebra.instantiate valuation pair.1)
        (sourceAlgebra.instantiate valuation pair.2))
    (inputs : ∀ input ∈ rule.inputs,
      DY sourceAlgebra before.knowledge (sourceAlgebra.instantiate valuation input)) :
    ∃ name ∈ before.usedNames,
      sourceAlgebra.instantiate valuation site.publicKey = .pk (.freshName name) ∧
      ∃ prior ∈ before.knowledge,
        (sourceAlgebra.instantiate valuation site.message, .freshName name) ∈ visibleSignatures prior := by
  obtain ⟨input, inputMember, contained⟩ := (checkB_sound checked).1
  have signatureDerived := input_projection contained (inputs input inputMember)
  have publicMember := persistent _ (checkB_sound checked).2.2
  have registrationChecked : RegistryProvenanceV6.checkB rules registration = true := by
    simp only [KeySecrecyV6.checkB, Bool.and_eq_true] at secrecy
    exact secrecy.1
  obtain ⟨name, used, key, companion⟩ := public_key_has_private_companion registrationChecked run
    (by simpa [publicPremise, instFact, mapFact, sourceAlgebra, substitute, normalize] using publicMember)
  have verified := guards _ (checkB_sound checked).2.1
  simp only [sourceAlgebra, EqualModulo, normalization_idempotent] at verified
  have normalized : EqualModulo
      (.verify (sourceAlgebra.instantiate valuation site.signature)
        (sourceAlgebra.instantiate valuation site.message) (.pk (.freshName name))) .truth := by
    simpa [sourceAlgebra, EqualModulo, substitute, normalize, ← key] using verified
  refine ⟨name, used, key, ?_⟩
  simpa [sourceAlgebra] using prior_signature_of_verified
    (KeySecrecyV6.registered_private_not_deducible secrecy run companion) signatureDerived normalized

/- The exporter uses this theorem on the independently parsed actual target
rule. The shared target substitution is decoded once; input, guard and key
premise therefore cannot be spliced from unrelated rule executions. -/
theorem target_verification_has_prior_signature
    (secrecy : KeySecrecyV6.checkB (candidate.map (mapRule decode)) registration = true)
    (checked : checkB registration (mapRule decode rule) site = true)
    (run : Run targetAlgebra candidate (initialState _) trace before)
    (persistent : ∀ fact ∈ rule.persistentPremises,
      instFact targetAlgebra valuation fact ∈ before.persistent)
    (guards : ∀ pair ∈ rule.equalities,
      targetAlgebra.equal (targetAlgebra.instantiate valuation pair.1)
        (targetAlgebra.instantiate valuation pair.2))
    (inputs : ∀ input ∈ rule.inputs,
      DY targetAlgebra before.knowledge (targetAlgebra.instantiate valuation input)) :
    ∃ name ∈ before.usedNames,
      sourceAlgebra.instantiate (fun n => decode (valuation n)) site.publicKey = .pk (.freshName name) ∧
      ∃ prior ∈ before.knowledge,
        (sourceAlgebra.instantiate (fun n => decode (valuation n)) site.message, .freshName name) ∈
          visibleSignatures (decode prior) := by
  have sourcePersistent : ∀ fact ∈ (mapRule decode rule).persistentPremises,
      instFact sourceAlgebra (fun n => decode (valuation n)) fact ∈ (mapState decode before).persistent := by
    intro fact present
    obtain ⟨original, member, rfl⟩ := List.mem_map.mp present
    rw [fact_instantiation_commutes decode_hom]
    exact List.mem_map.mpr ⟨_, persistent original member, rfl⟩
  have sourceGuards : ∀ pair ∈ (mapRule decode rule).equalities,
      sourceAlgebra.equal (sourceAlgebra.instantiate (fun n => decode (valuation n)) pair.1)
        (sourceAlgebra.instantiate (fun n => decode (valuation n)) pair.2) := by
    intro pair present
    obtain ⟨original, member, rfl⟩ := List.mem_map.mp present
    simp only [decode_hom.instantiate]
    exact (decode_hom.equal _ _).mpr (guards original member)
  have sourceInputs : ∀ input ∈ (mapRule decode rule).inputs,
      DY sourceAlgebra (mapState decode before).knowledge
        (sourceAlgebra.instantiate (fun n => decode (valuation n)) input) := by
    intro input present
    obtain ⟨original, member, rfl⟩ := List.mem_map.mp present
    rw [decode_hom.instantiate]
    exact map_deduction decode_hom (inputs original member)
  obtain ⟨name, used, key, prior, member, visible⟩ :=
    checked_verification_has_prior_signature secrecy checked (map_run decode_hom run)
      sourcePersistent sourceGuards sourceInputs
  obtain ⟨targetPrior, targetMember, rfl⟩ := List.mem_map.mp member
  exact ⟨name, used, key, targetPrior, targetMember, visible⟩

end SylphTRFormal.VerificationOriginV6

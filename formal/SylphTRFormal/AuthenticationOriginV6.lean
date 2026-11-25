import SylphTRFormal.VerificationOriginV6
import SylphTRFormal.PropertySemanticsV4

/-! Origin of successful challenge authentication in the explicit signing MSR
core. The checker inspects the entire output inventory and every Commit event.
The attacker remains active, registrations repeat, and finite runs are not
bounded by sessions or scheduling. Official Tamarin semantics is not assumed. -/
namespace SylphTRFormal.AuthenticationOriginV6
open CanonicalTraceV4 MessageTheoryV4 AdversaryV4 RegistryProvenanceV6 IntruderExposureV6
open PropertySemanticsV4

structure Config where
  sender : Nat
  recipient : Nat
  running : TamFactSig
  commit : TamFactSig
  deriving DecidableEq, Repr

def transcript (config : Config) (challenge : MessageTheoryV4.Term) : MessageTheoryV4.Term :=
  .pair (.publicName config.sender) (.pair (.publicName config.recipient) challenge)

def runningFact (config : Config) (challenge : MessageTheoryV4.Term) : Fact MessageTheoryV4.Term :=
  ⟨config.running, [.publicName config.sender, .publicName config.recipient,
    challenge, transcript config challenge]⟩

def commitFact (config : Config) (challenge message : MessageTheoryV4.Term) : Fact MessageTheoryV4.Term :=
  ⟨config.commit, [.publicName config.sender, .publicName config.recipient, challenge, message]⟩

def signedB (config : Config) (rule : Rule MessageTheoryV4.Term) (message : MessageTheoryV4.Term) : Bool :=
  rule.events.any (fun event => event.arguments.any (fun challenge =>
    decide (event = runningFact config challenge ∧ message = transcript config challenge)))

def outputB (config : Config) (rule : Rule MessageTheoryV4.Term) : MessageTheoryV4.Term → Bool
  | .pair left right => outputB config rule left && outputB config rule right
  | .sign message _ => signedB config rule message
  | .var binder .fresh => decide (binder ∈ rule.freshBinders) || KeySecrecyV6.reusedInputB rule (.var binder .fresh)
  | .var binder sort => KeySecrecyV6.reusedInputB rule (.var binder sort)
  | .first term => KeySecrecyV6.reusedInputB rule (.first term)
  | .second term => KeySecrecyV6.reusedInputB rule (.second term)
  | _ => true

def Past (event : Fact α) (trace : List (List (Fact α))) : Prop :=
  ∃ index, index < trace.length ∧ Occurs event index trace

def SignatureOrigin (config : Config) (trace : List (List (Fact MessageTheoryV4.Term)))
    (message : MessageTheoryV4.Term) : Prop :=
  ∃ challenge, message = transcript config challenge ∧ Past (runningFact config challenge) trace

theorem transcript_instantiate (config : Config) (valuation : Nat → MessageTheoryV4.Term) (challenge) :
    sourceAlgebra.instantiate valuation (transcript config challenge) =
      transcript config (sourceAlgebra.instantiate valuation challenge) := by
  simp [sourceAlgebra, transcript, substitute, normalize]

theorem running_instantiate (config : Config) (valuation : Nat → MessageTheoryV4.Term) (challenge) :
    instFact sourceAlgebra valuation (runningFact config challenge) =
      runningFact config (sourceAlgebra.instantiate valuation challenge) := by
  simp [runningFact, instFact, mapFact, transcript, sourceAlgebra, substitute, normalize]

theorem occurs_append_left (present : Occurs event index trace) : Occurs event index (trace ++ tail) := by
  induction trace generalizing index with
  | nil => simp [Occurs] at present
  | cons head rest ih =>
    cases index with
    | zero => exact present
    | succ index => exact ih present

theorem past_append (present : Past event trace) : Past event (trace ++ tail) := by
  obtain ⟨index, bound, member⟩ := present
  exact ⟨index, by simp only [List.length_append]; omega, occurs_append_left member⟩

theorem past_new (member : event ∈ events) : Past event (trace ++ [events]) := by
  refine ⟨trace.length, by simp, ?_⟩
  induction trace with
  | nil => exact member
  | cons head rest ih => exact ih

theorem origin_append (origin : SignatureOrigin config trace message) :
    SignatureOrigin config (trace ++ tail) message := by
  obtain ⟨challenge, same, past⟩ := origin
  exact ⟨challenge, same, past_append past⟩

theorem deduction_mono (subset : ∀ value ∈ small, value ∈ large)
    (derived : DY algebra small term) : DY algebra large term := by
  induction derived with
  | known member => exact .known (subset _ member)
  | publicName name => exact .publicName name
  | truth => exact .truth
  | pair _ _ left right => exact .pair left right
  | left _ ih => exact .left ih
  | right _ ih => exact .right ih
  | first _ ih => exact .first ih
  | second _ ih => exact .second ih
  | pk _ ih => exact .pk ih
  | sign _ _ message key => exact .sign message key
  | mac _ _ message key => exact .mac message key
  | verify _ _ _ signature message key => exact .verify signature message key
  | equation _ equal ih => exact .equation ih equal

theorem knowledge_step (step : Step algebra rules before events after)
    (present : term ∈ before.knowledge) : term ∈ after.knowledge := by
  cases step with
  | fire => exact List.mem_append_right _ present
  | attackerFresh => exact List.mem_cons_of_mem _ present

theorem knowledge_run (run : Run algebra rules before trace after)
    (present : term ∈ before.knowledge) : term ∈ after.knowledge := by
  induction run with
  | nil => exact present
  | cons step _ ih => exact ih (knowledge_step step present)

theorem signedB_sound (checked : signedB config rule message = true) :
    ∃ challenge, message = transcript config challenge ∧ runningFact config challenge ∈ rule.events := by
  simp only [signedB, List.any_eq_true, decide_eq_true_eq] at checked
  obtain ⟨event, present, challenge, _, same, shape⟩ := checked
  exact ⟨challenge, shape, same ▸ present⟩

theorem output_origin (checked : outputB config rule term = true)
    (assignment : AssignsFresh valuation MessageTheoryV4.Term.freshName rule.freshBinders names)
    (inputs : ∀ input ∈ rule.inputs, DY sourceAlgebra known (sourceAlgebra.instantiate valuation input))
    (secret : ¬ DY sourceAlgebra known (.freshName key))
    (old : ∀ prior ∈ known, ∀ message,
      (message, .freshName key) ∈ visibleSignatures prior → SignatureOrigin config trace message) :
    ∀ message, (message, .freshName key) ∈ visibleSignatures (sourceAlgebra.instantiate valuation term) →
      SignatureOrigin config (trace ++ [rule.events.map (instFact sourceAlgebra valuation)]) message := by
  have reused : ∀ term, KeySecrecyV6.reusedInputB rule term = true → ∀ message,
      (message, .freshName key) ∈ visibleSignatures (sourceAlgebra.instantiate valuation term) →
      SignatureOrigin config (trace ++ [rule.events.map (instFact sourceAlgebra valuation)]) message := by
    intro term reuse message visible
    obtain ⟨input, member, contained⟩ := List.any_eq_true.mp reuse
    exact origin_append (deduction_signature_origin (SignatureOrigin config trace) secret old
      (pair_input_projection contained (inputs input member)) message visible)
  induction term with
  | var binder sort =>
    cases sort with
    | fresh =>
      simp only [outputB, Bool.or_eq_true, decide_eq_true_eq] at checked
      rcases checked with fresh | input
      · obtain ⟨name, _, value⟩ := assigned_name assignment fresh
        simp [sourceAlgebra, substitute, value, visibleSignatures, normalize, signatures]
      · exact reused _ input
    | msg | pub | nat | time => exact reused _ checked
  | publicName => simp [sourceAlgebra, substitute, visibleSignatures, normalize, signatures]
  | freshName => simp [sourceAlgebra, substitute, visibleSignatures, normalize, signatures]
  | truth => simp [sourceAlgebra, substitute, visibleSignatures, normalize, signatures]
  | pair left right first second =>
    simp only [outputB, Bool.and_eq_true] at checked
    intro message visible
    rcases List.mem_append.mp visible with leftMember | rightMember
    · exact first checked.1 message leftMember
    · exact second checked.2 message rightMember
  | first => exact reused _ checked
  | second => exact reused _ checked
  | pk => simp [sourceAlgebra, substitute, visibleSignatures, normalize, signatures]
  | mac => simp [sourceAlgebra, substitute, visibleSignatures, normalize, signatures]
  | verify signature message keyTerm _ _ _ =>
    have empty : visibleSignatures (sourceAlgebra.instantiate valuation (.verify signature message keyTerm)) = [] := by
      simpa only [sourceAlgebra, substitute, visibleSignatures, normalization_idempotent] using
        verify_signatures_empty (substitute valuation signature) (substitute valuation message) (substitute valuation keyTerm)
    simp [empty]
  | sign signed keyTerm _ _ =>
    obtain ⟨challenge, shape, running⟩ := signedB_sound checked
    intro message visible
    have same : message = sourceAlgebra.instantiate valuation signed := by
      simpa only [sourceAlgebra, normalization_idempotent] using congrArg Prod.fst (List.mem_singleton.mp visible)
    refine ⟨sourceAlgebra.instantiate valuation challenge, ?_, ?_⟩
    · rw [same, shape, transcript_instantiate]
    · apply past_new
      rw [← running_instantiate]
      exact List.mem_map.mpr ⟨_, running, rfl⟩

def KnownOrigin (config : Config) (state : State MessageTheoryV4.Term)
    (trace : List (List (Fact MessageTheoryV4.Term))) (key : Nat) : Prop :=
  ∀ prior ∈ state.knowledge, ∀ message,
    (message, .freshName key) ∈ visibleSignatures prior → SignatureOrigin config trace message

theorem step_origins
    (outputs : ∀ rule ∈ rules, ∀ term ∈ rule.outputs, outputB config rule term = true)
    (step : Step sourceAlgebra rules before events after)
    (secret : ¬ DY sourceAlgebra before.knowledge (.freshName key))
    (old : KnownOrigin config before trace key) : KnownOrigin config after (trace ++ [events]) key := by
  cases step with
  | fire rule valuation before remainder names member linear persistent guards inputs ground assignment distinct unused =>
    intro prior present message visible
    rcases List.mem_append.mp present with added | earlier
    · obtain ⟨template, selected, rfl⟩ := List.mem_map.mp added
      exact output_origin (outputs rule member template selected) assignment inputs secret old message visible
    · exact origin_append (old prior earlier message visible)
  | attackerFresh =>
    intro prior present message visible
    rcases List.mem_cons.mp present with rfl | earlier
    · simp [sourceAlgebra, visibleSignatures, normalize, signatures] at visible
    · exact origin_append (old prior earlier message visible)

theorem run_origins
    (outputs : ∀ rule ∈ rules, ∀ term ∈ rule.outputs, outputB config rule term = true)
    (run : Run sourceAlgebra rules before trace after)
    (secret : ¬ DY sourceAlgebra after.knowledge (.freshName key))
    (old : KnownOrigin config before history key) : KnownOrigin config after (history ++ trace) key := by
  induction run generalizing history with
  | nil => simpa using old
  | cons step remaining ih =>
    rename_i state events middle tail final
    have secretBefore : ¬ DY sourceAlgebra state.knowledge (.freshName key) := by
      intro derived
      exact secret (deduction_mono (fun term member => knowledge_run remaining (knowledge_step step member)) derived)
    simpa [List.append_assoc] using ih secret (step_origins outputs step secretBefore old)

theorem initial_origins
    (outputs : ∀ rule ∈ rules, ∀ term ∈ rule.outputs, outputB config rule term = true)
    (run : Run sourceAlgebra rules (initialState _) trace after)
    (secret : ¬ DY sourceAlgebra after.knowledge (.freshName key)) : KnownOrigin config after trace key := by
  simpa using run_origins outputs run secret (history := []) (by simp [KnownOrigin, initialState])

def guardB (config : Config) (registration : Registration) (rule : Rule MessageTheoryV4.Term)
    (event : Fact MessageTheoryV4.Term) : MessageTheoryV4.Term × MessageTheoryV4.Term → Bool
  | (.verify signature message key, .truth) =>
    event.arguments.any (fun challenge => event.arguments.any (fun received =>
      decide (event = commitFact config challenge received ∧ message = transcript config challenge ∧
        (message, received) ∈ rule.equalities) &&
      VerificationOriginV6.checkB registration rule ⟨signature, message, key⟩))
  | _ => false

def commitB (config : Config) (registration : Registration) (rule : Rule MessageTheoryV4.Term)
    (event : Fact MessageTheoryV4.Term) : Bool :=
  if event.signature = config.commit then rule.equalities.any (guardB config registration rule event) else true

def checkB (config : Config) (registration : Registration) (rules : List (Rule MessageTheoryV4.Term)) : Bool :=
  rules.all (fun rule => rule.outputs.all (outputB config rule) &&
    rule.events.all (commitB config registration rule))

theorem commitB_sound (checked : commitB config registration rule event = true)
    (header : event.signature = config.commit) :
    ∃ challenge received site,
      event = commitFact config challenge received ∧ site.message = transcript config challenge ∧
      (site.message, received) ∈ rule.equalities ∧ VerificationOriginV6.checkB registration rule site = true := by
  simp only [commitB, header, if_true, List.any_eq_true] at checked
  obtain ⟨guard, _, checked⟩ := checked
  unfold guardB at checked
  split at checked
  · rename_i signature message key shape
    simp only [List.any_eq_true, Bool.and_eq_true, decide_eq_true_eq] at checked
    obtain ⟨challenge, _, received, _, ⟨same, messageShape, comparison⟩, siteChecked⟩ := checked
    exact ⟨challenge, received, ⟨signature, message, key⟩, same, messageShape, comparison, siteChecked⟩
  · contradiction

theorem checkB_sound (checked : checkB config registration rules = true) :
    (∀ rule ∈ rules, ∀ term ∈ rule.outputs, outputB config rule term = true) ∧
    (∀ rule ∈ rules, ∀ event ∈ rule.events, commitB config registration rule event = true) := by
  simp only [checkB, List.all_eq_true, Bool.and_eq_true] at checked
  exact ⟨fun rule member => (checked rule member).1, fun rule member => (checked rule member).2⟩

theorem commit_has_prior_running
    (checked : checkB config registration rules = true)
    (secrecy : KeySecrecyV6.checkB rules registration = true)
    (run : Run sourceAlgebra rules (initialState _) trace before)
    (member : rule ∈ rules) (eventMember : event ∈ rule.events)
    (header : event.signature = config.commit)
    (persistent : ∀ fact ∈ rule.persistentPremises, instFact sourceAlgebra valuation fact ∈ before.persistent)
    (guards : ∀ pair ∈ rule.equalities,
      sourceAlgebra.equal (sourceAlgebra.instantiate valuation pair.1) (sourceAlgebra.instantiate valuation pair.2))
    (inputs : ∀ input ∈ rule.inputs, DY sourceAlgebra before.knowledge (sourceAlgebra.instantiate valuation input)) :
    Past ⟨config.running, (instFact sourceAlgebra valuation event).arguments⟩ trace := by
  obtain ⟨challenge, received, site, eventShape, messageShape, comparison, siteChecked⟩ :=
    commitB_sound ((checkB_sound checked).2 rule member event eventMember) header
  obtain ⟨name, _, keyShape, prior, known, signature⟩ :=
    VerificationOriginV6.checked_verification_has_prior_signature secrecy siteChecked run persistent guards inputs
  have publicMember := persistent _ (VerificationOriginV6.checkB_sound siteChecked).2.2
  have registryChecked : RegistryProvenanceV6.checkB rules registration = true := by
    simp only [KeySecrecyV6.checkB, Bool.and_eq_true] at secrecy
    exact secrecy.1
  obtain ⟨registered, _, registeredShape, privateMember⟩ :=
    VerificationOriginV6.public_key_has_private_companion registryChecked run
      (by simpa [VerificationOriginV6.publicPremise, instFact, mapFact, sourceAlgebra, substitute, normalize] using publicMember)
  have sameName : registered = name := by
    change sourceAlgebra.instantiate valuation site.publicKey = .pk (.freshName registered) at registeredShape
    rw [keyShape] at registeredShape
    simpa using registeredShape.symm
  subst registered
  have secret := KeySecrecyV6.registered_private_not_deducible secrecy run privateMember
  obtain ⟨oldChallenge, shape, past⟩ := initial_origins (checkB_sound checked).1 run secret prior known _ signature
  have challengeSame : oldChallenge = sourceAlgebra.instantiate valuation challenge := by
    rw [messageShape, transcript_instantiate] at shape
    simpa [transcript] using shape.symm
  subst oldChallenge
  have compared : sourceAlgebra.instantiate valuation received =
      transcript config (sourceAlgebra.instantiate valuation challenge) := by
    have equal := guards _ comparison
    simp only [sourceAlgebra, EqualModulo, normalization_idempotent] at equal
    change sourceAlgebra.instantiate valuation site.message = sourceAlgebra.instantiate valuation received at equal
    rw [messageShape, transcript_instantiate] at equal
    exact equal.symm
  have compared' : normalize (substitute valuation received) =
      transcript config (normalize (substitute valuation challenge)) := compared
  simpa only [eventShape, commitFact, instFact, mapFact, List.map_cons, List.map_nil,
    sourceAlgebra, substitute, normalize, runningFact, compared'] using past

theorem run_append (first : Run algebra rules before historyPrefix middle)
    (second : Run algebra rules middle suffix after) : Run algebra rules before (historyPrefix ++ suffix) after := by
  induction first with
  | nil => exact second
  | cons step _ ih => exact .cons step (ih second)

theorem run_at {α : Type} {algebra : Algebra α}
    {rules : List (Rule α)} {initial final : State α} {trace : List (List (Fact α))}
    {event : Fact α} {index : Nat}
    (run : Run algebra rules initial trace final) (present : Occurs event index trace) :
    ∃ historyPrefix before events after suffix,
      trace = historyPrefix ++ events :: suffix ∧ historyPrefix.length = index ∧
      Run algebra rules initial historyPrefix before ∧ Step algebra rules before events after ∧ event ∈ events := by
  induction run generalizing index with
  | nil => simp [Occurs] at present
  | cons step remaining ih =>
    cases index with
    | zero => exact ⟨[], _, _, _, _, rfl, rfl, .nil _, step, present⟩
    | succ index =>
      obtain ⟨historyPrefix, before, events, after, suffix, same, length, prefixRun, selected, member⟩ := ih present
      exact ⟨_ :: historyPrefix, before, events, after, suffix, by simp [same], by simp [length],
        .cons step prefixRun, selected, member⟩

theorem checked_authentication
    (checked : checkB config registration rules = true)
    (secrecy : KeySecrecyV6.checkB rules registration = true)
    (run : Run sourceAlgebra rules (initialState _) trace after) :
    Authentication false config.commit config.running trace := by
  intro index arguments present
  obtain ⟨historyPrefix, before, events, middle, suffix, shape, length, prefixRun, step, occurs⟩ := run_at run present
  cases step with
  | fire rule valuation before remainder names member linear persistent guards inputs ground assignment distinct unused =>
    obtain ⟨event, selected, same⟩ := List.mem_map.mp occurs
    have header : event.signature = config.commit := congrArg Fact.signature same
    obtain ⟨witness, bound, occurrence⟩ :=
      commit_has_prior_running checked secrecy prefixRun member selected header persistent guards inputs
    refine ⟨witness, Or.inl (by omega), ?_⟩
    have argumentsSame : (instFact sourceAlgebra valuation event).arguments = arguments := congrArg Fact.arguments same
    rw [argumentsSame] at occurrence
    rw [shape]
    exact occurs_append_left occurrence
  | attackerFresh => simp at occurs

theorem checked_target_authentication
    (checked : checkB config registration (candidate.map (mapRule decode)) = true)
    (secrecy : KeySecrecyV6.checkB (candidate.map (mapRule decode)) registration = true)
    (run : Run targetAlgebra candidate (initialState _) trace after) :
    Authentication false config.commit config.running trace := by
  have source := checked_authentication checked secrecy (map_run decode_hom run)
  have target := (authentication_corresponds (mapTrace decode trace)).mpr source
  simpa using target

end SylphTRFormal.AuthenticationOriginV6

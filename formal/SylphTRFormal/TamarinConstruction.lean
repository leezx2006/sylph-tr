namespace SylphTRFormal

/-!
  A direct partial-Tamarin construction calculus.

  The calculus deliberately models only the committed fragment of a theory.
  Draft rules may be edited or discarded by the implementation, but a rule
  enters `PartialTheory.committedFacts` only when it is sealed. This commit
  discipline makes the error certificates below stable under completion.
-/

abbrev BinderId := Nat
abbrev RuleId := Nat
abbrev FunctionId := Nat
abbrev FactId := Nat
abbrev ObligationId := Nat

inductive TamSort where
  | msg
  | fresh
  | pub
  | nat
  | time
  deriving DecidableEq, Repr

inductive TamTerm where
  | var (binder : BinderId) (sort : TamSort)
  | publicConst (name : Nat)
  | pair (left right : TamTerm)
  | app1 (function : FunctionId) (argument : TamTerm)
  | app2 (function : FunctionId) (left right : TamTerm)
  deriving DecidableEq, Repr

def TamTerm.variables : TamTerm → List BinderId
  | .var binder _ => [binder]
  | .publicConst _ => []
  | .pair left right => left.variables ++ right.variables
  | .app1 _ argument => argument.variables
  | .app2 _ left right => left.variables ++ right.variables

def TamTerm.sortedVariables : TamTerm → List (BinderId × TamSort)
  | .var binder sort => [(binder, sort)]
  | .publicConst _ => []
  | .pair left right => left.sortedVariables ++ right.sortedVariables
  | .app1 _ argument => argument.sortedVariables
  | .app2 _ left right => left.sortedVariables ++ right.sortedVariables

inductive FactKind where
  | ordinary
  | fresh
  | input
  | output
  deriving DecidableEq, Repr

structure TamFactSig where
  name : FactId
  arity : Nat
  persistent : Bool
  kind : FactKind := .ordinary
  deriving DecidableEq, Repr

structure TamFact where
  signature : TamFactSig
  arguments : List TamTerm
  deriving DecidableEq, Repr

inductive RulePosition where
  | premise
  | action
  | conclusion
  deriving DecidableEq, Repr

structure FactOccurrence where
  rule : RuleId
  position : RulePosition
  fact : TamFact
  deriving DecidableEq, Repr

def FactOccurrence.variables (occurrence : FactOccurrence) : List BinderId :=
  occurrence.fact.arguments.flatMap TamTerm.variables

def FactOccurrence.sortedVariables
    (occurrence : FactOccurrence) : List (BinderId × TamSort) :=
  occurrence.fact.arguments.flatMap TamTerm.sortedVariables

def legalPositionB : FactKind → RulePosition → Bool
  | .ordinary, _ => true
  | .fresh, .premise => true
  | .input, .premise => true
  | .output, .conclusion => true
  | _, _ => false

def LegalPosition (kind : FactKind) (position : RulePosition) : Prop :=
  legalPositionB kind position = true

instance (kind : FactKind) (position : RulePosition) :
    Decidable (LegalPosition kind position) := by
  unfold LegalPosition
  exact inferInstance

def specialFactShapeB (occurrence : FactOccurrence) : Bool :=
  match occurrence.fact.signature.kind with
  | .ordinary => true
  | .fresh =>
      decide (occurrence.fact.signature.arity = 1 ∧
        occurrence.fact.signature.persistent = false) &&
      match occurrence.fact.arguments with
      | [.var _ .fresh] => true
      | _ => false
  | .input | .output =>
      decide (occurrence.fact.signature.arity = 1 ∧
        occurrence.fact.signature.persistent = false)

def SpecialFactShape (occurrence : FactOccurrence) : Prop :=
  specialFactShapeB occurrence = true

instance (occurrence : FactOccurrence) : Decidable (SpecialFactShape occurrence) := by
  unfold SpecialFactShape
  infer_instance

structure Theory where
  facts : List FactOccurrence
  binders : List (RuleId × BinderId)
  deriving DecidableEq, Repr

def hasFreshOriginB
    (theory : Theory) (rule : RuleId) (binder : BinderId) : Bool :=
  theory.facts.any fun origin =>
    decide (origin.rule = rule ∧
      origin.position = .premise ∧
      origin.fact.signature.kind = .fresh ∧
      (binder, .fresh) ∈ origin.sortedVariables)

def HasFreshOrigin
    (theory : Theory) (rule : RuleId) (binder : BinderId) : Prop :=
  hasFreshOriginB theory rule binder = true

instance (theory : Theory) (rule : RuleId) (binder : BinderId) :
    Decidable (HasFreshOrigin theory rule binder) := by
  unfold HasFreshOrigin
  infer_instance

def premiseProvidesBinderB
    (theory : Theory) (rule : RuleId) (binder : BinderId) : Bool :=
  theory.facts.any fun premise =>
    decide (premise.rule = rule ∧
      premise.position = .premise ∧
      binder ∈ premise.variables)

def PremiseProvidesBinder
    (theory : Theory) (rule : RuleId) (binder : BinderId) : Prop :=
  premiseProvidesBinderB theory rule binder = true

instance (theory : Theory) (rule : RuleId) (binder : BinderId) :
    Decidable (PremiseProvidesBinder theory rule binder) := by
  unfold PremiseProvidesBinder
  infer_instance

structure PartialTheory where
  committedFacts : List FactOccurrence
  binders : List (RuleId × BinderId)
  sealedRules : List RuleId
  holes : Nat
  openObligations : List ObligationId
  deriving DecidableEq, Repr

def PartialTheory.materialize (state : PartialTheory) : Theory :=
  { facts := state.committedFacts, binders := state.binders }

def UniformArity (theory : Theory) : Prop :=
  ∀ ⦃left right : FactOccurrence⦄,
    left ∈ theory.facts →
    right ∈ theory.facts →
    left.fact.signature.name = right.fact.signature.name →
    left.fact.signature.arity = right.fact.signature.arity

def UniformPersistence (theory : Theory) : Prop :=
  ∀ ⦃left right : FactOccurrence⦄,
    left ∈ theory.facts →
    right ∈ theory.facts →
    left.fact.signature.name = right.fact.signature.name →
    left.fact.signature.persistent = right.fact.signature.persistent

def AllArgumentAritiesMatch (theory : Theory) : Prop :=
  ∀ ⦃occurrence : FactOccurrence⦄,
    occurrence ∈ theory.facts →
    occurrence.fact.arguments.length = occurrence.fact.signature.arity

def AllPositionsLegal (theory : Theory) : Prop :=
  ∀ ⦃occurrence : FactOccurrence⦄,
    occurrence ∈ theory.facts →
    LegalPosition occurrence.fact.signature.kind occurrence.position

def AllSpecialFactShapesLegal (theory : Theory) : Prop :=
  ∀ ⦃occurrence : FactOccurrence⦄,
    occurrence ∈ theory.facts →
    SpecialFactShape occurrence

def AllVariablesBound (theory : Theory) : Prop :=
  ∀ ⦃occurrence : FactOccurrence⦄,
    occurrence ∈ theory.facts →
    ∀ ⦃binder : BinderId⦄,
      binder ∈ occurrence.variables →
      (occurrence.rule, binder) ∈ theory.binders

def AllActionShapesLegal (theory : Theory) : Prop :=
  ∀ ⦃occurrence : FactOccurrence⦄,
    occurrence ∈ theory.facts →
    occurrence.position = .action →
    occurrence.fact.signature.kind = .ordinary ∧
      occurrence.fact.signature.persistent = false

def FreshVariablesHaveOrigin (theory : Theory) : Prop :=
  ∀ ⦃occurrence : FactOccurrence⦄,
    occurrence ∈ theory.facts →
    ∀ ⦃binder : BinderId⦄,
      (binder, .fresh) ∈ occurrence.sortedVariables →
      HasFreshOrigin theory occurrence.rule binder

def OutputVariablesConstructible (theory : Theory) : Prop :=
  ∀ ⦃occurrence : FactOccurrence⦄,
    occurrence ∈ theory.facts →
    occurrence.position = .action ∨ occurrence.position = .conclusion →
    ∀ ⦃binder : BinderId⦄,
      binder ∈ occurrence.variables →
      PremiseProvidesBinder theory occurrence.rule binder

def hasLinearProducerB
    (theory : Theory) (consumer : FactOccurrence) : Bool :=
  theory.facts.any fun producer =>
    decide (producer.position = .conclusion ∧
      producer.fact.signature.kind = .ordinary ∧
      producer.fact.signature.persistent = false ∧
      producer.fact.signature.name = consumer.fact.signature.name)

def HasLinearProducer
    (theory : Theory) (consumer : FactOccurrence) : Prop :=
  hasLinearProducerB theory consumer = true

instance (theory : Theory) (consumer : FactOccurrence) :
    Decidable (HasLinearProducer theory consumer) := by
  unfold HasLinearProducer
  infer_instance

def LinearPremisesProduced (theory : Theory) : Prop :=
  ∀ ⦃consumer : FactOccurrence⦄,
    consumer ∈ theory.facts →
    consumer.position = .premise →
    consumer.fact.signature.kind = .ordinary →
    consumer.fact.signature.persistent = false →
    HasLinearProducer theory consumer

def linearPremisesProducedB (theory : Theory) : Bool :=
  theory.facts.all fun consumer =>
    decide ((consumer.position = .premise ∧
      consumer.fact.signature.kind = .ordinary ∧
      consumer.fact.signature.persistent = false) →
      HasLinearProducer theory consumer)

theorem linearPremisesProducedB_sound
    (checked : linearPremisesProducedB theory = true) :
    LinearPremisesProduced theory := by
  intro consumer member premise ordinary linear
  have consumerChecked :=
    (List.all_eq_true.mp checked) consumer member
  exact (of_decide_eq_true consumerChecked) ⟨premise, ordinary, linear⟩

theorem linearPremisesProducedB_complete
    (produced : LinearPremisesProduced theory) :
    linearPremisesProducedB theory = true := by
  apply List.all_eq_true.mpr
  intro consumer member
  exact decide_eq_true (fun condition =>
    produced member condition.1 condition.2.1 condition.2.2)

theorem linearPremisesProducedB_iff :
    linearPremisesProducedB theory = true ↔
      LinearPremisesProduced theory :=
  ⟨linearPremisesProducedB_sound, linearPremisesProducedB_complete⟩

structure StaticGood (theory : Theory) : Prop where
  uniformArity : UniformArity theory
  uniformPersistence : UniformPersistence theory
  argumentAritiesMatch : AllArgumentAritiesMatch theory
  positionsLegal : AllPositionsLegal theory
  variablesBound : AllVariablesBound theory
  actionShapesLegal : AllActionShapesLegal theory
  freshVariablesHaveOrigin : FreshVariablesHaveOrigin theory
  outputVariablesConstructible : OutputVariablesConstructible theory
  specialFactShapesLegal : AllSpecialFactShapesLegal theory

/-!
  Executable counterparts of the six static well-formedness conditions.
  Every quantifier ranges over a finite list stored in the theory, so the
  checker can be extracted and called by the generator.
-/
def uniformArityB (theory : Theory) : Bool :=
  theory.facts.all fun left =>
    theory.facts.all fun right =>
      decide (left.fact.signature.name = right.fact.signature.name →
        left.fact.signature.arity = right.fact.signature.arity)

def uniformPersistenceB (theory : Theory) : Bool :=
  theory.facts.all fun left =>
    theory.facts.all fun right =>
      decide (left.fact.signature.name = right.fact.signature.name →
        left.fact.signature.persistent = right.fact.signature.persistent)

def argumentAritiesMatchB (theory : Theory) : Bool :=
  theory.facts.all fun occurrence =>
    decide (occurrence.fact.arguments.length = occurrence.fact.signature.arity)

def positionsLegalB (theory : Theory) : Bool :=
  theory.facts.all fun occurrence =>
    legalPositionB occurrence.fact.signature.kind occurrence.position

def specialFactShapesLegalB (theory : Theory) : Bool :=
  theory.facts.all specialFactShapeB

def variablesBoundB (theory : Theory) : Bool :=
  theory.facts.all fun occurrence =>
    occurrence.variables.all fun binder =>
      decide ((occurrence.rule, binder) ∈ theory.binders)

def actionShapesLegalB (theory : Theory) : Bool :=
  theory.facts.all fun occurrence =>
    decide (occurrence.position = .action →
      occurrence.fact.signature.kind = .ordinary ∧
      occurrence.fact.signature.persistent = false)

def freshVariablesHaveOriginB (theory : Theory) : Bool :=
  theory.facts.all fun occurrence =>
    occurrence.sortedVariables.all fun binding =>
      decide (binding.2 = .fresh →
        HasFreshOrigin theory occurrence.rule binding.1)

def outputVariablesConstructibleB (theory : Theory) : Bool :=
  theory.facts.all fun occurrence =>
    occurrence.variables.all fun binder =>
      decide ((occurrence.position = .action ∨
        occurrence.position = .conclusion) →
        PremiseProvidesBinder theory occurrence.rule binder)

def staticGoodB (theory : Theory) : Bool :=
  uniformArityB theory &&
  uniformPersistenceB theory &&
  argumentAritiesMatchB theory &&
  positionsLegalB theory &&
  variablesBoundB theory &&
  actionShapesLegalB theory &&
  freshVariablesHaveOriginB theory &&
  outputVariablesConstructibleB theory &&
  specialFactShapesLegalB theory

theorem uniformArityB_sound
    (checked : uniformArityB theory = true) :
    UniformArity theory := by
  intro left right leftMember rightMember sameName
  have leftChecked := (List.all_eq_true.mp checked) left leftMember
  have pairChecked := (List.all_eq_true.mp leftChecked) right rightMember
  exact (of_decide_eq_true pairChecked) sameName

theorem uniformPersistenceB_sound
    (checked : uniformPersistenceB theory = true) :
    UniformPersistence theory := by
  intro left right leftMember rightMember sameName
  have leftChecked := (List.all_eq_true.mp checked) left leftMember
  have pairChecked := (List.all_eq_true.mp leftChecked) right rightMember
  exact (of_decide_eq_true pairChecked) sameName

theorem argumentAritiesMatchB_sound
    (checked : argumentAritiesMatchB theory = true) :
    AllArgumentAritiesMatch theory := by
  intro occurrence member
  exact of_decide_eq_true ((List.all_eq_true.mp checked) occurrence member)

theorem positionsLegalB_sound
    (checked : positionsLegalB theory = true) :
    AllPositionsLegal theory := by
  intro occurrence member
  exact (List.all_eq_true.mp checked) occurrence member

theorem specialFactShapesLegalB_sound
    (checked : specialFactShapesLegalB theory = true) :
    AllSpecialFactShapesLegal theory := by
  intro occurrence member
  exact (List.all_eq_true.mp checked) occurrence member

theorem variablesBoundB_sound
    (checked : variablesBoundB theory = true) :
    AllVariablesBound theory := by
  intro occurrence member binder occurs
  have occurrenceChecked := (List.all_eq_true.mp checked) occurrence member
  exact of_decide_eq_true
    ((List.all_eq_true.mp occurrenceChecked) binder occurs)

theorem actionShapesLegalB_sound
    (checked : actionShapesLegalB theory = true) :
    AllActionShapesLegal theory := by
  intro occurrence member actionPosition
  have occurrenceChecked := (List.all_eq_true.mp checked) occurrence member
  exact (of_decide_eq_true occurrenceChecked) actionPosition

theorem freshVariablesHaveOriginB_sound
    (checked : freshVariablesHaveOriginB theory = true) :
    FreshVariablesHaveOrigin theory := by
  intro occurrence member binder occurs
  have occurrenceChecked := (List.all_eq_true.mp checked) occurrence member
  have bindingChecked :=
    (List.all_eq_true.mp occurrenceChecked) (binder, .fresh) occurs
  exact (of_decide_eq_true bindingChecked) rfl

theorem outputVariablesConstructibleB_sound
    (checked : outputVariablesConstructibleB theory = true) :
    OutputVariablesConstructible theory := by
  intro occurrence member outputPosition binder occurs
  have occurrenceChecked := (List.all_eq_true.mp checked) occurrence member
  have binderChecked :=
    (List.all_eq_true.mp occurrenceChecked) binder occurs
  exact (of_decide_eq_true binderChecked) outputPosition

theorem uniformArityB_complete
    (good : UniformArity theory) :
    uniformArityB theory = true := by
  apply List.all_eq_true.mpr
  intro left leftMember
  apply List.all_eq_true.mpr
  intro right rightMember
  exact decide_eq_true (fun sameName =>
    good leftMember rightMember sameName)

theorem uniformPersistenceB_complete
    (good : UniformPersistence theory) :
    uniformPersistenceB theory = true := by
  apply List.all_eq_true.mpr
  intro left leftMember
  apply List.all_eq_true.mpr
  intro right rightMember
  exact decide_eq_true (fun sameName =>
    good leftMember rightMember sameName)

theorem argumentAritiesMatchB_complete
    (good : AllArgumentAritiesMatch theory) :
    argumentAritiesMatchB theory = true := by
  apply List.all_eq_true.mpr
  intro occurrence member
  exact decide_eq_true (good member)

theorem positionsLegalB_complete
    (good : AllPositionsLegal theory) :
    positionsLegalB theory = true := by
  apply List.all_eq_true.mpr
  intro occurrence member
  exact good member

theorem specialFactShapesLegalB_complete
    (good : AllSpecialFactShapesLegal theory) :
    specialFactShapesLegalB theory = true := by
  apply List.all_eq_true.mpr
  intro occurrence member
  exact good member

theorem variablesBoundB_complete
    (good : AllVariablesBound theory) :
    variablesBoundB theory = true := by
  apply List.all_eq_true.mpr
  intro occurrence member
  apply List.all_eq_true.mpr
  intro binder occurs
  exact decide_eq_true (good member occurs)

theorem actionShapesLegalB_complete
    (good : AllActionShapesLegal theory) :
    actionShapesLegalB theory = true := by
  apply List.all_eq_true.mpr
  intro occurrence member
  exact decide_eq_true (good member)

theorem freshVariablesHaveOriginB_complete
    (good : FreshVariablesHaveOrigin theory) :
    freshVariablesHaveOriginB theory = true := by
  apply List.all_eq_true.mpr
  intro occurrence member
  apply List.all_eq_true.mpr
  intro binding occurs
  exact decide_eq_true (fun isFresh => by
    rcases binding with ⟨binder, sort⟩
    change sort = .fresh at isFresh
    subst sort
    exact good member occurs)

theorem outputVariablesConstructibleB_complete
    (good : OutputVariablesConstructible theory) :
    outputVariablesConstructibleB theory = true := by
  apply List.all_eq_true.mpr
  intro occurrence member
  apply List.all_eq_true.mpr
  intro binder occurs
  exact decide_eq_true (fun outputPosition =>
    good member outputPosition occurs)

theorem staticGoodB_sound
    (checked : staticGoodB theory = true) :
    StaticGood theory := by
  simp only [staticGoodB, Bool.and_eq_true] at checked
  rcases checked with ⟨⟨⟨⟨⟨⟨⟨⟨arity, persistence⟩, arguments⟩, positions⟩,
    variables⟩, actions⟩, freshOrigins⟩, constructible⟩, specialShapes⟩
  exact {
    uniformArity := uniformArityB_sound arity
    uniformPersistence := uniformPersistenceB_sound persistence
    argumentAritiesMatch := argumentAritiesMatchB_sound arguments
    positionsLegal := positionsLegalB_sound positions
    variablesBound := variablesBoundB_sound variables
    actionShapesLegal := actionShapesLegalB_sound actions
    freshVariablesHaveOrigin := freshVariablesHaveOriginB_sound freshOrigins
    outputVariablesConstructible :=
      outputVariablesConstructibleB_sound constructible
    specialFactShapesLegal := specialFactShapesLegalB_sound specialShapes
  }

theorem staticGoodB_complete
    (good : StaticGood theory) :
    staticGoodB theory = true := by
  simp only [staticGoodB, Bool.and_eq_true]
  exact ⟨⟨⟨⟨⟨⟨⟨⟨
    uniformArityB_complete good.uniformArity,
    uniformPersistenceB_complete good.uniformPersistence⟩,
    argumentAritiesMatchB_complete good.argumentAritiesMatch⟩,
    positionsLegalB_complete good.positionsLegal⟩,
    variablesBoundB_complete good.variablesBound⟩,
    actionShapesLegalB_complete good.actionShapesLegal⟩,
    freshVariablesHaveOriginB_complete good.freshVariablesHaveOrigin⟩,
    outputVariablesConstructibleB_complete good.outputVariablesConstructible⟩,
    specialFactShapesLegalB_complete good.specialFactShapesLegal⟩

theorem staticGoodB_iff :
    staticGoodB theory = true ↔ StaticGood theory :=
  ⟨staticGoodB_sound, staticGoodB_complete⟩

def PartialInvariant (state : PartialTheory) : Prop :=
  StaticGood state.materialize

/-!
  A completion preserves every committed fact. It may introduce binders for
  unsealed rules, but the binder set of a sealed rule is frozen exactly.
-/
structure Extends (state : PartialTheory) (complete : Theory) : Prop where
  facts : ∀ ⦃occurrence : FactOccurrence⦄,
    occurrence ∈ state.committedFacts → occurrence ∈ complete.facts
  binders : ∀ ⦃binding : RuleId × BinderId⦄,
    binding ∈ state.binders → binding ∈ complete.binders
  frozenBinders : ∀ ⦃rule : RuleId⦄,
    rule ∈ state.sealedRules →
    ∀ binder : BinderId,
      ((rule, binder) ∈ complete.binders ↔ (rule, binder) ∈ state.binders)
  frozenFacts : ∀ ⦃rule : RuleId⦄,
    rule ∈ state.sealedRules →
    ∀ occurrence : FactOccurrence,
      occurrence.rule = rule →
      (occurrence ∈ complete.facts ↔ occurrence ∈ state.committedFacts)

theorem committed_fact_preserved
    (extension : Extends state complete)
    (member : occurrence ∈ state.committedFacts) :
    occurrence ∈ complete.facts :=
  extension.facts member

theorem sealed_binder_membership_preserved
    (extension : Extends state complete)
    (sealed : rule ∈ state.sealedRules) :
    ((rule, binder) ∈ complete.binders ↔
      (rule, binder) ∈ state.binders) :=
  extension.frozenBinders sealed binder

theorem sealed_fact_membership_preserved
    (extension : Extends state complete)
    (sealed : rule ∈ state.sealedRules)
    (belongs : occurrence.rule = rule) :
    (occurrence ∈ complete.facts ↔
      occurrence ∈ state.committedFacts) :=
  extension.frozenFacts sealed occurrence belongs

theorem materialize_extends (state : PartialTheory) :
    Extends state state.materialize := by
  constructor
  · intro occurrence member
    exact member
  · intro binding member
    exact member
  · intro rule sealed binder
    exact Iff.rfl
  · intro rule sealed occurrence belongs
    exact Iff.rfl

inductive StableErrorCert where
  | arityConflict (left right : FactOccurrence)
  | persistenceConflict (left right : FactOccurrence)
  | argumentArityMismatch (occurrence : FactOccurrence)
  | illegalSpecialPosition (occurrence : FactOccurrence)
  | illegalActionShape (occurrence : FactOccurrence)
  | illegalSpecialShape (occurrence : FactOccurrence)
  | unboundVariable (occurrence : FactOccurrence) (binder : BinderId)
  | missingFreshOrigin (occurrence : FactOccurrence) (binder : BinderId)
  | unconstructibleVariable (occurrence : FactOccurrence) (binder : BinderId)
  deriving DecidableEq, Repr

def Certifies (state : PartialTheory) : StableErrorCert → Prop
  | .arityConflict left right =>
      left ∈ state.committedFacts ∧
      right ∈ state.committedFacts ∧
      left.fact.signature.name = right.fact.signature.name ∧
      left.fact.signature.arity ≠ right.fact.signature.arity
  | .persistenceConflict left right =>
      left ∈ state.committedFacts ∧
      right ∈ state.committedFacts ∧
      left.fact.signature.name = right.fact.signature.name ∧
      left.fact.signature.persistent ≠ right.fact.signature.persistent
  | .argumentArityMismatch occurrence =>
      occurrence ∈ state.committedFacts ∧
      occurrence.fact.arguments.length ≠ occurrence.fact.signature.arity
  | .illegalSpecialPosition occurrence =>
      occurrence ∈ state.committedFacts ∧
      ¬ LegalPosition occurrence.fact.signature.kind occurrence.position
  | .illegalActionShape occurrence =>
      occurrence ∈ state.committedFacts ∧
      occurrence.position = .action ∧
      (occurrence.fact.signature.kind ≠ .ordinary ∨
        occurrence.fact.signature.persistent ≠ false)
  | .illegalSpecialShape occurrence =>
      occurrence ∈ state.committedFacts ∧
      ¬ SpecialFactShape occurrence
  | .unboundVariable occurrence binder =>
      occurrence ∈ state.committedFacts ∧
      occurrence.rule ∈ state.sealedRules ∧
      binder ∈ occurrence.variables ∧
      (occurrence.rule, binder) ∉ state.binders
  | .missingFreshOrigin occurrence binder =>
      occurrence ∈ state.committedFacts ∧
      occurrence.rule ∈ state.sealedRules ∧
      (binder, .fresh) ∈ occurrence.sortedVariables ∧
      ¬ HasFreshOrigin state.materialize occurrence.rule binder
  | .unconstructibleVariable occurrence binder =>
      occurrence ∈ state.committedFacts ∧
      occurrence.rule ∈ state.sealedRules ∧
      (occurrence.position = .action ∨ occurrence.position = .conclusion) ∧
      binder ∈ occurrence.variables ∧
      ¬ PremiseProvidesBinder state.materialize occurrence.rule binder

instance (state : PartialTheory) (certificate : StableErrorCert) :
    Decidable (Certifies state certificate) := by
  cases certificate <;> simp only [Certifies] <;> infer_instance

def verifyStableErrorCert
    (state : PartialTheory) (certificate : StableErrorCert) : Bool :=
  decide (Certifies state certificate)

theorem verifyStableErrorCert_iff :
    verifyStableErrorCert state certificate = true ↔
      Certifies state certificate := by
  simp [verifyStableErrorCert]

theorem stable_error_certificate_sound
    (verified : verifyStableErrorCert state certificate = true) :
    ∀ complete,
      Extends state complete →
      ¬ StaticGood complete := by
  have certified : Certifies state certificate :=
    verifyStableErrorCert_iff.mp verified
  cases certificate with
  | arityConflict left right =>
      rcases certified with ⟨leftMember, rightMember, sameName, differentArity⟩
      intro complete extension good
      have sameArity := good.uniformArity
        (extension.facts leftMember)
        (extension.facts rightMember)
        sameName
      exact differentArity sameArity
  | persistenceConflict left right =>
      rcases certified with
        ⟨leftMember, rightMember, sameName, differentPersistence⟩
      intro complete extension good
      have samePersistence := good.uniformPersistence
        (extension.facts leftMember)
        (extension.facts rightMember)
        sameName
      exact differentPersistence samePersistence
  | argumentArityMismatch occurrence =>
      rcases certified with ⟨member, mismatch⟩
      intro complete extension good
      exact mismatch (good.argumentAritiesMatch (extension.facts member))
  | illegalSpecialPosition occurrence =>
      rcases certified with ⟨member, illegal⟩
      intro complete extension good
      exact illegal (good.positionsLegal (extension.facts member))
  | illegalActionShape occurrence =>
      rcases certified with ⟨member, actionPosition, illegal⟩
      intro complete extension good
      have legal := good.actionShapesLegal
        (extension.facts member) actionPosition
      rcases illegal with kindMismatch | persistenceMismatch
      · exact kindMismatch legal.1
      · exact persistenceMismatch legal.2
  | illegalSpecialShape occurrence =>
      rcases certified with ⟨member, illegal⟩
      intro complete extension good
      exact illegal (good.specialFactShapesLegal (extension.facts member))
  | unboundVariable occurrence binder =>
      rcases certified with ⟨member, sealed, occurs, absent⟩
      intro complete extension good
      have completeBinding :
          (occurrence.rule, binder) ∈ complete.binders :=
        good.variablesBound (extension.facts member) occurs
      have stateBinding :
          (occurrence.rule, binder) ∈ state.binders :=
        (extension.frozenBinders sealed binder).mp completeBinding
      exact absent stateBinding
  | missingFreshOrigin occurrence binder =>
      rcases certified with ⟨member, sealed, occurs, absent⟩
      intro complete extension good
      have completeOrigin : HasFreshOrigin complete occurrence.rule binder :=
        good.freshVariablesHaveOrigin (extension.facts member) occurs
      rcases List.any_eq_true.mp completeOrigin with
        ⟨origin, originMember, originChecked⟩
      have originSpec := of_decide_eq_true originChecked
      have originRule : origin.rule = occurrence.rule := originSpec.1
      have stateMember : origin ∈ state.committedFacts :=
        (extension.frozenFacts sealed origin originRule).mp originMember
      have stateOrigin :
          HasFreshOrigin state.materialize occurrence.rule binder := by
        apply List.any_eq_true.mpr
        exact ⟨origin, stateMember, decide_eq_true originSpec⟩
      exact absent stateOrigin
  | unconstructibleVariable occurrence binder =>
      rcases certified with ⟨member, sealed, outputPosition, occurs, absent⟩
      intro complete extension good
      have completeProvider :
          PremiseProvidesBinder complete occurrence.rule binder :=
        good.outputVariablesConstructible
          (extension.facts member) outputPosition occurs
      rcases List.any_eq_true.mp completeProvider with
        ⟨premise, premiseMember, premiseChecked⟩
      have premiseSpec := of_decide_eq_true premiseChecked
      have stateMember : premise ∈ state.committedFacts :=
        (extension.frozenFacts sealed premise premiseSpec.1).mp premiseMember
      have stateProvider :
          PremiseProvidesBinder state.materialize occurrence.rule binder := by
        apply List.any_eq_true.mpr
        exact ⟨premise, stateMember, decide_eq_true premiseSpec⟩
      exact absent stateProvider

def StaticViable (state : PartialTheory) : Prop :=
  ∃ complete, Extends state complete ∧ StaticGood complete

def ViableFor (goal : Theory → Prop) (state : PartialTheory) : Prop :=
  ∃ complete,
    Extends state complete ∧
    StaticGood complete ∧
    goal complete

def Rejects (state : PartialTheory) : Prop :=
  ∃ certificate, verifyStableErrorCert state certificate = true

theorem rejection_sound :
    Rejects state → ¬ StaticViable state := by
  rintro ⟨certificate, verified⟩ ⟨complete, extension, good⟩
  exact stable_error_certificate_sound verified complete extension good

theorem no_false_rejection_prefix_tolerance :
    StaticViable state → ¬ Rejects state := by
  intro viable rejected
  exact rejection_sound rejected viable

theorem partial_invariant_implies_static_viable
    (invariant : PartialInvariant state) :
    StaticViable state :=
  ⟨state.materialize, materialize_extends state, invariant⟩

theorem rejection_sound_for_goal
    (goal : Theory → Prop) :
    Rejects state → ¬ ViableFor goal state := by
  rintro ⟨certificate, verified⟩ ⟨complete, extension, good, _goalMet⟩
  exact stable_error_certificate_sound verified complete extension good

theorem no_false_rejection_for_goal
    (goal : Theory → Prop) :
    ViableFor goal state → ¬ Rejects state := by
  intro viable rejected
  exact rejection_sound_for_goal goal rejected viable

/-!
  Rules are committed atomically. All fields of a draft remain editable until
  this operation, so intermediate drafts do not enter the completion order.
-/
structure RuleFragment where
  rule : RuleId
  binders : List BinderId
  facts : List FactOccurrence
  deriving DecidableEq, Repr

def RuleFragment.belongsToRule (fragment : RuleFragment) : Prop :=
  ∀ occurrence ∈ fragment.facts, occurrence.rule = fragment.rule

def RuleFragment.belongsToRuleB (fragment : RuleFragment) : Bool :=
  fragment.facts.all fun occurrence =>
    decide (occurrence.rule = fragment.rule)

theorem belongsToRuleB_sound
    (fragment : RuleFragment)
    (checked : fragment.belongsToRuleB = true) :
    fragment.belongsToRule := by
  intro occurrence member
  exact of_decide_eq_true
    ((List.all_eq_true.mp checked) occurrence member)

theorem belongsToRuleB_complete
    (fragment : RuleFragment)
    (belongs : fragment.belongsToRule) :
    fragment.belongsToRuleB = true := by
  apply List.all_eq_true.mpr
  intro occurrence member
  exact decide_eq_true (belongs occurrence member)

theorem belongsToRuleB_iff (fragment : RuleFragment) :
    fragment.belongsToRuleB = true ↔ fragment.belongsToRule :=
  ⟨belongsToRuleB_sound fragment, belongsToRuleB_complete fragment⟩

def commitRule
    (state : PartialTheory) (fragment : RuleFragment) : PartialTheory :=
  { state with
    committedFacts := state.committedFacts ++ fragment.facts
    binders := state.binders ++ fragment.binders.map (fragment.rule, ·)
    sealedRules := state.sealedRules ++ [fragment.rule] }

def CommitAllowed (state : PartialTheory) (fragment : RuleFragment) : Prop :=
  fragment.rule ∉ state.sealedRules ∧
  fragment.belongsToRule ∧
  PartialInvariant (commitRule state fragment)

def commitAllowedB
    (state : PartialTheory) (fragment : RuleFragment) : Bool :=
  decide (fragment.rule ∉ state.sealedRules) &&
  fragment.belongsToRuleB &&
  staticGoodB (commitRule state fragment).materialize

theorem commitAllowedB_sound
    (checked : commitAllowedB state fragment = true) :
    CommitAllowed state fragment := by
  simp only [commitAllowedB, Bool.and_eq_true] at checked
  rcases checked with ⟨⟨freshRule, belongs⟩, invariant⟩
  exact ⟨of_decide_eq_true freshRule,
    belongsToRuleB_sound fragment belongs,
    staticGoodB_sound invariant⟩

theorem commitAllowedB_complete
    (allowed : CommitAllowed state fragment) :
    commitAllowedB state fragment = true := by
  simp only [commitAllowedB, Bool.and_eq_true]
  exact ⟨⟨decide_eq_true allowed.1,
    belongsToRuleB_complete fragment allowed.2.1⟩,
    staticGoodB_complete allowed.2.2⟩

theorem commitAllowedB_iff :
    commitAllowedB state fragment = true ↔
      CommitAllowed state fragment :=
  ⟨commitAllowedB_sound, commitAllowedB_complete⟩

def commitRuleChecked
    (state : PartialTheory) (fragment : RuleFragment) : Option PartialTheory :=
  if commitAllowedB state fragment then
    some (commitRule state fragment)
  else
    none

theorem commitRuleChecked_result
    (committed : commitRuleChecked state fragment = some next) :
    next = commitRule state fragment := by
  unfold commitRuleChecked at committed
  split at committed
  next _ => exact Option.some.inj committed |>.symm
  next _ => contradiction

theorem commitRuleChecked_allowed
    (committed : commitRuleChecked state fragment = some next) :
    CommitAllowed state fragment := by
  unfold commitRuleChecked at committed
  split at committed
  next checked => exact commitAllowedB_sound checked
  next _ => contradiction

theorem commitRuleChecked_preserves_invariant
    (committed : commitRuleChecked state fragment = some next) :
    PartialInvariant next := by
  rw [commitRuleChecked_result committed]
  exact (commitRuleChecked_allowed committed).2.2

theorem commitRuleChecked_seals_rule
    (committed : commitRuleChecked state fragment = some next) :
    fragment.rule ∈ next.sealedRules := by
  rw [commitRuleChecked_result committed]
  simp [commitRule]

theorem commitRuleChecked_contains_fact
    (committed : commitRuleChecked state fragment = some next)
    (member : occurrence ∈ fragment.facts) :
    occurrence ∈ next.committedFacts := by
  rw [commitRuleChecked_result committed]
  simp [commitRule, member]

theorem commitRuleChecked_contains_binder
    (committed : commitRuleChecked state fragment = some next)
    (member : binder ∈ fragment.binders) :
    (fragment.rule, binder) ∈ next.binders := by
  rw [commitRuleChecked_result committed]
  simp [commitRule, member]

theorem commitRuleChecked_complete
    (allowed : CommitAllowed state fragment) :
    commitRuleChecked state fragment =
      some (commitRule state fragment) := by
  simp [commitRuleChecked, commitAllowedB_complete allowed]

theorem commit_rule_preserves_invariant
    (allowed : CommitAllowed state fragment) :
    PartialInvariant (commitRule state fragment) :=
  allowed.2.2

def ReadyToFinish (state : PartialTheory) : Prop :=
  PartialInvariant state ∧
  state.holes = 0 ∧
  state.openObligations = [] ∧
  (∀ occurrence ∈ state.committedFacts,
    occurrence.rule ∈ state.sealedRules) ∧
  LinearPremisesProduced state.materialize

def readyToFinishB (state : PartialTheory) : Bool :=
  staticGoodB state.materialize &&
  decide (state.holes = 0) &&
  decide (state.openObligations = []) &&
  (state.committedFacts.all fun occurrence =>
    decide (occurrence.rule ∈ state.sealedRules)) &&
  linearPremisesProducedB state.materialize

theorem readyToFinishB_sound
    (checked : readyToFinishB state = true) :
    ReadyToFinish state := by
  simp only [readyToFinishB, Bool.and_eq_true] at checked
  rcases checked with
    ⟨⟨⟨⟨staticGood, noHoles⟩, noObligations⟩, sealed⟩, produced⟩
  exact ⟨
    staticGoodB_sound staticGood,
    of_decide_eq_true noHoles,
    of_decide_eq_true noObligations,
    fun occurrence member =>
      of_decide_eq_true
        ((List.all_eq_true.mp sealed) occurrence member),
    linearPremisesProducedB_sound produced
  ⟩

theorem readyToFinishB_complete
    (ready : ReadyToFinish state) :
    readyToFinishB state = true := by
  simp only [readyToFinishB, Bool.and_eq_true]
  exact ⟨⟨⟨⟨
    staticGoodB_complete ready.1,
    decide_eq_true ready.2.1⟩,
    decide_eq_true ready.2.2.1⟩,
    List.all_eq_true.mpr (fun occurrence member =>
      decide_eq_true (ready.2.2.2.1 occurrence member))⟩,
    linearPremisesProducedB_complete ready.2.2.2.2⟩

theorem readyToFinishB_iff :
    readyToFinishB state = true ↔ ReadyToFinish state :=
  ⟨readyToFinishB_sound, readyToFinishB_complete⟩

theorem ready_state_is_not_rejected
    (ready : ReadyToFinish state) :
    ¬ Rejects state :=
  no_false_rejection_prefix_tolerance
    (partial_invariant_implies_static_viable ready.1)

def finish (state : PartialTheory) (_ready : ReadyToFinish state) : Theory :=
  state.materialize

theorem finish_sound
    (ready : ReadyToFinish state) :
    StaticGood (finish state ready) :=
  ready.1

def finishChecked (state : PartialTheory) : Option Theory :=
  if readyToFinishB state then some state.materialize else none

theorem finishChecked_ready
    (finished : finishChecked state = some theory) :
    ReadyToFinish state := by
  unfold finishChecked at finished
  split at finished
  next checked => exact readyToFinishB_sound checked
  next _ => contradiction

theorem finishChecked_result
    (finished : finishChecked state = some theory) :
    theory = state.materialize := by
  unfold finishChecked at finished
  split at finished
  next _ => exact Option.some.inj finished |>.symm
  next _ => contradiction

theorem finishChecked_sound
    (finished : finishChecked state = some theory) :
    StaticGood theory := by
  rw [finishChecked_result finished]
  exact (finishChecked_ready finished).1

theorem finishChecked_complete
    (ready : ReadyToFinish state) :
    finishChecked state = some state.materialize := by
  simp [finishChecked, readyToFinishB_complete ready]

end SylphTRFormal

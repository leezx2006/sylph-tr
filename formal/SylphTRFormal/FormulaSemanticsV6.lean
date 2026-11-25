import SylphTRFormal.SourceReflectionV6
import SylphTRFormal.PropertySemanticsV4

/-! Typed formula syntax and an independent recursive interpretation on traces.
Time quantifiers range over actual trace nodes; message quantifiers range over
ground terms. This is the closed canonical syntax fragment, not a verified
implementation of the official parser or all Tamarin temporal constructs. -/
namespace SylphTRFormal.FormulaSemanticsV6
open CanonicalTraceV4 MessageTheoryV4 AdversaryV4 WorldEquivalenceV6
open PropertySemanticsV4

inductive Expr where
  | bound (binder : Nat)
  | publicName (name : Nat)
  | truth
  deriving DecidableEq, Repr

inductive Formula where
  | boolean (value : Bool)
  | action (signature : TamFactSig) (arguments : List Expr) (time : Nat)
  | messageEqual (left right : Expr)
  | timeEqual (left right : Nat)
  | before (left right : Nat)
  | neg (body : Formula)
  | conj (left right : Formula)
  | disj (left right : Formula)
  | imp (left right : Formula)
  | equiv (left right : Formula)
  | allMessage (binder : Nat) (body : Formula)
  | existsMessage (binder : Nat) (body : Formula)
  | allTime (binder : Nat) (body : Formula)
  | existsTime (binder : Nat) (body : Formula)
  deriving DecidableEq, Repr

def bind (valuation : Nat → α) (binder : Nat) (value : α) : Nat → α :=
  fun name => if name = binder then value else valuation name

def evalExpr (a : Algebra α) (valuation : Nat → α) : Expr → α
  | .bound binder => valuation binder
  | .publicName name => a.publicName name
  | .truth => a.truth

class Normalization (a : Algebra α) where
  canonical : α → α
  equal_canonical : ∀ left right, a.equal (canonical left) (canonical right) ↔ a.equal left right

instance sourceNormalization : Normalization sourceAlgebra where
  canonical := normalize
  equal_canonical left right := by simp [sourceAlgebra, EqualModulo]

theorem target_normalization_idempotent (term : TargetTerm) :
    normalizeTarget (normalizeTarget term) = normalizeTarget term := by
  rw [← encode_decode term]
  simp only [normalization_commutes, normalization_idempotent]

instance targetNormalization : Normalization targetAlgebra where
  canonical := normalizeTarget
  equal_canonical left right := by simp [targetAlgebra, TargetEqualModulo, target_normalization_idempotent]

theorem canonical_encoding (value : MessageTheoryV4.Term) :
    Normalization.canonical (a := targetAlgebra) (encode value) =
      encode (Normalization.canonical (a := sourceAlgebra) value) := normalization_commutes value

theorem source_events_canonical (step : Step sourceAlgebra rules before events after) :
    ∀ event ∈ events, mapFact normalize event = event := by
  cases step with
  | fire rule valuation before remainder names member linear persistent guards inputs ground assignment distinct unused =>
    intro event present
    obtain ⟨template, selected, rfl⟩ := List.mem_map.mp present
    cases template
    simp [instFact, mapFact, sourceAlgebra, List.map_map, Function.comp_def]
  | attackerFresh => simp

theorem target_events_canonical (step : Step targetAlgebra rules before events after) :
    ∀ event ∈ events, mapFact normalizeTarget event = event := by
  cases step with
  | fire rule valuation before remainder names member linear persistent guards inputs ground assignment distinct unused =>
    intro event present
    obtain ⟨template, selected, rfl⟩ := List.mem_map.mp present
    cases template
    simp [instFact, mapFact, targetAlgebra, List.map_map, Function.comp_def, target_normalization_idempotent]
  | attackerFresh => simp

theorem target_trace_canonical (run : Run targetAlgebra rules before trace after) :
    ∀ batch ∈ trace, ∀ event ∈ batch, mapFact normalizeTarget event = event := by
  induction run with
  | nil state => simp
  | cons step _ ih =>
    intro batch present event member
    rcases List.mem_cons.mp present with rfl | remaining
    · exact target_events_canonical step event member
    · exact ih batch remaining event member

def Interpret (a : Algebra α) [Normalization a] (trace : List (List (Fact α))) :
    Formula → (Nat → α) → (Nat → Nat) → Prop
  | .boolean value, _, _ => value = true
  | .action signature arguments time, valuation, times =>
      Occurs ⟨signature, arguments.map (fun expression => Normalization.canonical (a := a) (evalExpr a valuation expression))⟩ (times time) trace
  | .messageEqual left right, valuation, _ => a.equal (evalExpr a valuation left) (evalExpr a valuation right)
  | .timeEqual left right, _, times => times left = times right
  | .before left right, _, times => times left < times right
  | .neg body, valuation, times => ¬ Interpret a trace body valuation times
  | .conj left right, valuation, times => Interpret a trace left valuation times ∧ Interpret a trace right valuation times
  | .disj left right, valuation, times => Interpret a trace left valuation times ∨ Interpret a trace right valuation times
  | .imp left right, valuation, times => Interpret a trace left valuation times → Interpret a trace right valuation times
  | .equiv left right, valuation, times => Interpret a trace left valuation times ↔ Interpret a trace right valuation times
  | .allMessage binder body, valuation, times =>
      ∀ value, a.ground value → Interpret a trace body (bind valuation binder value) times
  | .existsMessage binder body, valuation, times =>
      ∃ value, a.ground value ∧ Interpret a trace body (bind valuation binder value) times
  | .allTime binder body, valuation, times =>
      ∀ value, value < trace.length → Interpret a trace body valuation (bind times binder value)
  | .existsTime binder body, valuation, times =>
      ∃ value, value < trace.length ∧ Interpret a trace body valuation (bind times binder value)

theorem bind_map (f : α → β) (valuation : Nat → α) (binder value) :
    (fun name => f (bind valuation binder value name)) = bind (fun name => f (valuation name)) binder (f value) := by
  funext name
  simp only [bind]
  split <;> rfl

theorem expression_encoding (expression : Expr) :
    evalExpr targetAlgebra (fun n => encode (valuation n)) expression =
      encode (evalExpr sourceAlgebra valuation expression) := by
  cases expression <;> rfl

theorem batch_lengths (same : BatchEquivalent left right) : left.length = right.length := by
  induction same with
  | nil => rfl
  | cons _ _ ih => exact congrArg Nat.succ ih

theorem occurrence_batches (same : BatchEquivalent left right) :
    Occurs event index left ↔ Occurs event index right := by
  induction same generalizing index with
  | nil => rfl
  | cons head _ ih =>
    cases index with
    | zero => exact head.mem_iff
    | succ index => exact ih

theorem occurrence_encoding (same : BatchEquivalent (mapTrace encode source) target) :
    Occurs (mapFact encode event) index target ↔ Occurs event index source :=
  (occurrence_batches same).symm.trans (occurs_corresponds _ _ _)

theorem interpretation_corresponds (same : BatchEquivalent (mapTrace encode source) target)
    (formula : Formula) (valuation : Nat → MessageTheoryV4.Term) (times : Nat → Nat) :
    Interpret targetAlgebra target formula (fun n => encode (valuation n)) times ↔
      Interpret sourceAlgebra source formula valuation times := by
  have lengths : target.length = source.length := by
    simpa [mapTrace] using (batch_lengths same).symm
  induction formula generalizing valuation times with
  | boolean => rfl
  | action signature arguments time =>
    have vector : arguments.map (fun expression => Normalization.canonical (a := targetAlgebra)
          (evalExpr targetAlgebra (fun n => encode (valuation n)) expression)) =
        (arguments.map (fun expression => Normalization.canonical (a := sourceAlgebra)
          (evalExpr sourceAlgebra valuation expression))).map encode := by
      simp only [List.map_map, Function.comp_def, expression_encoding, canonical_encoding]
    simpa only [Interpret, vector, mapFact] using
      (occurrence_encoding same (event := ⟨signature, arguments.map (fun expression =>
        Normalization.canonical (a := sourceAlgebra) (evalExpr sourceAlgebra valuation expression))⟩) (index := times time))
  | messageEqual left right =>
    change TargetEqualModulo (evalExpr targetAlgebra (fun n => encode (valuation n)) left)
        (evalExpr targetAlgebra (fun n => encode (valuation n)) right) ↔
      EqualModulo (evalExpr sourceAlgebra valuation left) (evalExpr sourceAlgebra valuation right)
    rw [expression_encoding, expression_encoding]
    exact equations_correspond _ _
  | timeEqual => rfl
  | before => rfl
  | neg body ih => simp only [Interpret, ih valuation times]
  | conj left right ih₁ ih₂ => simp only [Interpret, ih₁ valuation times, ih₂ valuation times]
  | disj left right ih₁ ih₂ => simp only [Interpret, ih₁ valuation times, ih₂ valuation times]
  | imp left right ih₁ ih₂ => simp only [Interpret, ih₁ valuation times, ih₂ valuation times]
  | equiv left right ih₁ ih₂ => simp only [Interpret, ih₁ valuation times, ih₂ valuation times]
  | allMessage binder body ih =>
    constructor
    · intro allValues value ground
      apply (ih (bind valuation binder value) times).mp
      simpa only [bind_map] using allValues (encode value) ((encode_hom.ground value).mpr ground)
    · intro allValues value ground
      have chosen := allValues (decode value) ((decode_hom.ground value).mpr ground)
      have result := (ih (bind valuation binder (decode value)) times).mpr chosen
      simpa only [bind_map, encode_decode] using result
  | existsMessage binder body ih =>
    constructor
    · rintro ⟨value, ground, actual⟩
      refine ⟨decode value, (decode_hom.ground value).mpr ground, ?_⟩
      apply (ih (bind valuation binder (decode value)) times).mp
      simpa only [bind_map, encode_decode] using actual
    · rintro ⟨value, ground, actual⟩
      refine ⟨encode value, (encode_hom.ground value).mpr ground, ?_⟩
      have result := (ih (bind valuation binder value) times).mpr actual
      simpa only [bind_map] using result
  | allTime binder body ih =>
    constructor
    · intro allTimes time bounded
      exact (ih valuation (bind times binder time)).mp (allTimes time (by simpa only [lengths] using bounded))
    · intro allTimes time bounded
      exact (ih valuation (bind times binder time)).mpr (allTimes time (by simpa only [lengths] using bounded))
  | existsTime binder body ih =>
    constructor
    · rintro ⟨time, bounded, actual⟩
      exact ⟨time, by simpa only [lengths] using bounded, (ih valuation (bind times binder time)).mp actual⟩
    · rintro ⟨time, bounded, actual⟩
      exact ⟨time, by simpa only [lengths] using bounded, (ih valuation (bind times binder time)).mpr actual⟩

theorem message_equality_has_equational_meaning :
    Interpret sourceAlgebra trace (.messageEqual left right) valuation times ↔
      MessageTheoryV4.Equation (evalExpr sourceAlgebra valuation left) (evalExpr sourceAlgebra valuation right) :=
  MessageTheoryV4.equal_modulo_iff_equation _ _

theorem universal_refinement (checked : SourceStatefulV6.Checked programs candidate)
    (covered : ∀ rule ∈ candidate, ∃ program ∈ programs,
      SourceStatefulV6.checkB program (mapRule decode rule) = true)
    (formula : Formula) (values : Nat → MessageTheoryV4.Term) (times : Nat → Nat) :
    (∀ trace after, Run targetAlgebra candidate (initialState _) trace after →
      Interpret targetAlgebra trace formula (fun n => encode (values n)) times) ↔
    (∀ trace after, SourceStatefulV6.SourceRun programs (initialState _) trace after →
      Interpret sourceAlgebra trace formula values times) := by
  constructor
  · intro safe trace after run
    obtain ⟨targetTrace, next, actual, observations, _⟩ :=
      SourceStatefulV6.finite_run_simulates checked (equivalent_refl _) run
    exact (interpretation_corresponds observations formula values times).mp (safe _ _ actual)
  · intro safe trace after run
    obtain ⟨sourceTrace, next, actual, observations, _⟩ := SourceReflectionV6.target_run_reflects covered run
    exact (interpretation_corresponds observations formula values times).mpr (safe _ _ actual)

theorem existential_refinement (checked : SourceStatefulV6.Checked programs candidate)
    (covered : ∀ rule ∈ candidate, ∃ program ∈ programs,
      SourceStatefulV6.checkB program (mapRule decode rule) = true)
    (formula : Formula) (values : Nat → MessageTheoryV4.Term) (times : Nat → Nat) :
    (∃ trace after, Run targetAlgebra candidate (initialState _) trace after ∧
      Interpret targetAlgebra trace formula (fun n => encode (values n)) times) ↔
    (∃ trace after, SourceStatefulV6.SourceRun programs (initialState _) trace after ∧
      Interpret sourceAlgebra trace formula values times) := by
  constructor
  · rintro ⟨trace, after, run, holds⟩
    obtain ⟨sourceTrace, next, actual, observations, _⟩ := SourceReflectionV6.target_run_reflects covered run
    exact ⟨sourceTrace, next, actual, (interpretation_corresponds observations formula values times).mp holds⟩
  · rintro ⟨trace, after, run, holds⟩
    obtain ⟨targetTrace, next, actual, observations, _⟩ :=
      SourceStatefulV6.finite_run_simulates checked (equivalent_refl _) run
    exact ⟨targetTrace, next, actual, (interpretation_corresponds observations formula values times).mpr holds⟩

end SylphTRFormal.FormulaSemanticsV6

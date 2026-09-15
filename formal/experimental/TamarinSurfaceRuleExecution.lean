import TamarinSurfaceSubstitution

/-!
Finite premise matching and atomic fact-pool execution for constructor-only
surface rules extracted from generated Tamarin models.

This executable model distinguishes linear and persistent facts and enforces
first-order constructor matching with consistent repeated variables. It does
not identify itself with Tamarin's official parser, equational unifier,
built-in Fr/In/Out semantics, or multiset-rewrite trace semantics.
-/

set_option autoImplicit false
namespace SylphTRFormal.TamarinSurfaceRuleExecution
open TamarinSurfaceSubstitution

structure SurfaceFact where
  persistent : Bool
  symbol : Nat
  arguments : List SurfaceTerm
  deriving DecidableEq, Repr

structure GroundFact where
  persistent : Bool
  symbol : Nat
  arguments : List GroundTerm
  deriving DecidableEq, Repr

abbrev FactPool := List GroundFact

def matchTerm : Substitution → SurfaceTerm → GroundTerm → Option Substitution
  | substitution, .variable slot, ground =>
      match lookup slot substitution with
      | none => some ((slot, ground) :: substitution)
      | some existing => if existing = ground then some substitution else none
  | substitution, .atom expected, .atom actual =>
      if expected = actual then some substitution else none
  | substitution, .app0 expected, .app0 actual =>
      if expected = actual then some substitution else none
  | substitution, .app1 expected first, .app1 actual groundedFirst =>
      if expected = actual then matchTerm substitution first groundedFirst else none
  | substitution, .app2 expected first second, .app2 actual groundedFirst groundedSecond =>
      if expected = actual then do
        let afterFirst ← matchTerm substitution first groundedFirst
        matchTerm afterFirst second groundedSecond
      else none
  | substitution, .app3 expected first second third,
      .app3 actual groundedFirst groundedSecond groundedThird =>
      if expected = actual then do
        let afterFirst ← matchTerm substitution first groundedFirst
        let afterSecond ← matchTerm afterFirst second groundedSecond
        matchTerm afterSecond third groundedThird
      else none
  | _, _, _ => none

def matchTerms : Substitution → List SurfaceTerm → List GroundTerm → Option Substitution
  | substitution, [], [] => some substitution
  | substitution, pattern :: patterns, ground :: grounds => do
      let afterFirst ← matchTerm substitution pattern ground
      matchTerms afterFirst patterns grounds
  | _, _, _ => none

def matchFact (substitution : Substitution) (pattern : SurfaceFact)
    (candidate : GroundFact) : Option Substitution :=
  if pattern.persistent = candidate.persistent then
    if pattern.symbol = candidate.symbol then
      matchTerms substitution pattern.arguments candidate.arguments
    else none
  else none

def selectPremise (substitution : Substitution) (premise : SurfaceFact) :
    FactPool → Option (Substitution × FactPool)
  | [] => none
  | candidate :: rest =>
      match matchFact substitution premise candidate with
      | some grounded =>
          if premise.persistent then
            some (grounded, candidate :: rest)
          else
            some (grounded, rest)
      | none => do
          let (grounded, remaining) ← selectPremise substitution premise rest
          pure (grounded, candidate :: remaining)

def consumePremises : Substitution → FactPool → List SurfaceFact →
    Option (Substitution × FactPool)
  | substitution, pool, [] => some (substitution, pool)
  | substitution, pool, premise :: rest => do
      let (grounded, remaining) ← selectPremise substitution premise pool
      consumePremises grounded remaining rest

def instantiateFact (substitution : Substitution) (fact : SurfaceFact) :
    Option GroundFact := do
  let arguments ← fact.arguments.mapM (instantiateTerm substitution)
  pure ⟨fact.persistent, fact.symbol, arguments⟩

structure SurfaceRule where
  premises : List SurfaceFact
  bindings : List BindingTerm
  actions : List SurfaceFact
  conclusions : List SurfaceFact
  deriving DecidableEq, Repr

structure RuleExecution where
  substitution : Substitution
  actions : List GroundFact
  produced : List GroundFact
  nextPool : FactPool
  deriving DecidableEq, Repr

def executeRule (pool : FactPool) (rule : SurfaceRule) : Option RuleExecution := do
  let (matched, remaining) ← consumePremises [] pool rule.premises
  let grounded ← applyBindings matched rule.bindings
  let actions ← rule.actions.mapM (instantiateFact grounded)
  let produced ← rule.conclusions.mapM (instantiateFact grounded)
  pure ⟨grounded, actions, produced, remaining ++ produced⟩

theorem match_terms_length (substitution grounded : Substitution)
    (patterns : List SurfaceTerm) (grounds : List GroundTerm)
    (accepted : matchTerms substitution patterns grounds = some grounded) :
    patterns.length = grounds.length := by
  induction patterns generalizing substitution grounded grounds with
  | nil =>
      cases grounds with
      | nil => rfl
      | cons _ _ => simp [matchTerms] at accepted
  | cons pattern patterns ih =>
      cases grounds with
      | nil => simp [matchTerms] at accepted
      | cons ground grounds =>
          simp only [matchTerms] at accepted
          cases matched : matchTerm substitution pattern ground with
          | none => simp [matched] at accepted
          | some afterFirst =>
              simp [matched] at accepted
              exact congrArg Nat.succ (ih afterFirst grounded grounds accepted)

theorem match_fact_header_sound (substitution grounded : Substitution)
    (pattern : SurfaceFact) (candidate : GroundFact)
    (accepted : matchFact substitution pattern candidate = some grounded) :
    pattern.persistent = candidate.persistent ∧
      pattern.symbol = candidate.symbol ∧
      pattern.arguments.length = candidate.arguments.length := by
  unfold matchFact at accepted
  split at accepted
  next persistence =>
    split at accepted
    next symbol =>
      exact ⟨persistence, symbol,
        match_terms_length substitution grounded pattern.arguments candidate.arguments accepted⟩
    next => contradiction
  next => contradiction

theorem select_premise_length (substitution grounded : Substitution)
    (premise : SurfaceFact) (pool remaining : FactPool)
    (accepted : selectPremise substitution premise pool = some (grounded, remaining)) :
    if premise.persistent then remaining.length = pool.length
    else remaining.length + 1 = pool.length := by
  induction pool generalizing substitution grounded remaining with
  | nil => simp [selectPremise] at accepted
  | cons candidate rest ih =>
      cases matched : matchFact substitution premise candidate with
      | some afterMatch =>
          simp [selectPremise, matched] at accepted
          split at accepted
          next persistent =>
            simp [persistent] at accepted ⊢
            exact accepted.2.symm ▸ rfl
          next linear =>
            simp [linear] at accepted ⊢
            exact accepted.2.symm ▸ rfl
      | none =>
          cases selected : selectPremise substitution premise rest with
          | none => simp [selectPremise, matched, selected] at accepted
          | some result =>
              rcases result with ⟨afterRest, restRemaining⟩
              simp [selectPremise, matched, selected] at accepted
              rcases accepted with ⟨rfl, rfl⟩
              have shorter := ih substitution afterRest restRemaining selected
              cases persistence : premise.persistent <;> simpa [persistence] using shorter

theorem select_premise_persistent_length (substitution grounded : Substitution)
    (premise : SurfaceFact) (pool remaining : FactPool)
    (persistent : premise.persistent = true)
    (accepted : selectPremise substitution premise pool = some (grounded, remaining)) :
    remaining.length = pool.length := by
  have lengthResult := select_premise_length substitution grounded premise pool remaining accepted
  simp [persistent] at lengthResult
  exact lengthResult

theorem select_premise_linear_length (substitution grounded : Substitution)
    (premise : SurfaceFact) (pool remaining : FactPool)
    (linear : premise.persistent = false)
    (accepted : selectPremise substitution premise pool = some (grounded, remaining)) :
    remaining.length + 1 = pool.length := by
  have lengthResult := select_premise_length substitution grounded premise pool remaining accepted
  simp [linear] at lengthResult
  exact lengthResult

theorem execute_rule_sound (pool : FactPool) (rule : SurfaceRule)
    (accepted : (executeRule pool rule).isSome = true) :
    ∃ result, executeRule pool rule = some result := by
  cases result : executeRule pool rule with
  | none => simp [result] at accepted
  | some execution => exact ⟨execution, rfl⟩

end SylphTRFormal.TamarinSurfaceRuleExecution

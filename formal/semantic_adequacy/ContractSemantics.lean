import Std

/-!
# Contract compilation and compromise-boundary checking

This module closes two proof obligations for Paper A:

* compilation of a small requirement-contract formula language into an
  implication-free core preserves its trace semantics; and
* the executable compromise-exception checker is sound: every candidate
  exception accepted by the checker denotes a subset of the exceptions
  allowed by the independent contract.

The exception checker is intentionally incomplete.  It accepts only a
syntactic DNF containment witness.  Failure to find such a witness is not
interpreted as semantic safety.
-/

namespace SemanticAdequacy

universe u

/-! ## A small contract language and an implication-free checker core -/

inductive ContractFormula (Atom : Type u) where
  | atom : Atom → ContractFormula Atom
  | top : ContractFormula Atom
  | bottom : ContractFormula Atom
  | and : ContractFormula Atom → ContractFormula Atom → ContractFormula Atom
  | or : ContractFormula Atom → ContractFormula Atom → ContractFormula Atom
  | not : ContractFormula Atom → ContractFormula Atom
  | implies : ContractFormula Atom → ContractFormula Atom → ContractFormula Atom

inductive CoreFormula (Atom : Type u) where
  | atom : Atom → CoreFormula Atom
  | top : CoreFormula Atom
  | bottom : CoreFormula Atom
  | and : CoreFormula Atom → CoreFormula Atom → CoreFormula Atom
  | or : CoreFormula Atom → CoreFormula Atom → CoreFormula Atom
  | not : CoreFormula Atom → CoreFormula Atom

def ContractFormula.Eval {Atom : Type u}
    (valuation : Atom → Bool) : ContractFormula Atom → Bool
  | ContractFormula.atom a => valuation a
  | ContractFormula.top => true
  | ContractFormula.bottom => false
  | ContractFormula.and left right => left.Eval valuation && right.Eval valuation
  | ContractFormula.or left right => left.Eval valuation || right.Eval valuation
  | ContractFormula.not body => !body.Eval valuation
  | ContractFormula.implies antecedent consequent =>
      !antecedent.Eval valuation || consequent.Eval valuation

def CoreFormula.Eval {Atom : Type u}
    (valuation : Atom → Bool) : CoreFormula Atom → Bool
  | CoreFormula.atom a => valuation a
  | CoreFormula.top => true
  | CoreFormula.bottom => false
  | CoreFormula.and left right => left.Eval valuation && right.Eval valuation
  | CoreFormula.or left right => left.Eval valuation || right.Eval valuation
  | CoreFormula.not body => !body.Eval valuation

/-- Compile implication to disjunction and negation.  This compiler is small
enough for its semantic preservation theorem to be checked directly. -/
def compileContract {Atom : Type u} : ContractFormula Atom → CoreFormula Atom
  | ContractFormula.atom a => CoreFormula.atom a
  | ContractFormula.top => CoreFormula.top
  | ContractFormula.bottom => CoreFormula.bottom
  | ContractFormula.and left right =>
      CoreFormula.and (compileContract left) (compileContract right)
  | ContractFormula.or left right =>
      CoreFormula.or (compileContract left) (compileContract right)
  | ContractFormula.not body => CoreFormula.not (compileContract body)
  | ContractFormula.implies antecedent consequent =>
      CoreFormula.or (CoreFormula.not (compileContract antecedent))
        (compileContract consequent)

/-- T3: compilation preserves the formula's meaning for every valuation.
An atom may itself be a trace predicate, so this theorem is independent of a
particular trace representation. -/
theorem compile_contract_preserves
    {Atom : Type u} (valuation : Atom → Bool) (formula : ContractFormula Atom) :
    (compileContract formula).Eval valuation = formula.Eval valuation := by
  induction formula with
  | atom atom => rfl
  | top => rfl
  | bottom => rfl
  | and left right ihLeft ihRight =>
      calc
        ((compileContract left).Eval valuation &&
            (compileContract right).Eval valuation) =
          (left.Eval valuation && (compileContract right).Eval valuation) :=
            congrArg (fun x => x && (compileContract right).Eval valuation) ihLeft
        _ = (left.Eval valuation && right.Eval valuation) :=
            congrArg (fun y => left.Eval valuation && y) ihRight
  | or left right ihLeft ihRight =>
      calc
        ((compileContract left).Eval valuation ||
            (compileContract right).Eval valuation) =
          (left.Eval valuation || (compileContract right).Eval valuation) :=
            congrArg (fun x => x || (compileContract right).Eval valuation) ihLeft
        _ = (left.Eval valuation || right.Eval valuation) :=
            congrArg (fun y => left.Eval valuation || y) ihRight
  | not body ihBody =>
      exact congrArg Bool.not ihBody
  | implies antecedent consequent ihAntecedent ihConsequent =>
      calc
        (!(compileContract antecedent).Eval valuation ||
            (compileContract consequent).Eval valuation) =
          (!antecedent.Eval valuation ||
            (compileContract consequent).Eval valuation) :=
              congrArg
                (fun x => (!x) || (compileContract consequent).Eval valuation)
                ihAntecedent
        _ = (!antecedent.Eval valuation || consequent.Eval valuation) :=
              congrArg (fun y => !antecedent.Eval valuation || y) ihConsequent

/-! ## Sound executable containment for compromise exceptions -/

/-- A clause is a conjunction of exception atoms; a DNF is a disjunction of
clauses.  An empty clause is true and an empty DNF is false. -/
abbrev ExceptionClause (Atom : Type u) := List Atom
abbrev ExceptionDNF (Atom : Type u) := List (ExceptionClause Atom)

def ClauseHolds {Atom : Type u}
    (valuation : Atom → Prop) : ExceptionClause Atom → Prop
  | [] => True
  | atom :: rest => valuation atom ∧ ClauseHolds valuation rest

def DNFHolds {Atom : Type u}
    (valuation : Atom → Prop) : ExceptionDNF Atom → Prop
  | [] => False
  | clause :: rest => ClauseHolds valuation clause ∨ DNFHolds valuation rest

def clauseContains {Atom : Type u} [BEq Atom]
    (needle : Atom) : ExceptionClause Atom → Bool
  | [] => false
  | atom :: rest => (needle == atom) || clauseContains needle rest

def clauseImpliesCheck {Atom : Type u} [BEq Atom]
    (candidate : ExceptionClause Atom) : ExceptionClause Atom → Bool
  | [] => true
  | atom :: rest => clauseContains atom candidate && clauseImpliesCheck candidate rest

def hasAllowedClauseCheck {Atom : Type u} [BEq Atom]
    (candidate : ExceptionClause Atom) : ExceptionDNF Atom → Bool
  | [] => false
  | allowed :: rest =>
      clauseImpliesCheck candidate allowed || hasAllowedClauseCheck candidate rest

/-- The executable checker used by the certificate core.  Every candidate DNF
clause must imply at least one contract-allowed DNF clause. -/
def exceptionCheck {Atom : Type u} [BEq Atom]
    (allowed : ExceptionDNF Atom) : ExceptionDNF Atom → Bool
  | [] => true
  | candidate :: rest =>
      hasAllowedClauseCheck candidate allowed && exceptionCheck allowed rest

theorem clause_holds_of_contains
    {Atom : Type u} {valuation : Atom → Prop}
    [BEq Atom] [LawfulBEq Atom]
    {needle : Atom} {clause : ExceptionClause Atom}
    (hContains : clauseContains needle clause = true)
    (hClause : ClauseHolds valuation clause) :
    valuation needle := by
  induction clause with
  | nil =>
      exact Bool.noConfusion hContains
  | cons head tail ih =>
      have hParts : valuation head ∧ ClauseHolds valuation tail := hClause
      cases hEq : needle == head with
      | true =>
          have hSame : needle = head := eq_of_beq hEq
          rw [hSame]
          exact hParts.1
      | false =>
          rw [clauseContains, hEq] at hContains
          exact ih hContains hParts.2

theorem clause_implication_sound
    {Atom : Type u} {valuation : Atom → Prop}
    {candidate allowed : ExceptionClause Atom}
    [BEq Atom] [LawfulBEq Atom]
    (hImplies : clauseImpliesCheck candidate allowed = true)
    (hCandidate : ClauseHolds valuation candidate) :
    ClauseHolds valuation allowed := by
  induction allowed with
  | nil =>
      trivial
  | cons head tail ih =>
      have hHeadBool : clauseContains head candidate = true := by
        cases h : clauseContains head candidate with
        | false =>
            rw [clauseImpliesCheck, h] at hImplies
            exact Bool.noConfusion hImplies
        | true => rfl
      have hTail : clauseImpliesCheck candidate tail = true := by
        rw [clauseImpliesCheck, hHeadBool] at hImplies
        exact hImplies
      exact ⟨clause_holds_of_contains hHeadBool hCandidate, ih hTail⟩

theorem allowed_clause_sound
    {Atom : Type u} {valuation : Atom → Prop}
    {candidate : ExceptionClause Atom} {allowed : ExceptionDNF Atom}
    [BEq Atom] [LawfulBEq Atom]
    (hAllowed : hasAllowedClauseCheck candidate allowed = true)
    (hCandidate : ClauseHolds valuation candidate) :
    DNFHolds valuation allowed := by
  induction allowed with
  | nil =>
      exact Bool.noConfusion hAllowed
  | cons clause rest ih =>
      cases hClause : clauseImpliesCheck candidate clause with
      | true =>
          exact Or.inl (clause_implication_sound hClause hCandidate)
      | false =>
          have hRest : hasAllowedClauseCheck candidate rest = true := by
            rw [hasAllowedClauseCheck, hClause] at hAllowed
            exact hAllowed
          exact Or.inr (ih hRest)

/-- Semantic soundness of the executable DNF containment checker. -/
theorem dnf_implication_sound
    {Atom : Type u} [BEq Atom] [LawfulBEq Atom]
    {candidate allowed : ExceptionDNF Atom}
    (hImplies : exceptionCheck allowed candidate = true) :
    ∀ valuation, DNFHolds valuation candidate → DNFHolds valuation allowed := by
  induction candidate with
  | nil =>
      intro valuation hCandidate
      exact False.elim hCandidate
  | cons head tail ih =>
      have hHead : hasAllowedClauseCheck head allowed = true := by
        cases h : hasAllowedClauseCheck head allowed with
        | false =>
            rw [exceptionCheck, h] at hImplies
            exact Bool.noConfusion hImplies
        | true => rfl
      have hTail : exceptionCheck allowed tail = true := by
        rw [exceptionCheck, hHead] at hImplies
        exact hImplies
      intro valuation hCandidate
      rcases hCandidate with hClause | hRest
      · exact allowed_clause_sound hHead hClause
      · exact ih hTail valuation hRest

/-- T5: a `true` checker result guarantees semantic exception containment.
Candidate exceptions therefore cannot be broader than the contract permits. -/
theorem exception_check_sound
    {Atom : Type u} [BEq Atom] [LawfulBEq Atom]
    (candidate allowed : ExceptionDNF Atom)
    (hCheck : exceptionCheck allowed candidate = true) :
    ∀ valuation, DNFHolds valuation candidate → DNFHolds valuation allowed := by
  exact dnf_implication_sound hCheck

/-! ## Executable direction checks for a temporal compromise boundary -/

inductive ExampleExceptionAtom where
  | receiverRevealed
  | beforeCommit
  deriving BEq, ReflBEq, LawfulBEq, DecidableEq, Repr

def strictReceiverException : ExceptionDNF ExampleExceptionAtom :=
  [[.receiverRevealed, .beforeCommit]]

def widenedReceiverException : ExceptionDNF ExampleExceptionAtom :=
  [[.receiverRevealed]]

theorem exact_exception_is_accepted :
    exceptionCheck strictReceiverException strictReceiverException = true := by
  decide

theorem widened_exception_is_rejected :
    exceptionCheck strictReceiverException widenedReceiverException = false := by
  decide

end SemanticAdequacy

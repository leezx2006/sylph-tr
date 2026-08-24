import Std

/-!
# A small native-Tamarin reference fragment

This is not a formalization of unrestricted Tamarin.  It is the executable
reference semantics used by Paper A's bounded certificate checker.  The
fragment has first-order terms, linear/persistent facts, multiset-style rule
consumption, substitutions, and action traces.  Unsupported equational
theories remain outside the proved scope.
-/

namespace SemanticAdequacy.NativeTamarin

inductive Term where
  | var : Nat → Term
  | publicName : Nat → Term
  | freshName : Nat → Term
  | pair : Term → Term → Term
  | publicKey : Term → Term
  | sign : Term → Term → Term
  | mac : Term → Term → Term
  | symmetricEncrypt : Term → Term → Term
  | asymmetricEncrypt : Term → Term → Term
  | hash : Term → Term
  deriving BEq, ReflBEq, LawfulBEq, DecidableEq, Repr

structure Fact where
  tag : Nat
  arguments : List Term
  persistent : Bool
  deriving BEq, ReflBEq, LawfulBEq, DecidableEq, Repr

structure Event where
  tag : Nat
  arguments : List Term
  deriving BEq, ReflBEq, LawfulBEq, DecidableEq, Repr

structure Rule where
  premises : List Fact
  actions : List Event
  conclusions : List Fact
  deriving BEq, ReflBEq, LawfulBEq, DecidableEq, Repr

structure Model where
  rules : List Rule
  deriving BEq, ReflBEq, LawfulBEq, DecidableEq, Repr

abbrev State := List Fact
abbrev Trace := List Event
abbrev Substitution := Nat → Term

def substitute (substitution : Substitution) : Term → Term
  | .var identifier => substitution identifier
  | .publicName identifier => .publicName identifier
  | .freshName identifier => .freshName identifier
  | .pair left right =>
      .pair (substitute substitution left) (substitute substitution right)
  | .publicKey key => .publicKey (substitute substitution key)
  | .sign body key =>
      .sign (substitute substitution body) (substitute substitution key)
  | .mac body key =>
      .mac (substitute substitution body) (substitute substitution key)
  | .symmetricEncrypt body key =>
      .symmetricEncrypt
        (substitute substitution body) (substitute substitution key)
  | .asymmetricEncrypt body key =>
      .asymmetricEncrypt
        (substitute substitution body) (substitute substitution key)
  | .hash body => .hash (substitute substitution body)

def instantiateFact (substitution : Substitution) (fact : Fact) : Fact :=
  { fact with arguments := fact.arguments.map (substitute substitution) }

def instantiateEvent (substitution : Substitution) (event : Event) : Event :=
  { event with arguments := event.arguments.map (substitute substitution) }

def removeFirst {α : Type} [BEq α]
    (needle : α) : List α → Option (List α)
  | [] => none
  | head :: tail =>
      if needle == head then some tail
      else (removeFirst needle tail).map (fun rest => head :: rest)

def consumeFact (fact : Fact) (state : State) : Option State :=
  if fact.persistent then
    if state.contains fact then some state else none
  else
    removeFirst fact state

def consumeAll : List Fact → State → Option State
  | [], state => some state
  | fact :: rest, state =>
      match consumeFact fact state with
      | none => none
      | some next => consumeAll rest next

structure WitnessStep where
  ruleIndex : Nat
  substitution : Substitution

structure StepResult where
  state : State
  actions : List Event

def lookup {α : Type} : List α → Nat → Option α
  | [], _ => none
  | head :: _, 0 => some head
  | _ :: tail, index + 1 => lookup tail index

def performRule
    (rule : Rule) (state : State) (witness : WitnessStep) :
    Option StepResult :=
  let premises := rule.premises.map (instantiateFact witness.substitution)
  match consumeAll premises state with
  | none => none
  | some remainder =>
      let actions := rule.actions.map (instantiateEvent witness.substitution)
      let conclusions :=
        rule.conclusions.map (instantiateFact witness.substitution)
      some { state := conclusions ++ remainder, actions := actions }

def performStep
    (model : Model) (state : State) (witness : WitnessStep) :
    Option StepResult :=
  match lookup model.rules witness.ruleIndex with
  | none => none
  | some rule => performRule rule state witness

def ValidRuleStep
    (rule : Rule) (before : State) (witness : WitnessStep)
    (after : State) (emitted : List Event) : Prop :=
  ∃ remainder,
    consumeAll (rule.premises.map (instantiateFact witness.substitution)) before =
      some remainder ∧
    after =
      rule.conclusions.map (instantiateFact witness.substitution) ++ remainder ∧
    emitted = rule.actions.map (instantiateEvent witness.substitution)

/-- Relational reading of one accepted reference-semantics step. -/
def ValidStep
    (model : Model) (before : State) (witness : WitnessStep)
    (after : State) (emitted : List Event) : Prop :=
  ∃ rule,
    lookup model.rules witness.ruleIndex = some rule ∧
    ValidRuleStep rule before witness after emitted

theorem perform_rule_sound
    {rule : Rule} {before : State} {witness : WitnessStep}
    {result : StepResult}
    (hRun : performRule rule before witness = some result) :
    ValidRuleStep rule before witness result.state result.actions := by
  unfold performRule at hRun
  cases hConsume : consumeAll
      (rule.premises.map (instantiateFact witness.substitution)) before with
  | none =>
      simp only [hConsume] at hRun
      cases hRun
  | some remainder =>
      simp only [hConsume] at hRun
      cases hRun
      exact ⟨remainder, hConsume, rfl, rfl⟩

theorem perform_step_sound
    {model : Model} {before : State} {witness : WitnessStep}
    {result : StepResult}
    (hRun : performStep model before witness = some result) :
    ValidStep model before witness result.state result.actions := by
  unfold performStep at hRun
  cases hRule : lookup model.rules witness.ruleIndex with
  | none =>
      simp only [hRule] at hRun
      cases hRun
  | some rule =>
      simp only [hRule] at hRun
      exact ⟨rule, hRule, perform_rule_sound hRun⟩

end SemanticAdequacy.NativeTamarin

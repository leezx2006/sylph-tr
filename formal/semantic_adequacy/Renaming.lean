import BindingBridge

/-!
# Consistent-rho invariance

Names are changed through an explicit bijection.  Variable identifiers and
event/fact tags remain structural ABI identifiers; public and fresh symbolic
names are renamed.  This is sufficient to rule out checkers whose semantic
decision depends on a particular nonce or principal spelling.
-/

namespace SemanticAdequacy.NativeTamarin

structure NameBijection where
  forward : Nat → Nat
  backward : Nat → Nat
  leftInverse : ∀ name, backward (forward name) = name
  rightInverse : ∀ name, forward (backward name) = name

def renameTerm (rho : NameBijection) : Term → Term
  | .var identifier => .var identifier
  | .publicName identifier => .publicName (rho.forward identifier)
  | .freshName identifier => .freshName (rho.forward identifier)
  | .pair left right => .pair (renameTerm rho left) (renameTerm rho right)
  | .publicKey body => .publicKey (renameTerm rho body)
  | .sign body key => .sign (renameTerm rho body) (renameTerm rho key)
  | .mac body key => .mac (renameTerm rho body) (renameTerm rho key)
  | .symmetricEncrypt body key =>
      .symmetricEncrypt (renameTerm rho body) (renameTerm rho key)
  | .asymmetricEncrypt body key =>
      .asymmetricEncrypt (renameTerm rho body) (renameTerm rho key)
  | .hash body => .hash (renameTerm rho body)

def unrenameTerm (rho : NameBijection) : Term → Term
  | .var identifier => .var identifier
  | .publicName identifier => .publicName (rho.backward identifier)
  | .freshName identifier => .freshName (rho.backward identifier)
  | .pair left right =>
      .pair (unrenameTerm rho left) (unrenameTerm rho right)
  | .publicKey body => .publicKey (unrenameTerm rho body)
  | .sign body key =>
      .sign (unrenameTerm rho body) (unrenameTerm rho key)
  | .mac body key => .mac (unrenameTerm rho body) (unrenameTerm rho key)
  | .symmetricEncrypt body key =>
      .symmetricEncrypt (unrenameTerm rho body) (unrenameTerm rho key)
  | .asymmetricEncrypt body key =>
      .asymmetricEncrypt (unrenameTerm rho body) (unrenameTerm rho key)
  | .hash body => .hash (unrenameTerm rho body)

theorem unrename_rename_term (rho : NameBijection) :
    ∀ term, unrenameTerm rho (renameTerm rho term) = term := by
  intro term
  induction term with
  | var identifier => rfl
  | publicName identifier =>
      exact congrArg Term.publicName (rho.leftInverse identifier)
  | freshName identifier =>
      exact congrArg Term.freshName (rho.leftInverse identifier)
  | pair left right ihLeft ihRight =>
      rw [renameTerm, unrenameTerm, ihLeft, ihRight]
  | publicKey body ih => rw [renameTerm, unrenameTerm, ih]
  | sign body key ihBody ihKey => rw [renameTerm, unrenameTerm, ihBody, ihKey]
  | mac body key ihBody ihKey => rw [renameTerm, unrenameTerm, ihBody, ihKey]
  | symmetricEncrypt body key ihBody ihKey =>
      rw [renameTerm, unrenameTerm, ihBody, ihKey]
  | asymmetricEncrypt body key ihBody ihKey =>
      rw [renameTerm, unrenameTerm, ihBody, ihKey]
  | hash body ih => rw [renameTerm, unrenameTerm, ih]

theorem rename_term_injective (rho : NameBijection) :
    Function.Injective (renameTerm rho) := by
  intro left right hEqual
  have hUnrenamed := congrArg (unrenameTerm rho) hEqual
  rw [unrename_rename_term, unrename_rename_term] at hUnrenamed
  exact hUnrenamed

def renameSubstitution
    (rho : NameBijection) (substitution : Substitution) : Substitution :=
  fun identifier => renameTerm rho (substitution identifier)

theorem rename_substitution_commutes
    (rho : NameBijection) (substitution : Substitution) :
    ∀ term,
      renameTerm rho (substitute substitution term) =
        substitute (renameSubstitution rho substitution) (renameTerm rho term) := by
  intro term
  induction term with
  | var identifier => rfl
  | publicName identifier => rfl
  | freshName identifier => rfl
  | pair left right ihLeft ihRight =>
      rw [substitute, renameTerm, renameTerm, substitute, ihLeft, ihRight]
  | publicKey body ih => rw [substitute, renameTerm, renameTerm, substitute, ih]
  | sign body key ihBody ihKey =>
      rw [substitute, renameTerm, renameTerm, substitute, ihBody, ihKey]
  | mac body key ihBody ihKey =>
      rw [substitute, renameTerm, renameTerm, substitute, ihBody, ihKey]
  | symmetricEncrypt body key ihBody ihKey =>
      rw [substitute, renameTerm, renameTerm, substitute, ihBody, ihKey]
  | asymmetricEncrypt body key ihBody ihKey =>
      rw [substitute, renameTerm, renameTerm, substitute, ihBody, ihKey]
  | hash body ih => rw [substitute, renameTerm, renameTerm, substitute, ih]

def renameEvent (rho : NameBijection) (event : Event) : Event :=
  { event with arguments := event.arguments.map (renameTerm rho) }

def unrenameEvent (rho : NameBijection) (event : Event) : Event :=
  { event with arguments := event.arguments.map (unrenameTerm rho) }

theorem unrename_rename_term_list (rho : NameBijection) :
    ∀ (terms : List Term),
      (terms.map (renameTerm rho)).map (unrenameTerm rho) = terms := by
  intro terms
  induction terms with
  | nil => rfl
  | cons head tail ih =>
      rw [List.map, List.map, unrename_rename_term, ih]

theorem unrename_rename_event (rho : NameBijection) (event : Event) :
    unrenameEvent rho (renameEvent rho event) = event := by
  cases event with
  | mk tag arguments =>
      unfold renameEvent unrenameEvent
      rw [unrename_rename_term_list]

def renameTrace (rho : NameBijection) (trace : Trace) : Trace :=
  trace.map (renameEvent rho)

def unrenameTrace (rho : NameBijection) (trace : Trace) : Trace :=
  trace.map (unrenameEvent rho)

theorem unrename_rename_trace (rho : NameBijection) :
    ∀ trace, unrenameTrace rho (renameTrace rho trace) = trace := by
  intro trace
  induction trace with
  | nil => rfl
  | cons head tail ih =>
      unfold renameTrace unrenameTrace
      rw [List.map, List.map, unrename_rename_event]
      change unrenameTrace rho (renameTrace rho tail) = tail at ih
      exact congrArg (fun rest => head :: rest) ih

def RenamedPredicate
    (rho : NameBijection) (predicate : Trace → Prop) : Trace → Prop :=
  fun trace => predicate (unrenameTrace rho trace)

/-- T4: semantic truth is invariant under a consistent bijective rho
when the contract predicate is renamed contravariantly. -/
theorem trace_predicate_renaming_invariant
    (rho : NameBijection) (predicate : Trace → Prop) (trace : Trace) :
    RenamedPredicate rho predicate (renameTrace rho trace) ↔
      predicate trace := by
  unfold RenamedPredicate
  rw [unrename_rename_trace]

end SemanticAdequacy.NativeTamarin

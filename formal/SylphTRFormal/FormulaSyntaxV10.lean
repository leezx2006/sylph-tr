import SylphTRFormal.RuleCoreV9
import SylphTRFormal.FormulaSemanticsV6

/-! Explicit precedence grammar for the actual restricted trace formulas.
Python proposes concrete syntax and maps; grammar derivations and name
resolution are checked here. No official parser/semantics equivalence claim. -/
namespace SylphTRFormal.FormulaSyntaxV10
open SurfaceSyntaxV8

inductive Value where
  | name (text : String)
  | publicName (text : String)
  | truth
  deriving DecidableEq, Repr

def valueB : Value → Bool
  | .name text => variableB text
  | .publicName text => identifierB text
  | .truth => true
def valueToken : Value → String
  | .name text => text
  | .publicName text => "'" ++ text ++ "'"
  | .truth => "true"
inductive ValueParses : List String → Value → Prop where
  | name : variableB text = true → ValueParses [text] (.name text)
  | publicName : identifierB text = true → ValueParses ["'" ++ text ++ "'"] (.publicName text)
  | truth : ValueParses ["true"] .truth
theorem value_parses (value : Value) (valid : valueB value = true) :
    ValueParses [valueToken value] value := by
  cases value with
  | name => exact .name valid
  | publicName => exact .publicName valid
  | truth => exact .truth

inductive Atom where
  | boolean (value : Bool)
  | action (name : String) (arguments : List Value) (time : String)
  | messageEqual (left right : Value)
  | timeEqual (left right : String)
  | before (left right : String)
  deriving DecidableEq, Repr
def atomB : Atom → Bool
  | .boolean _ => true
  | .action name args time => factNameB name && args.all valueB && variableB time
  | .messageEqual a b => valueB a && valueB b
  | .timeEqual a b | .before a b => variableB a && variableB b
def atomTokens : Atom → List String
  | .boolean b => [if b then "T" else "F"]
  | .action name args time => [name, "("] ++ separated (fun v => [valueToken v]) args ++ [")", "@", "#" ++ time]
  | .messageEqual a b => [valueToken a, "=", valueToken b]
  | .timeEqual a b => ["#" ++ a, "=", "#" ++ b]
  | .before a b => ["#" ++ a, "<", "#" ++ b]
inductive AtomParses : List String → Atom → Prop where
  | boolean : AtomParses [if b then "T" else "F"] (.boolean b)
  | action : factNameB name = true → CommaParses ValueParses args values → variableB time = true →
      AtomParses ([name, "("] ++ args ++ [")", "@", "#" ++ time]) (.action name values time)
  | messageEqual : ValueParses [a] left → ValueParses [b] right →
      AtomParses [a, "=", b] (.messageEqual left right)
  | timeEqual : variableB a = true → variableB b = true → AtomParses ["#" ++ a, "=", "#" ++ b] (.timeEqual a b)
  | before : variableB a = true → variableB b = true → AtomParses ["#" ++ a, "<", "#" ++ b] (.before a b)
theorem atom_parses (atom : Atom) (valid : atomB atom = true) : AtomParses (atomTokens atom) atom := by
  cases atom with
  | boolean => exact .boolean
  | action name args time =>
    simp only [atomB, Bool.and_eq_true] at valid
    exact .action valid.1.1 (separated_parses _ _ _ value_parses _ valid.1.2) valid.2
  | messageEqual a b =>
    simp only [atomB, Bool.and_eq_true] at valid
    exact .messageEqual (value_parses a valid.1) (value_parses b valid.2)
  | timeEqual => simp only [atomB, Bool.and_eq_true] at valid; exact .timeEqual valid.1 valid.2
  | before => simp only [atomB, Bool.and_eq_true] at valid; exact .before valid.1 valid.2

structure Binder where
  time : Bool
  name : String
  deriving DecidableEq, Repr
def binderToken (b : Binder) := (if b.time then "#" else "") ++ b.name

inductive Named where
  | atom (value : Atom)
  | neg (body : Named)
  | conj (left right : Named)
  | disj (left right : Named)
  | imp (left right : Named)
  | equiv (left right : Named)
  | quant (all : Bool) (binder : Binder) (body : Named)
  deriving DecidableEq, Repr
def quantify (all : Bool) (binders : List Binder) (body : Named) :=
  binders.foldr (Named.quant all) body

inductive Syntax where
  | atom (value : Atom)
  | parens (body : Syntax)
  | neg (body : Syntax)
  | conj (left right : Syntax)
  | disj (left right : Syntax)
  | imp (left right : Syntax)
  | equiv (left right : Syntax)
  | quant (all : Bool) (binders : List Binder) (body : Syntax)
  | lift (level : Nat) (body : Syntax)
  deriving DecidableEq, Repr
def level : Syntax → Nat
  | .atom _ | .parens _ => 5
  | .neg _ => 4
  | .conj _ _ => 3
  | .disj _ _ => 2
  | .imp _ _ => 1
  | .equiv _ _ | .quant _ _ _ => 0
  | .lift n _ => n
def named : Syntax → Named
  | .atom a => .atom a
  | .parens b | .lift _ b => named b
  | .neg b => .neg (named b)
  | .conj a b => .conj (named a) (named b)
  | .disj a b => .disj (named a) (named b)
  | .imp a b => .imp (named a) (named b)
  | .equiv a b => .equiv (named a) (named b)
  | .quant all bs b => quantify all bs (named b)
def tokens : Syntax → List String
  | .atom a => atomTokens a
  | .parens b => ["("] ++ tokens b ++ [")"]
  | .lift _ b => tokens b
  | .neg b => ["not"] ++ tokens b
  | .conj a b => tokens a ++ ["&"] ++ tokens b
  | .disj a b => tokens a ++ ["|"] ++ tokens b
  | .imp a b => tokens a ++ ["==>"] ++ tokens b
  | .equiv a b => tokens a ++ ["<=>"] ++ tokens b
  | .quant all bs b => [if all then "All" else "Ex"] ++ bs.map binderToken ++ ["."] ++ tokens b
def validB : Syntax → Bool
  | .atom a => atomB a
  | .parens b => validB b && level b == 0
  | .lift n b => validB b && n < 5 && level b == n + 1
  | .neg b => validB b && level b == 4
  | .conj a b => validB a && validB b && level a == 3 && level b == 4
  | .disj a b => validB a && validB b && level a == 2 && level b == 3
  | .imp a b => validB a && validB b && level a == 2 && level b == 1
  | .equiv a b => validB a && validB b && level a == 1 && level b == 1
  | .quant _ bs b => validB b && level b == 0 && !bs.isEmpty && bs.all (fun x => variableB x.name)

/-- Productions specify precedence, associativity and explicit parentheses.
Quantifiers occur at full-formula level; nested uses require parentheses. -/
inductive Parses : Nat → List String → Named → Prop where
  | atom : AtomParses ts a → Parses 5 ts (.atom a)
  | parens : Parses 0 ts b → Parses 5 (["("] ++ ts ++ [")"]) b
  | lift : n < 5 → Parses (n+1) ts b → Parses n ts b
  | neg : Parses 4 ts b → Parses 4 (["not"] ++ ts) (.neg b)
  | conj : Parses 3 xs a → Parses 4 ys b → Parses 3 (xs ++ ["&"] ++ ys) (.conj a b)
  | disj : Parses 2 xs a → Parses 3 ys b → Parses 2 (xs ++ ["|"] ++ ys) (.disj a b)
  | imp : Parses 2 xs a → Parses 1 ys b → Parses 1 (xs ++ ["==>"] ++ ys) (.imp a b)
  | equiv : Parses 1 xs a → Parses 1 ys b → Parses 0 (xs ++ ["<=>"] ++ ys) (.equiv a b)
  | quant : bs ≠ [] → (∀ x ∈ bs, variableB x.name = true) → Parses 0 ts b →
      Parses 0 ([if all then "All" else "Ex"] ++ bs.map binderToken ++ ["."] ++ ts) (quantify all bs b)

theorem syntax_parses (tree : Syntax) (valid : validB tree = true) :
    Parses (level tree) (tokens tree) (named tree) := by
  induction tree with
  | atom a => exact .atom (atom_parses a valid)
  | parens b ih =>
    simp only [validB, Bool.and_eq_true, beq_iff_eq] at valid
    exact .parens (valid.2 ▸ ih valid.1)
  | lift n b ih =>
    simp only [validB, Bool.and_eq_true, decide_eq_true_eq, beq_iff_eq] at valid
    exact .lift valid.1.2 (valid.2 ▸ ih valid.1.1)
  | neg b ih =>
    simp only [validB, Bool.and_eq_true, beq_iff_eq] at valid
    exact .neg (valid.2 ▸ ih valid.1)
  | conj a b ia ib | disj a b ia ib | imp a b ia ib | equiv a b ia ib =>
    simp only [validB, Bool.and_eq_true, beq_iff_eq] at valid
    first
    | exact .conj (valid.1.2 ▸ ia valid.1.1.1) (valid.2 ▸ ib valid.1.1.2)
    | exact .disj (valid.1.2 ▸ ia valid.1.1.1) (valid.2 ▸ ib valid.1.1.2)
    | exact .imp (valid.1.2 ▸ ia valid.1.1.1) (valid.2 ▸ ib valid.1.1.2)
    | exact .equiv (valid.1.2 ▸ ia valid.1.1.1) (valid.2 ▸ ib valid.1.1.2)
  | quant all bs b ih =>
    simp only [validB, Bool.and_eq_true, beq_iff_eq] at valid
    have nonempty : bs ≠ [] := by intro h; subst bs; simp at valid
    exact .quant nonempty (List.all_eq_true.mp valid.2) (valid.1.1.2 ▸ ih valid.1.1.1)

structure References where
  messages : List (String × Nat)
  times : List (String × Nat)
def refsB (refs : References) : Bool := decide (
  (refs.messages.map Prod.fst).Nodup ∧ (refs.messages.map Prod.snd).Nodup ∧
  (refs.times.map Prod.fst).Nodup ∧ (refs.times.map Prod.snd).Nodup)
structure Scope where
  messages : List String := []
  times : List String := []
def lookupScoped (table : List (String × Nat)) (scope : List String) (name : String) : Option Nat :=
  if name ∈ scope then table.lookup name else none
def resolveValue (refs : References) (atoms : RuleCoreV9.Atoms) (scope : Scope) : Value → Option FormulaSemanticsV6.Expr
  | .name n => (lookupScoped refs.messages scope.messages n).map FormulaSemanticsV6.Expr.bound
  | .publicName n => (atoms n).map FormulaSemanticsV6.Expr.publicName
  | .truth => some .truth
def resolveAtom (refs : References) (atoms : RuleCoreV9.Atoms) (sigs : RuleCoreV9.Signatures) (scope : Scope) : Atom → Option FormulaSemanticsV6.Formula
  | .boolean b => some (.boolean b)
  | .action name args time => do
    let sig ← sigs name
    if sig.arity != args.length || sig.persistent || sig.kind != .ordinary then none else
      return .action sig (← RuleCoreV9.traverse (resolveValue refs atoms scope) args) (← lookupScoped refs.times scope.times time)
  | .messageEqual a b => do return .messageEqual (← resolveValue refs atoms scope a) (← resolveValue refs atoms scope b)
  | .timeEqual a b => do return .timeEqual (← lookupScoped refs.times scope.times a) (← lookupScoped refs.times scope.times b)
  | .before a b => do return .before (← lookupScoped refs.times scope.times a) (← lookupScoped refs.times scope.times b)
def extend (scope : Scope) (b : Binder) : Scope :=
  if b.time then {scope with times := b.name :: scope.times} else {scope with messages := b.name :: scope.messages}
def binderId (refs : References) (b : Binder) : Option Nat :=
  (if b.time then refs.times else refs.messages).lookup b.name
def bindFormula (all time : Bool) (id : Nat) (body : FormulaSemanticsV6.Formula) : FormulaSemanticsV6.Formula :=
  if time then (if all then .allTime id body else .existsTime id body)
  else (if all then .allMessage id body else .existsMessage id body)
def resolve (refs : References) (atoms : RuleCoreV9.Atoms) (sigs : RuleCoreV9.Signatures) (scope : Scope) : Named → Option FormulaSemanticsV6.Formula
  | .atom a => resolveAtom refs atoms sigs scope a
  | .neg b => do return .neg (← resolve refs atoms sigs scope b)
  | .conj a b => do return .conj (← resolve refs atoms sigs scope a) (← resolve refs atoms sigs scope b)
  | .disj a b => do return .disj (← resolve refs atoms sigs scope a) (← resolve refs atoms sigs scope b)
  | .imp a b => do return .imp (← resolve refs atoms sigs scope a) (← resolve refs atoms sigs scope b)
  | .equiv a b => do return .equiv (← resolve refs atoms sigs scope a) (← resolve refs atoms sigs scope b)
  | .quant all b body => do return bindFormula all b.time (← binderId refs b) (← resolve refs atoms sigs (extend scope b) body)

/-- Relational resolution preserves every connective and binder. Atomic
lookups use explicit scope, injective maps and the common actual signatures. -/
inductive Resolves (refs : References) (atoms : RuleCoreV9.Atoms) (sigs : RuleCoreV9.Signatures) :
    Scope → Named → FormulaSemanticsV6.Formula → Prop where
  | atom : resolveAtom refs atoms sigs scope a = some f → Resolves refs atoms sigs scope (.atom a) f
  | neg : Resolves refs atoms sigs scope b f → Resolves refs atoms sigs scope (.neg b) (.neg f)
  | conj : Resolves refs atoms sigs scope a x → Resolves refs atoms sigs scope b y → Resolves refs atoms sigs scope (.conj a b) (.conj x y)
  | disj : Resolves refs atoms sigs scope a x → Resolves refs atoms sigs scope b y → Resolves refs atoms sigs scope (.disj a b) (.disj x y)
  | imp : Resolves refs atoms sigs scope a x → Resolves refs atoms sigs scope b y → Resolves refs atoms sigs scope (.imp a b) (.imp x y)
  | equiv : Resolves refs atoms sigs scope a x → Resolves refs atoms sigs scope b y → Resolves refs atoms sigs scope (.equiv a b) (.equiv x y)
  | quant : binderId refs b = some idx → Resolves refs atoms sigs (extend scope b) body f →
      Resolves refs atoms sigs scope (.quant all b body) (bindFormula all b.time idx f)
theorem resolve_sound (n : Named) (checked : resolve refs atoms sigs scope n = some f) :
    Resolves refs atoms sigs scope n f := by
  induction n generalizing scope f with
  | atom => exact .atom checked
  | neg b ih =>
    cases h : resolve refs atoms sigs scope b <;> simp [resolve, h] at checked
    next value => subst f; exact .neg (ih h)
  | conj a b ia ib | disj a b ia ib | imp a b ia ib | equiv a b ia ib =>
    cases ha : resolve refs atoms sigs scope a <;> cases hb : resolve refs atoms sigs scope b <;> simp [resolve, ha, hb] at checked
    next x y => subst f; first | exact .conj (ia ha) (ib hb) | exact .disj (ia ha) (ib hb) | exact .imp (ia ha) (ib hb) | exact .equiv (ia ha) (ib hb)
  | quant all b body ih =>
    cases hi : binderId refs b <;> cases hb : resolve refs atoms sigs (extend scope b) body <;> simp [resolve, hi, hb] at checked
    next id value => subst f; exact .quant hi (ih hb)

end SylphTRFormal.FormulaSyntaxV10

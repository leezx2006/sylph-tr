import SylphTRFormal.FullTheoryV10

/-! A manually transcribed, ASCII signing fragment of the pinned Tamarin
reference grammar. Productions are independent of the Python proposer and of
the project grammar judgements. Transcription to the pinned Haskell parser is
NOT verified. In particular this is not a proof of the Tamarin implementation.
Formula precedence follows Formula.hs (not the ambiguous manual EBNF): negation
consumes a fatom; quantification is a fatom; implication associates right. -/
namespace SylphTRFormal.ReferenceSyntaxV11
open SurfaceSyntaxV8
namespace S
abbrev Term := SurfaceSyntaxV8.Term
abbrev Syntax := FormulaSyntaxV10.Syntax
end S

def asciiNameB (s : String) : Bool := match s.toList with
  | [] => false
  | c :: cs => (('a' ≤ c && c ≤ 'z') || ('A' ≤ c && c ≤ 'Z') || ('0' ≤ c && c ≤ '9')) &&
      cs.all (fun x => ('a' ≤ x && x ≤ 'z') || ('A' ≤ x && x ≤ 'Z') || ('0' ≤ x && x ≤ '9') || x == '_')
def nameB (s : String) := asciiNameB s && !(s ∈ ["in", "let", "rule", "diff"])
def variableB (s : String) := nameB s && s != "true"

inductive Term where
  | variable (marker name : String)
  | publicName (name : String)
  | constant (name : String)
  | unary (name : String) (argument : Term)
  | binary (name : String) (left right : Term)
  | ternary (name : String) (first second third : Term)
  deriving DecidableEq, Repr

def sortMarker : VarSort → String | .message => "" | .fresh => "~" | .publicName => "$"
def term : S.Term → Term
  | .variable sort n => .variable (sortMarker sort) n
  | .atom n => .publicName n
  | .truth => .constant "true"
  | .pk k => .unary "pk" (term k)
  | .sign m k => .binary "sign" (term m) (term k)
  | .verify s m k => .ternary "verify" (term s) (term m) (term k)
  | .pair a b => .binary "pair" (term a) (term b)
  | .triple a b c => .binary "pair" (term a) (.binary "pair" (term b) (term c))

inductive TermParses : List String → Term → Prop where
  | variable : variableB n = true → TermParses [sortMarker s ++ n] (.variable (sortMarker s) n)
  | publicName : asciiNameB n = true → TermParses ["'" ++ n ++ "'"] (.publicName n)
  | truth : TermParses ["true"] (.constant "true")
  | unary : n ∈ ["pk", "fst", "snd"] → TermParses xs a →
      TermParses ([n,"("] ++ xs ++ [")"]) (.unary n a)
  | sign : TermParses xs a → TermParses ys b →
      TermParses (["sign","("] ++ xs ++ [","] ++ ys ++ [")"]) (.binary "sign" a b)
  | verify : TermParses xs a → TermParses ys b → TermParses zs c →
      TermParses (["verify","("] ++ xs ++ [","] ++ ys ++ [","] ++ zs ++ [")"]) (.ternary "verify" a b c)
  | pair : TermParses xs a → TermParses ys b →
      TermParses (["<"] ++ xs ++ [","] ++ ys ++ [">"]) (.binary "pair" a b)
  | triple : TermParses xs a → TermParses ys b → TermParses zs c →
      TermParses (["<"] ++ xs ++ [","] ++ ys ++ [","] ++ zs ++ [">"]) (.binary "pair" a (.binary "pair" b c))

def termB : S.Term → Bool
  | .variable _ n => variableB n
  | .atom n => asciiNameB n
  | .truth => true
  | .pk k => termB k
  | .sign a b | .pair a b => termB a && termB b
  | .verify a b c | .triple a b c => termB a && termB b && termB c

theorem term_parses (t : S.Term) (h : termB t = true) : TermParses (termTokens t) (term t) := by
  induction t with
  | «variable» s n =>
    have p := TermParses.variable (s:=s) h
    cases s <;> simpa [termTokens, variableToken, term, sortMarker] using p
  | atom n => exact .publicName h
  | truth => exact .truth
  | pk k ih => exact .unary (by simp) (ih h)
  | sign a b ia ib | pair a b ia ib =>
    simp only [termB, Bool.and_eq_true] at h
    first | exact .sign (ia h.1) (ib h.2) | exact .pair (ia h.1) (ib h.2)
  | verify a b c ia ib ic | triple a b c ia ib ic =>
    simp only [termB, Bool.and_eq_true] at h
    first | exact .verify (ia h.1.1) (ib h.1.2) (ic h.2) | exact .triple (ia h.1.1) (ib h.1.2) (ic h.2)

-- Only delimiter-list infrastructure is shared; element productions are new.
theorem comma_map {R : List String → α → Prop} {Q : List String → β → Prop}
    (f : α → β) (step : ∀ ts a, R ts a → Q ts (f a))
    (h : CommaParses R ts xs) : CommaParses Q ts (xs.map f) := by
  induction h with
  | nil => exact .nil
  | single h => exact .single (step _ _ h)
  | cons h _ ih => exact .cons (step _ _ h) ih

theorem terms_parse (xs : List S.Term) (h : xs.all termB = true) :
    CommaParses TermParses (separated termTokens xs) (xs.map term) := by
  exact comma_map term (fun _ _ h => h) (separated_parses termTokens termB (fun ts t => TermParses ts (term t)) term_parses xs h)

structure Fact where
  persistent : Bool
  name : String
  arguments : List Term
  deriving DecidableEq, Repr
def fact (f : SurfaceSyntaxV8.Fact) : Fact := ⟨f.persistent, f.name, f.arguments.map term⟩
def factHeaderB (persistent : Bool) (name : String) (arity : Nat) :=
  nameB name && (match name.toList with | c::_ => 'A' ≤ c && c ≤ 'Z' | [] => false) &&
  (if name.toUpper ∈ ["FR","IN","OUT","KU","KD","DED"] then
    name ∈ ["Fr","In","Out"] && !persistent && arity == 1 else true)
def factB (f : SurfaceSyntaxV8.Fact) := factHeaderB f.persistent f.name f.arguments.length && f.arguments.all termB
inductive FactParses : List String → Fact → Prop where
  | fact : factHeaderB p n args.length = true → CommaParses TermParses ts args →
      FactParses ((if p then ["!"] else []) ++ [n,"("] ++ ts ++ [")"]) ⟨p,n,args⟩
theorem fact_parses (f : SurfaceSyntaxV8.Fact) (h : factB f = true) : FactParses (factTokens f) (fact f) := by
  simp only [factB, Bool.and_eq_true] at h
  exact .fact (by simpa using h.1) (terms_parse _ h.2)

structure Binding where
  name : String
  value : Term
  deriving DecidableEq, Repr
def binding (b : SurfaceSyntaxV8.Binding) : Binding := ⟨b.name, term b.term⟩
def bindingB (b : SurfaceSyntaxV8.Binding) := variableB b.name && termB b.term
inductive BindingsParse : List String → List Binding → Prop where
  | nil : BindingsParse [] []
  | cons : variableB n = true → TermParses ts v → BindingsParse rest bs →
      BindingsParse ([n,"="] ++ ts ++ rest) (⟨n,v⟩::bs)
theorem bindings_parse (bs : List SurfaceSyntaxV8.Binding) (h : bs.all bindingB = true) :
    BindingsParse (bindingsTokens bs) (bs.map binding) := by
  induction bs with
  | nil => exact .nil
  | cons b bs ih =>
    simp only [List.all_cons, bindingB, Bool.and_eq_true] at h
    exact .cons h.1.1 (term_parses _ h.1.2) (ih h.2)
inductive LetParses : List String → List Binding → Prop where
  | absent : LetParses [] []
  | present : bs ≠ [] → BindingsParse ts bs → LetParses (["let"] ++ ts ++ ["in"]) bs
structure Rule where
  name : String
  bindings : List Binding
  premises : List Fact
  actions : List Fact
  conclusions : List Fact
  deriving DecidableEq, Repr
def rule (r : SurfaceSyntaxV8.Rule) : Rule :=
  ⟨r.name,r.bindings.map binding,r.premises.map fact,r.actions.map fact,r.conclusions.map fact⟩
def ruleB (r : SurfaceSyntaxV8.Rule) := nameB r.name && r.bindings.all bindingB &&
  r.premises.all factB && r.actions.all factB && r.conclusions.all factB
inductive RuleParses : List String → Rule → Prop where
  | rule : nameB r.name = true → LetParses lets r.bindings →
      CommaParses FactParses ps r.premises → CommaParses FactParses acts r.actions →
      CommaParses FactParses cs r.conclusions →
      RuleParses (["rule",r.name,":"] ++ lets ++ ["["] ++ ps ++ ["]","--["] ++ acts ++ ["]->","["] ++ cs ++ ["]"]) r
theorem rule_parses (r : SurfaceSyntaxV8.Rule) (h : ruleB r = true) : RuleParses (ruleTokens r) (rule r) := by
  simp only [ruleB, Bool.and_eq_true] at h
  unfold ruleTokens
  apply RuleParses.rule (r:=rule r) h.1.1.1.1
  · cases e : r.bindings with
    | nil => simp [letTokens, rule, e]; exact .absent
    | cons b bs =>
      simp only [letTokens, rule, e, List.isEmpty_cons, Bool.false_eq_true, ↓reduceIte]
      exact .present (by simp) (bindings_parse _ (by simpa [e] using h.1.1.1.2))
  all_goals apply comma_map fact (fun _ _ h => h)
  · exact separated_parses factTokens factB (fun ts f => FactParses ts (fact f)) fact_parses _ h.1.1.2
  · exact separated_parses factTokens factB (fun ts f => FactParses ts (fact f)) fact_parses _ h.1.2
  · exact separated_parses factTokens factB (fun ts f => FactParses ts (fact f)) fact_parses _ h.2

inductive Atom where
  | boolean (b : Bool)
  | action (fact : Fact) (time : String)
  | equal (a b : Term)
  | timeEqual (a b : String)
  | before (a b : String)
  deriving DecidableEq, Repr
def value : FormulaSyntaxV10.Value → Term
  | .name n => .variable "" n | .publicName n => .publicName n | .truth => .constant "true"
def valueB : FormulaSyntaxV10.Value → Bool
  | .name n => variableB n | .publicName n => asciiNameB n | .truth => true
def atom : FormulaSyntaxV10.Atom → Atom
  | .boolean b => .boolean b
  | .action n args t => .action ⟨false,n,args.map value⟩ t
  | .messageEqual a b => .equal (value a) (value b)
  | .timeEqual a b => .timeEqual a b | .before a b => .before a b
def atomB : FormulaSyntaxV10.Atom → Bool
  | .boolean _ => true
  | .action n args t => factHeaderB false n args.length && args.all valueB && variableB t
  | .messageEqual a b => valueB a && valueB b
  | .timeEqual a b | .before a b => variableB a && variableB b
inductive AtomParses : List String → Atom → Prop where
  | boolean : AtomParses [if b then "T" else "F"] (.boolean b)
  | action : FactParses ts f → variableB t = true → AtomParses (ts ++ ["@","#" ++ t]) (.action f t)
  | equal : TermParses xs a → TermParses ys b → AtomParses (xs ++ ["="] ++ ys) (.equal a b)
  | timeEqual : variableB a = true → variableB b = true → AtomParses ["#" ++ a,"=","#" ++ b] (.timeEqual a b)
  | before : variableB a = true → variableB b = true → AtomParses ["#" ++ a,"<","#" ++ b] (.before a b)
theorem value_parses (v : FormulaSyntaxV10.Value) (h : valueB v = true) :
    TermParses [FormulaSyntaxV10.valueToken v] (value v) := by
  cases v with
  | name n => exact .variable (s:=.message) h
  | publicName n => exact .publicName h
  | truth => exact .truth
theorem atom_parses (a : FormulaSyntaxV10.Atom) (h : atomB a = true) : AtomParses (FormulaSyntaxV10.atomTokens a) (atom a) := by
  cases a with
  | boolean => exact .boolean
  | action n args t =>
    simp only [atomB, Bool.and_eq_true] at h
    have argsParse := comma_map value (fun _ _ h => h) (separated_parses (fun v => [FormulaSyntaxV10.valueToken v]) valueB (fun ts v => TermParses ts (value v)) value_parses args h.1.2)
    have fp := FactParses.fact (p:=false) (n:=n) (by simpa using h.1.1) argsParse
    simpa [FormulaSyntaxV10.atomTokens, atom, List.append_assoc] using AtomParses.action fp h.2
  | messageEqual a b => simp only [atomB, Bool.and_eq_true] at h; exact .equal (value_parses a h.1) (value_parses b h.2)
  | timeEqual => simp only [atomB, Bool.and_eq_true] at h; exact .timeEqual h.1 h.2
  | before => simp only [atomB, Bool.and_eq_true] at h; exact .before h.1 h.2

structure Binder where
  node : Bool
  name : String
  deriving DecidableEq, Repr
def binder (b : FormulaSyntaxV10.Binder) : Binder := ⟨b.time,b.name⟩
def binderToken (b : Binder) := (if b.node then "#" else "") ++ b.name
/- Formula.hs tries negation before fatom; Token.hs spells `not` using
symbol_, without an identifier boundary. F/T use reserved-word boundaries.
These contextual guards deliberately do NOT ban the same names inside fact
arguments, on the right of equality, or in rule terms. -/
def atomHeadB : Atom → Bool
  | .equal (.variable "" n) _ => !n.startsWith "not" && n != "T" && n != "F"
  | .action f _ => f.name != "T" && f.name != "F"
  | _ => true
inductive Formula where
  | atom (a : Atom)
  | neg (f : Formula)
  | conj (a b : Formula) | disj (a b : Formula) | imp (a b : Formula) | equiv (a b : Formula)
  | quant (all : Bool) (binder : Binder) (body : Formula)
  deriving DecidableEq, Repr
def formula : FormulaSyntaxV10.Named → Formula
  | .atom a => .atom (atom a) | .neg b => .neg (formula b)
  | .conj a b => .conj (formula a) (formula b) | .disj a b => .disj (formula a) (formula b)
  | .imp a b => .imp (formula a) (formula b) | .equiv a b => .equiv (formula a) (formula b)
  | .quant all b f => .quant all (binder b) (formula f)
inductive FormulaParses : Nat → List String → Formula → Prop where
  | atom : atomHeadB a = true → AtomParses ts a → FormulaParses 5 ts (.atom a)
  | parens : FormulaParses 0 ts f → FormulaParses 5 (["("] ++ ts ++ [")"]) f
  | quant : bs ≠ [] → (∀ b ∈ bs, variableB b.name = true) → FormulaParses 0 ts f →
      FormulaParses 5 ([if all then "All" else "Ex"] ++ bs.map binderToken ++ ["."] ++ ts) (bs.foldr (Formula.quant all) f)
  | lift : n < 5 → FormulaParses (n+1) ts f → FormulaParses n ts f
  | neg : FormulaParses 5 ts f → FormulaParses 4 (["not"] ++ ts) (.neg f)
  | conj : FormulaParses 3 xs a → FormulaParses 4 ys b → FormulaParses 3 (xs ++ ["&"] ++ ys) (.conj a b)
  | disj : FormulaParses 2 xs a → FormulaParses 3 ys b → FormulaParses 2 (xs ++ ["|"] ++ ys) (.disj a b)
  | imp : FormulaParses 2 xs a → FormulaParses 1 ys b → FormulaParses 1 (xs ++ ["==>"] ++ ys) (.imp a b)
  | equiv : FormulaParses 1 xs a → FormulaParses 1 ys b → FormulaParses 0 (xs ++ ["<=>"] ++ ys) (.equiv a b)

theorem promote (h : FormulaParses 5 ts f) : FormulaParses 0 ts f :=
  .lift (by decide) (.lift (by decide) (.lift (by decide) (.lift (by decide) (.lift (by decide) h))))
theorem negation_argument (h : FormulaParses 4 ts f) (noNot : ts.head? ≠ some "not") : FormulaParses 5 ts f := by
  cases h with
  | lift _ p => exact p
  | neg p => simp at noNot

def extraFormulaB : S.Syntax → Bool
  | .atom a => atomB a && atomHeadB (atom a)
  | .parens b | .lift _ b => extraFormulaB b
  | .neg b => extraFormulaB b && decide ((FormulaSyntaxV10.tokens b).head? ≠ some "not")
  | .conj a b | .disj a b | .imp a b | .equiv a b => extraFormulaB a && extraFormulaB b
  | .quant _ bs b => extraFormulaB b && bs.all (fun x => variableB x.name)

theorem formula_quantify (all : Bool) (bs : List FormulaSyntaxV10.Binder) (f : FormulaSyntaxV10.Named) :
    formula (FormulaSyntaxV10.quantify all bs f) = (bs.map binder).foldr (Formula.quant all) (formula f) := by
  induction bs <;> simp_all [FormulaSyntaxV10.quantify, formula]

theorem formula_parses (s : S.Syntax) (valid : FormulaSyntaxV10.validB s = true) (extra : extraFormulaB s = true) :
    FormulaParses (FormulaSyntaxV10.level s) (FormulaSyntaxV10.tokens s) (formula (FormulaSyntaxV10.named s)) := by
  induction s with
  | atom a =>
    simp only [extraFormulaB, Bool.and_eq_true] at extra
    exact .atom extra.2 (atom_parses a extra.1)
  | parens b ih =>
    simp only [FormulaSyntaxV10.validB, Bool.and_eq_true, beq_iff_eq] at valid
    exact .parens (valid.2 ▸ ih valid.1 extra)
  | lift n b ih =>
    simp only [FormulaSyntaxV10.validB, Bool.and_eq_true, decide_eq_true_eq, beq_iff_eq] at valid
    exact .lift valid.1.2 (valid.2 ▸ ih valid.1.1 extra)
  | neg b ih =>
    simp only [FormulaSyntaxV10.validB, Bool.and_eq_true, beq_iff_eq] at valid
    simp only [extraFormulaB, Bool.and_eq_true, decide_eq_true_eq] at extra
    exact .neg (negation_argument (valid.2 ▸ ih valid.1 extra.1) extra.2)
  | conj a b ia ib | disj a b ia ib | imp a b ia ib | equiv a b ia ib =>
    simp only [FormulaSyntaxV10.validB, Bool.and_eq_true, beq_iff_eq] at valid
    simp only [extraFormulaB, Bool.and_eq_true] at extra
    first
    | exact .conj (valid.1.2 ▸ ia valid.1.1.1 extra.1) (valid.2 ▸ ib valid.1.1.2 extra.2)
    | exact .disj (valid.1.2 ▸ ia valid.1.1.1 extra.1) (valid.2 ▸ ib valid.1.1.2 extra.2)
    | exact .imp (valid.1.2 ▸ ia valid.1.1.1 extra.1) (valid.2 ▸ ib valid.1.1.2 extra.2)
    | exact .equiv (valid.1.2 ▸ ia valid.1.1.1 extra.1) (valid.2 ▸ ib valid.1.1.2 extra.2)
  | quant all bs b ih =>
    simp only [FormulaSyntaxV10.validB, Bool.and_eq_true, beq_iff_eq] at valid
    simp only [extraFormulaB, Bool.and_eq_true] at extra
    have nonempty : bs.map binder ≠ [] := by intro h; have : bs = [] := List.map_eq_nil_iff.mp h; subst bs; simp at valid
    have names : ∀ x ∈ bs.map binder, variableB x.name = true := by
      intro x hx; obtain ⟨b,hb,rfl⟩ := List.mem_map.mp hx; exact List.all_eq_true.mp extra.2 b hb
    have p := promote (FormulaParses.quant (all:=all) nonempty names (valid.1.1.2 ▸ ih valid.1.1.1 extra.1))
    have bt : binderToken ∘ binder = FormulaSyntaxV10.binderToken := by funext x; rfl
    simpa only [FormulaSyntaxV10.level, FormulaSyntaxV10.tokens, FormulaSyntaxV10.named, formula_quantify, List.map_map, bt] using p

inductive Declaration where
  | rule (r : Rule)
  | restriction (name : String) (body : Formula)
  | lemma (name : String) (mode : FullTheoryV10.Mode) (body : Formula)
  deriving DecidableEq, Repr
def declaration : FullTheoryV10.Declaration → Declaration
  | .rule r => .rule (rule r)
  | .restriction n f => .restriction n (formula (FormulaSyntaxV10.named f))
  | .lemma n m f => .lemma n m (formula (FormulaSyntaxV10.named f))
def declarationB : FullTheoryV10.Declaration → Bool
  | .rule r => ruleB r
  | .restriction n f | .lemma n _ f => nameB n && extraFormulaB f
inductive DeclarationParses : List String → Declaration → Prop where
  | rule : RuleParses ts r → DeclarationParses ts (.rule r)
  | restriction : nameB n = true → FormulaParses 0 ts f → DeclarationParses (["restriction",n,":","\""] ++ ts ++ ["\""]) (.restriction n f)
  | lemma : nameB n = true → FormulaParses 0 ts f → DeclarationParses (["lemma",n,":"] ++ FullTheoryV10.modeTokens m ++ ["\""] ++ ts ++ ["\""]) (.lemma n m f)
theorem declaration_parses (d : FullTheoryV10.Declaration) (v : FullTheoryV10.declarationB d = true) (h : declarationB d = true) :
    DeclarationParses (FullTheoryV10.declarationTokens d) (declaration d) := by
  cases d with
  | rule r => exact .rule (rule_parses r h)
  | restriction n f | lemma n m f =>
    simp only [FullTheoryV10.declarationB, Bool.and_eq_true, beq_iff_eq] at v
    simp only [declarationB, Bool.and_eq_true] at h
    first | exact .restriction h.1 (v.2 ▸ formula_parses f v.1.2 h.2) | exact .lemma h.1 (v.2 ▸ formula_parses f v.1.2 h.2)
inductive DeclarationsParse : List String → List Declaration → Prop where
  | nil : DeclarationsParse [] []
  | cons : DeclarationParses xs d → DeclarationsParse ys ds → DeclarationsParse (xs ++ ys) (d::ds)
theorem declarations_parse (ds : List FullTheoryV10.Declaration) (v : ds.all FullTheoryV10.declarationB = true) (h : ds.all declarationB = true) :
    DeclarationsParse (ds.flatMap FullTheoryV10.declarationTokens) (ds.map declaration) := by
  induction ds with
  | nil => exact .nil
  | cons d ds ih =>
    simp only [List.all_cons, Bool.and_eq_true] at v h
    exact .cons (declaration_parses d v.1 h.1) (ih v.2 h.2)
structure Theory where
  name : String
  declarations : List Declaration
  deriving DecidableEq, Repr
def theory (t : FullTheoryV10.Theory) : Theory := ⟨t.name,t.declarations.map declaration⟩
def bridgeB (t : FullTheoryV10.Theory) := nameB t.name && t.declarations.all declarationB
inductive TheoryParses : List String → Theory → Prop where
  | signing : nameB n = true → DeclarationsParse ds decls →
      TheoryParses (["theory",n,"begin","builtins",":","signing"] ++ ds ++ ["end"]) ⟨n,decls⟩
theorem theory_parses (v : FullTheoryV10.theoryB t = true) (h : bridgeB t = true) :
    TheoryParses (FullTheoryV10.theoryTokens t) (theory t) := by
  simp only [FullTheoryV10.theoryB, bridgeB, Bool.and_eq_true] at v h
  exact .signing h.1 (declarations_parse _ v.1.2 h.2)
def RawReferenceParses (raw : String) (t : Theory) : Prop := ∃ ts, Lexes raw.toList ts ∧ TheoryParses ts t
theorem checked_reference (whole : FullTheoryV10.chunkCertificateB raw chunks tail t = true) (side : bridgeB t = true) :
    RawReferenceParses raw (theory t) := by
  have v : FullTheoryV10.theoryB t = true := by
    simp only [FullTheoryV10.chunkCertificateB, Bool.and_eq_true] at whole; exact whole.1.1.1.1
  have chars := FullTheoryV10.checked_chunk_characters whole
  have lex : Lexes raw.toList (FullTheoryV10.theoryTokens t) := by
    simp only [FullTheoryV10.chunkCertificateB, Bool.and_eq_true, beq_iff_eq] at whole
    rw [chars, ← whole.2]
    exact FullTheoryV10.token_run_finish (FullTheoryV10.chunks_run chunks whole.1.1.2) whole.1.2
  exact ⟨_,lex,theory_parses v side⟩
end SylphTRFormal.ReferenceSyntaxV11

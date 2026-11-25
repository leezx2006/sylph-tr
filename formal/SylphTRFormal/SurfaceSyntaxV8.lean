import SylphTRFormal.MessageTheoryV4

/-! Proof-carrying parsing for an explicitly restricted Tamarin 1.12-style
constructor/rule grammar. Grammar judgements below are inductive productions,
not aliases for a Python parser or equalities with a serializer. A proposed
syntax tree is untrusted: every raw character must be accounted for by tokens
and ASCII whitespace. This module does NOT define full official semantics,
formula parsing, let expansion, name resolution, or equational adequacy. -/
namespace SylphTRFormal.SurfaceSyntaxV8

def letter (c : Char) : Bool := ('a' ≤ c && c ≤ 'z') || ('A' ≤ c && c ≤ 'Z')
def identifierB (name : String) : Bool := match name.toList with
  | [] => false
  | first :: rest => letter first && rest.all (fun c => letter c || ('0' ≤ c && c ≤ '9') || c == '_')
def whitespaceB (text : String) : Bool := text.toList.all (fun c => c == ' ' || c == '\t' || c == '\n' || c == '\r')

inductive VarSort where
  | message
  | fresh
  | publicName
  deriving DecidableEq, Repr
inductive Term where
  | variable (sort : VarSort) (name : String)
  | atom (name : String)
  | truth
  | pk (key : Term)
  | sign (message key : Term)
  | verify (signature message key : Term)
  | pair (left right : Term)
  | triple (first second third : Term)
  deriving DecidableEq, Repr

def variableToken : VarSort → String → String
  | .message, name => name
  | .fresh, name => "~" ++ name
  | .publicName, name => "$" ++ name
def variableB (name : String) : Bool := identifierB name && name != "true" && name != "false" && name != "let" && name != "in" && name != "rule"
def termB : Term → Bool
  | .variable _ name => variableB name
  | .atom name => identifierB name
  | .truth => true
  | .pk key => termB key
  | .sign a b | .pair a b => termB a && termB b
  | .verify a b c | .triple a b c => termB a && termB b && termB c
def termTokens : Term → List String
  | .variable sort name => [variableToken sort name]
  | .atom name => ["'" ++ name ++ "'"]
  | .truth => ["true"]
  | .pk key => ["pk", "("] ++ termTokens key ++ [")"]
  | .sign a b => ["sign", "("] ++ termTokens a ++ [","] ++ termTokens b ++ [")"]
  | .verify a b c => ["verify", "("] ++ termTokens a ++ [","] ++ termTokens b ++ [","] ++ termTokens c ++ [")"]
  | .pair a b => ["<"] ++ termTokens a ++ [","] ++ termTokens b ++ [">"]
  | .triple a b c => ["<"] ++ termTokens a ++ [","] ++ termTokens b ++ [","] ++ termTokens c ++ [">"]

inductive TermParses : List String → Term → Prop where
  | variable (valid : variableB name = true) : TermParses [variableToken sort name] (.variable sort name)
  | atom (valid : identifierB name = true) : TermParses ["'" ++ name ++ "'"] (.atom name)
  | truth : TermParses ["true"] .truth
  | pk : TermParses tokens key → TermParses (["pk", "("] ++ tokens ++ [")"]) (.pk key)
  | sign : TermParses left a → TermParses right b → TermParses (["sign", "("] ++ left ++ [","] ++ right ++ [")"]) (.sign a b)
  | verify : TermParses first a → TermParses second b → TermParses third c → TermParses (["verify", "("] ++ first ++ [","] ++ second ++ [","] ++ third ++ [")"]) (.verify a b c)
  | pair : TermParses left a → TermParses right b → TermParses (["<"] ++ left ++ [","] ++ right ++ [">"]) (.pair a b)
  | triple : TermParses first a → TermParses second b → TermParses third c → TermParses (["<"] ++ first ++ [","] ++ second ++ [","] ++ third ++ [">"]) (.triple a b c)

theorem term_parses (term : Term) (valid : termB term = true) : TermParses (termTokens term) term := by
  induction term with
  | «variable» sort name => exact .variable valid
  | atom name => exact .atom valid
  | truth => exact .truth
  | pk key ih => exact .pk (ih valid)
  | sign a b ha hb => simp only [termB, Bool.and_eq_true] at valid; exact .sign (ha valid.1) (hb valid.2)
  | pair a b ha hb => simp only [termB, Bool.and_eq_true] at valid; exact .pair (ha valid.1) (hb valid.2)
  | verify a b c ha hb hc => simp only [termB, Bool.and_eq_true] at valid; exact .verify (ha valid.1.1) (hb valid.1.2) (hc valid.2)
  | triple a b c ha hb hc => simp only [termB, Bool.and_eq_true] at valid; exact .triple (ha valid.1.1) (hb valid.1.2) (hc valid.2)

def denote (variables : VarSort → String → MessageTheoryV4.Term) (atoms : String → Nat) : Term → MessageTheoryV4.Term
  | .variable sort name => variables sort name
  | .atom name => .publicName (atoms name)
  | .truth => .truth
  | .pk key => .pk (denote variables atoms key)
  | .sign a b => .sign (denote variables atoms a) (denote variables atoms b)
  | .verify a b c => .verify (denote variables atoms a) (denote variables atoms b) (denote variables atoms c)
  | .pair a b => .pair (denote variables atoms a) (denote variables atoms b)
  | .triple a b c => .pair (denote variables atoms a) (.pair (denote variables atoms b) (denote variables atoms c))

/-- Independent compositional token meaning; no equality-modulo-E assumption. -/
inductive Meaning (variables : VarSort → String → MessageTheoryV4.Term) (atoms : String → Nat) : List String → MessageTheoryV4.Term → Prop where
  | variable (valid : variableB name = true) : Meaning variables atoms [variableToken sort name] (variables sort name)
  | atom (valid : identifierB name = true) : Meaning variables atoms ["'" ++ name ++ "'"] (.publicName (atoms name))
  | truth : Meaning variables atoms ["true"] .truth
  | pk : Meaning variables atoms xs a → Meaning variables atoms (["pk", "("] ++ xs ++ [")"]) (.pk a)
  | sign : Meaning variables atoms xs a → Meaning variables atoms ys b → Meaning variables atoms (["sign", "("] ++ xs ++ [","] ++ ys ++ [")"]) (.sign a b)
  | verify : Meaning variables atoms xs a → Meaning variables atoms ys b → Meaning variables atoms zs c → Meaning variables atoms (["verify", "("] ++ xs ++ [","] ++ ys ++ [","] ++ zs ++ [")"]) (.verify a b c)
  | pair : Meaning variables atoms xs a → Meaning variables atoms ys b → Meaning variables atoms (["<"] ++ xs ++ [","] ++ ys ++ [">"]) (.pair a b)
  | triple : Meaning variables atoms xs a → Meaning variables atoms ys b → Meaning variables atoms zs c → Meaning variables atoms (["<"] ++ xs ++ [","] ++ ys ++ [","] ++ zs ++ [">"]) (.pair a (.pair b c))

theorem parsed_meaning (parsed : TermParses tokens term) :
    Meaning variables atoms tokens (denote variables atoms term) := by
  induction parsed with
  | «variable» valid => exact .variable valid
  | atom valid => exact .atom valid
  | truth => exact .truth
  | pk _ ih => exact .pk ih
  | sign _ _ ih₁ ih₂ => exact .sign ih₁ ih₂
  | verify _ _ _ ih₁ ih₂ ih₃ => exact .verify ih₁ ih₂ ih₃
  | pair _ _ ih₁ ih₂ => exact .pair ih₁ ih₂
  | triple _ _ _ ih₁ ih₂ ih₃ => exact .triple ih₁ ih₂ ih₃

def separated (encode : α → List String) : List α → List String
  | [] => []
  | [head] => encode head
  | head :: rest => encode head ++ [","] ++ separated encode rest
inductive CommaParses (parse : List String → α → Prop) : List String → List α → Prop where
  | nil : CommaParses parse [] []
  | single : parse tokens item → CommaParses parse tokens [item]
  | cons : parse left head → CommaParses parse right (next :: rest) →
      CommaParses parse (left ++ [","] ++ right) (head :: next :: rest)
theorem separated_parses (encode : α → List String) (validB : α → Bool)
    (parse : List String → α → Prop) (sound : ∀ item, validB item = true → parse (encode item) item)
    (items : List α) (valid : items.all validB = true) : CommaParses parse (separated encode items) items := by
  induction items with
  | nil => exact .nil
  | cons head rest ih =>
    simp only [List.all_cons, Bool.and_eq_true] at valid
    cases rest with
    | nil => exact .single (sound head valid.1)
    | cons next tail => exact .cons (sound head valid.1) (ih valid.2)

structure Fact where
  name : String
  persistent : Bool
  arguments : List Term
  deriving DecidableEq, Repr
def factNameB (name : String) : Bool := identifierB name && match name.toList with
  | first :: _ => 'A' ≤ first && first ≤ 'Z'
  | [] => false
def factB (fact : Fact) := factNameB fact.name && fact.arguments.all termB
def factTokens (fact : Fact) := (if fact.persistent then ["!"] else []) ++ [fact.name, "("] ++ separated termTokens fact.arguments ++ [")"]
inductive FactParses : List String → Fact → Prop where
  | fact (name : factNameB fact.name = true)
      (arguments : CommaParses TermParses tokens fact.arguments) :
      FactParses ((if fact.persistent then ["!"] else []) ++ [fact.name, "("] ++ tokens ++ [")"]) fact
theorem fact_parses (fact : Fact) (valid : factB fact = true) : FactParses (factTokens fact) fact := by
  simp only [factB, Bool.and_eq_true] at valid
  exact .fact valid.1 (separated_parses termTokens termB TermParses term_parses fact.arguments valid.2)

structure Binding where
  name : String
  term : Term
  deriving DecidableEq, Repr
def bindingB (binding : Binding) := variableB binding.name && termB binding.term
def bindingTokens (binding : Binding) := [binding.name, "="] ++ termTokens binding.term
inductive BindingsParse : List String → List Binding → Prop where
  | nil : BindingsParse [] []
  | cons (name : variableB binding.name = true) (term : TermParses tokens binding.term)
      (tail : BindingsParse rest bindings) : BindingsParse ([binding.name, "="] ++ tokens ++ rest) (binding :: bindings)
def bindingsTokens (bindings : List Binding) := bindings.flatMap bindingTokens
theorem bindings_parse (bindings : List Binding) (valid : bindings.all bindingB = true) : BindingsParse (bindingsTokens bindings) bindings := by
  induction bindings with
  | nil => exact .nil
  | cons head rest ih =>
    simp only [List.all_cons, bindingB, Bool.and_eq_true] at valid
    exact .cons valid.1.1 (term_parses head.term valid.1.2) (ih valid.2)

structure Rule where
  name : String
  bindings : List Binding
  premises : List Fact
  actions : List Fact
  conclusions : List Fact
  deriving DecidableEq, Repr
def ruleB (rule : Rule) := identifierB rule.name && rule.bindings.all bindingB &&
  rule.premises.all factB && rule.actions.all factB && rule.conclusions.all factB
def letTokens (bindings : List Binding) := if bindings.isEmpty then [] else ["let"] ++ bindingsTokens bindings ++ ["in"]
def ruleTokens (rule : Rule) := ["rule", rule.name, ":"] ++ letTokens rule.bindings ++
  ["["] ++ separated factTokens rule.premises ++ ["]", "--["] ++
  separated factTokens rule.actions ++ ["]->", "["] ++ separated factTokens rule.conclusions ++ ["]"]
inductive LetParses : List String → List Binding → Prop where
  | absent : LetParses [] []
  | present (nonempty : bindings ≠ []) (valid : BindingsParse tokens bindings) : LetParses (["let"] ++ tokens ++ ["in"]) bindings
inductive RuleParses : List String → Rule → Prop where
  | rule (name : identifierB rule.name = true) (bindings : LetParses lets rule.bindings)
      (premises : CommaParses FactParses pre rule.premises)
      (actions : CommaParses FactParses act rule.actions)
      (conclusions : CommaParses FactParses post rule.conclusions) :
      RuleParses (["rule", rule.name, ":"] ++ lets ++ ["["] ++ pre ++ ["]", "--["] ++ act ++ ["]->", "["] ++ post ++ ["]"]) rule
theorem rule_parses (rule : Rule) (valid : ruleB rule = true) : RuleParses (ruleTokens rule) rule := by
  simp only [ruleB, Bool.and_eq_true] at valid
  apply RuleParses.rule valid.1.1.1.1
  · cases h : rule.bindings with
    | nil => simp only [letTokens, h, List.isEmpty_nil, ↓reduceIte]; exact .absent
    | cons head tail =>
      simp only [letTokens, h, List.isEmpty_cons, Bool.false_eq_true, ↓reduceIte]
      exact .present (by simp) (bindings_parse _ (by simpa [h] using valid.1.1.1.2))
  · exact separated_parses factTokens factB FactParses fact_parses _ valid.1.1.2
  · exact separated_parses factTokens factB FactParses fact_parses _ valid.1.2
  · exact separated_parses factTokens factB FactParses fact_parses _ valid.2

/-- Certificate pieces retain every raw character, including all whitespace.
Token boundaries are restricted to the grammar's complete keyword/identifier,
quoted-identifier, marked-variable and punctuation spellings. No comments,
escapes, macros or Unicode identifiers are silently discarded. -/
structure Piece where
  whitespace : String
  token : String
  deriving DecidableEq, Repr
def rawPieces (pieces : List Piece) (tail : String) : List Char :=
  (pieces.flatMap (fun p => p.whitespace.toList ++ p.token.toList)) ++ tail.toList
def wordChar (c : Char) : Bool := letter c || ('0' ≤ c && c ≤ '9') || c == '_'
def boundaryB (previous trivia token : String) : Bool :=
  match previous.toList.reverse, token.toList with
  | last :: _, first :: _ => !(wordChar last && wordChar first) || !trivia.isEmpty
  | _, _ => true

def piecesB (previous : String) : List Piece → Bool
  | [] => true
  | head :: rest => whitespaceB head.whitespace && boundaryB previous head.whitespace head.token && piecesB head.token rest

def rawString (pieces : List Piece) (tail : String) : String :=
  pieces.foldr (fun p rest => p.whitespace ++ p.token ++ rest) tail

theorem rawString_chars (pieces : List Piece) (tail : String) :
    (rawString pieces tail).toList = rawPieces pieces tail := by
  induction pieces with
  | nil => simp [rawString, rawPieces]
  | cons head rest ih =>
    simpa [rawString, rawPieces, String.toList_append, List.append_assoc] using (congrArg (fun xs => head.whitespace.toList ++ head.token.toList ++ xs) ih)

def lexicalB (raw : String) (pieces : List Piece) (tail : String) (tokens : List String) : Bool :=
  (raw == rawString pieces tail) && piecesB "" pieces &&
  whitespaceB tail && (pieces.map Piece.token == tokens)
inductive LexesFrom : String → List Char → List String → Prop where
  | tail (spaces : whitespaceB tail = true) : LexesFrom previous tail.toList []
  | token (spaces : whitespaceB trivia = true)
      (boundary : boundaryB previous trivia token = true) (rest : LexesFrom token raw tokens) :
      LexesFrom previous (trivia.toList ++ token.toList ++ raw) (token :: tokens)
abbrev Lexes := LexesFrom ""

theorem pieces_lex (pieces : List Piece) (tail : String)
    (valid : piecesB previous pieces = true) (trailing : whitespaceB tail = true) :
    LexesFrom previous (rawPieces pieces tail) (pieces.map Piece.token) := by
  induction pieces generalizing previous with
  | nil => exact .tail trailing
  | cons head rest ih =>
    simp only [piecesB, Bool.and_eq_true] at valid
    simpa [rawPieces, List.append_assoc] using (LexesFrom.token valid.1.1 valid.1.2 (ih valid.2))

theorem lexical_sound (accepted : lexicalB raw pieces tail tokens = true) : Lexes raw.toList tokens := by
  simp only [lexicalB, Bool.and_eq_true, beq_iff_eq] at accepted
  rw [accepted.1.1.1, rawString_chars, ← accepted.2]
  exact pieces_lex pieces tail accepted.1.1.2 accepted.1.2

def ruleCertificateB (raw : String) (pieces : List Piece) (tail : String) (rule : Rule) : Bool :=
  ruleB rule && lexicalB raw pieces tail (ruleTokens rule)

/-- A proof-oriented evaluation route for the same existing predicate.
Avoids recomputing long UTF-8 concatenations; no acceptance condition changes. -/
theorem rule_certificate_of_parts (valid : ruleB rule = true)
    (characters : raw.toList = rawPieces pieces tail)
    (lexical : piecesB "" pieces = true) (trailing : whitespaceB tail = true)
    (tokens : pieces.map Piece.token = ruleTokens rule) :
    ruleCertificateB raw pieces tail rule = true := by
  simp only [ruleCertificateB, lexicalB, Bool.and_eq_true, beq_iff_eq]
  refine ⟨valid, ⟨⟨⟨?_, lexical⟩, trailing⟩, tokens⟩⟩
  apply String.toList_inj.mp
  rw [rawString_chars]
  exact characters
def RawRuleParses (raw : String) (rule : Rule) : Prop :=
  ∃ tokens, Lexes raw.toList tokens ∧ RuleParses tokens rule
theorem checked_rule_syntax (accepted : ruleCertificateB raw pieces tail rule = true) : RawRuleParses raw rule := by
  simp only [ruleCertificateB, Bool.and_eq_true] at accepted
  exact ⟨ruleTokens rule, lexical_sound accepted.2, rule_parses rule accepted.1⟩

def termCertificateB (raw : String) (pieces : List Piece) (tail : String) (term : Term) : Bool :=
  termB term && lexicalB raw pieces tail (termTokens term)

theorem term_certificate_of_parts (valid : termB term = true)
    (characters : raw.toList = rawPieces pieces tail)
    (lexical : piecesB "" pieces = true) (trailing : whitespaceB tail = true)
    (tokens : pieces.map Piece.token = termTokens term) :
    termCertificateB raw pieces tail term = true := by
  simp only [termCertificateB, lexicalB, Bool.and_eq_true, beq_iff_eq]
  refine ⟨valid, ⟨⟨⟨?_, lexical⟩, trailing⟩, tokens⟩⟩
  apply String.toList_inj.mp
  rw [rawString_chars]
  exact characters
theorem checked_term_meaning (accepted : termCertificateB raw pieces tail term = true) :
    ∃ tokens, Lexes raw.toList tokens ∧ TermParses tokens term ∧
      Meaning variables atoms tokens (denote variables atoms term) := by
  simp only [termCertificateB, Bool.and_eq_true] at accepted
  exact ⟨termTokens term, lexical_sound accepted.2, term_parses term accepted.1,
    parsed_meaning (term_parses term accepted.1)⟩

end SylphTRFormal.SurfaceSyntaxV8

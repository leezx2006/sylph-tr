import SylphTRFormal.FormulaSyntaxV10

/-! Whole-text grammar certificates for a closed signing theory subset.
The theorem covers a single complete character stream, not independently
trusted declaration spans. Official grammar inclusion remains an obligation. -/
namespace SylphTRFormal.FullTheoryV10
open SurfaceSyntaxV8

inductive Mode where
  | implicitAll
  | explicitAll
  | existsTrace
  deriving DecidableEq, Repr
def modeTokens : Mode → List String
  | .implicitAll => []
  | .explicitAll => ["all-traces"]
  | .existsTrace => ["exists-trace"]

inductive Declaration where
  | rule (value : Rule)
  | restriction (name : String) (body : FormulaSyntaxV10.Syntax)
  | lemma (name : String) (mode : Mode) (body : FormulaSyntaxV10.Syntax)
  deriving DecidableEq, Repr
def declarationName : Declaration → String
  | .rule r => r.name
  | .restriction n _ | .lemma n _ _ => n
def declarationB : Declaration → Bool
  | .rule r => ruleB r
  | .restriction n f | .lemma n _ f => identifierB n && FormulaSyntaxV10.validB f && FormulaSyntaxV10.level f == 0
def declarationTokens : Declaration → List String
  | .rule r => ruleTokens r
  | .restriction n f => ["restriction", n, ":", "\""] ++ FormulaSyntaxV10.tokens f ++ ["\""]
  | .lemma n mode f => ["lemma", n, ":"] ++ modeTokens mode ++ ["\""] ++ FormulaSyntaxV10.tokens f ++ ["\""]

inductive DeclarationParses : List String → Declaration → Prop where
  | rule : RuleParses ts r → DeclarationParses ts (.rule r)
  | restriction : identifierB n = true → FormulaSyntaxV10.Parses 0 ts (FormulaSyntaxV10.named f) →
      DeclarationParses (["restriction", n, ":", "\""] ++ ts ++ ["\""]) (.restriction n f)
  | lemma : identifierB n = true → FormulaSyntaxV10.Parses 0 ts (FormulaSyntaxV10.named f) →
      DeclarationParses (["lemma", n, ":"] ++ modeTokens mode ++ ["\""] ++ ts ++ ["\""]) (.lemma n mode f)

theorem declaration_parses (d : Declaration) (valid : declarationB d = true) :
    DeclarationParses (declarationTokens d) d := by
  cases d with
  | rule r => exact .rule (rule_parses r valid)
  | restriction n f =>
    simp only [declarationB, Bool.and_eq_true, beq_iff_eq] at valid
    exact .restriction valid.1.1 (valid.2 ▸ FormulaSyntaxV10.syntax_parses f valid.1.2)
  | lemma n m f =>
    simp only [declarationB, Bool.and_eq_true, beq_iff_eq] at valid
    exact .lemma valid.1.1 (valid.2 ▸ FormulaSyntaxV10.syntax_parses f valid.1.2)

inductive DeclarationsParse : List String → List Declaration → Prop where
  | nil : DeclarationsParse [] []
  | cons : DeclarationParses xs d → DeclarationsParse ys ds → DeclarationsParse (xs ++ ys) (d :: ds)
theorem declarations_parse (ds : List Declaration) (valid : ds.all declarationB = true) :
    DeclarationsParse (ds.flatMap declarationTokens) ds := by
  induction ds with
  | nil => exact .nil
  | cons d rest ih =>
    simp only [List.all_cons, Bool.and_eq_true] at valid
    exact .cons (declaration_parses d valid.1) (ih valid.2)

structure Theory where
  name : String
  declarations : List Declaration
  deriving DecidableEq, Repr
def theoryB (t : Theory) : Bool := identifierB t.name && t.declarations.all declarationB &&
  decide (t.declarations.map declarationName).Nodup
def theoryTokens (t : Theory) := ["theory", t.name, "begin", "builtins", ":", "signing"] ++
  t.declarations.flatMap declarationTokens ++ ["end"]
inductive TheoryParses : List String → Theory → Prop where
  | signing : identifierB t.name = true → DeclarationsParse ds t.declarations →
      (t.declarations.map declarationName).Nodup →
      TheoryParses (["theory", t.name, "begin", "builtins", ":", "signing"] ++ ds ++ ["end"]) t
theorem theory_parses (checked : theoryB t = true) : TheoryParses (theoryTokens t) t := by
  simp only [theoryB, Bool.and_eq_true, decide_eq_true_eq] at checked
  exact .signing checked.1.1 (declarations_parse _ checked.1.2) checked.2

def certificateB (raw : String) (pieces : List Piece) (tail : String) (theory : Theory) : Bool :=
  theoryB theory && lexicalB raw pieces tail (theoryTokens theory)
def RawTheoryParses (raw : String) (theory : Theory) : Prop :=
  ∃ ts, Lexes raw.toList ts ∧ TheoryParses ts theory
theorem checked_theory (checked : certificateB raw pieces tail theory = true) : RawTheoryParses raw theory := by
  simp only [certificateB, Bool.and_eq_true] at checked
  exact ⟨theoryTokens theory, lexical_sound checked.2, theory_parses checked.1⟩
theorem checked_character_coverage (checked : certificateB raw pieces tail theory = true) :
    raw.toList = rawPieces pieces tail := by
  simp only [certificateB, lexicalB, Bool.and_eq_true, beq_iff_eq] at checked
  rw [checked.2.1.1.1, rawString_chars]

/- Whole-string right folds repeat long suffixes during kernel reduction.
Small independently checked lexical chunks compose into the SAME character
grammar. These chunks are checked against the full raw string, not trusted spans. -/
inductive TokenRun : String → List Char → List String → String → Prop where
  | nil : TokenRun previous [] [] previous
  | cons : whitespaceB trivia = true → boundaryB previous trivia token = true →
      TokenRun token rest tokens last →
      TokenRun previous (trivia.toList ++ token.toList ++ rest) (token :: tokens) last
def finalToken (previous : String) : List Piece → String
  | [] => previous
  | p :: ps => finalToken p.token ps
theorem pieces_run (ps : List Piece) (valid : piecesB previous ps = true) :
    TokenRun previous (rawPieces ps "") (ps.map Piece.token) (finalToken previous ps) := by
  induction ps generalizing previous with
  | nil => exact .nil
  | cons p ps ih =>
    simp only [piecesB, Bool.and_eq_true] at valid
    simpa [rawPieces, finalToken, List.append_assoc] using TokenRun.cons valid.1.1 valid.1.2 (ih valid.2)
theorem token_run_append (left : TokenRun p xs a middle) (right : TokenRun middle ys b last) :
    TokenRun p (xs ++ ys) (a ++ b) last := by
  induction left with
  | nil => exact right
  | cons spaces boundary _ ih =>
    simpa only [List.append_assoc, List.cons_append] using TokenRun.cons spaces boundary (ih right)
theorem token_run_finish (run : TokenRun p xs ts last) (valid : whitespaceB tail = true) :
    LexesFrom p (xs ++ tail.toList) ts := by
  induction run with
  | nil => exact .tail valid
  | cons spaces boundary _ ih =>
    simpa only [List.append_assoc] using LexesFrom.token spaces boundary ih

structure Chunk where
  raw : String
  pieces : List Piece
  deriving DecidableEq, Repr
def chunkB (previous : String) (c : Chunk) : Bool :=
  c.raw == rawString c.pieces "" && piecesB previous c.pieces
def chunksB (previous : String) : List Chunk → Bool
  | [] => true
  | c :: cs => chunkB previous c && chunksB (finalToken previous c.pieces) cs
def chunksRaw (cs : List Chunk) : String := cs.foldr (fun c rest => c.raw ++ rest) ""
def chunksChars (cs : List Chunk) := cs.flatMap (fun c => c.raw.toList)
theorem chunksRaw_chars (cs : List Chunk) : (chunksRaw cs).toList = chunksChars cs := by
  induction cs with
  | nil => rfl
  | cons c cs ih => simpa [chunksRaw, chunksChars, String.toList_append] using congrArg (c.raw.toList ++ ·) ih

def byteList (s : String) := s.toByteArray.data.toList
def chunksBytes (cs : List Chunk) := cs.flatMap (fun c => byteList c.raw)

theorem byteList_append (s t : String) : byteList (s ++ t) = byteList s ++ byteList t := by
  simp only [byteList, String.toByteArray_append, ByteArray.toList_data_append]

theorem chunksRaw_bytes (cs : List Chunk) : byteList (chunksRaw cs) = chunksBytes cs := by
  induction cs with
  | nil => rfl
  | cons c cs ih => simpa [chunksRaw, chunksBytes, byteList_append] using congrArg (byteList c.raw ++ ·) ih

theorem checked_raw_bytes (checked : byteList raw = chunksBytes cs ++ byteList tail) :
    raw.toList = chunksChars cs ++ tail.toList := by
  have same : raw = chunksRaw cs ++ tail := by
    apply String.toByteArray_inj.mp
    apply ByteArray.ext
    apply Array.toList_inj.mp
    change byteList raw = byteList (chunksRaw cs ++ tail)
    simpa only [byteList_append, chunksRaw_bytes] using checked
  rw [same, String.toList_append, chunksRaw_chars]
def chunksTokens (cs : List Chunk) := cs.flatMap (fun c => c.pieces.map Piece.token)
def chunksLast (previous : String) : List Chunk → String
  | [] => previous
  | c :: cs => chunksLast (finalToken previous c.pieces) cs
theorem chunks_run (cs : List Chunk) (valid : chunksB previous cs = true) :
    TokenRun previous (chunksChars cs) (chunksTokens cs) (chunksLast previous cs) := by
  induction cs generalizing previous with
  | nil => exact .nil
  | cons c cs ih =>
    simp only [chunksB, chunkB, Bool.and_eq_true, beq_iff_eq] at valid
    have head := pieces_run c.pieces valid.1.2
    rw [← rawString_chars, ← valid.1.1] at head
    simpa [chunksChars, chunksTokens, chunksLast] using token_run_append head (ih valid.2)
def chunkCertificateB (raw : String) (chunks : List Chunk) (tail : String) (theory : Theory) : Bool :=
  theoryB theory && raw.toList == chunksChars chunks ++ tail.toList && chunksB "" chunks &&
    whitespaceB tail && chunksTokens chunks == theoryTokens theory
theorem checked_chunk_theory (checked : chunkCertificateB raw chunks tail theory = true) :
    RawTheoryParses raw theory := by
  simp only [chunkCertificateB, Bool.and_eq_true, beq_iff_eq] at checked
  refine ⟨theoryTokens theory, ?_, theory_parses checked.1.1.1.1⟩
  rw [checked.1.1.1.2, ← checked.2]
  exact token_run_finish (chunks_run chunks checked.1.1.2) checked.1.2
theorem checked_chunk_characters (checked : chunkCertificateB raw chunks tail theory = true) :
    raw.toList = chunksChars chunks ++ tail.toList := by
  simp only [chunkCertificateB, Bool.and_eq_true, beq_iff_eq] at checked
  exact checked.1.1.1.2

def rules (t : Theory) : List Rule := t.declarations.filterMap fun d => match d with
  | .rule r => some r | _ => none
def formulaB (refs : FormulaSyntaxV10.References) (atoms : RuleCoreV9.Atoms)
    (sigs : RuleCoreV9.Signatures) (tree : FormulaSyntaxV10.Syntax) (actual : FormulaSemanticsV6.Formula) :=
  FormulaSyntaxV10.validB tree && FormulaSyntaxV10.level tree == 0 && FormulaSyntaxV10.refsB refs &&
    decide (FormulaSyntaxV10.resolve refs atoms sigs {} (FormulaSyntaxV10.named tree) = some actual)
theorem checked_formula (checked : formulaB refs atoms sigs tree actual = true) :
    FormulaSyntaxV10.Parses 0 (FormulaSyntaxV10.tokens tree) (FormulaSyntaxV10.named tree) ∧
    FormulaSyntaxV10.Resolves refs atoms sigs {} (FormulaSyntaxV10.named tree) actual := by
  simp only [formulaB, Bool.and_eq_true, beq_iff_eq, decide_eq_true_eq] at checked
  exact ⟨checked.1.1.2 ▸ FormulaSyntaxV10.syntax_parses tree checked.1.1.1,
    FormulaSyntaxV10.resolve_sound _ checked.2⟩

end SylphTRFormal.FullTheoryV10

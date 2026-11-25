import SylphTRFormal

/-! Versioned canonical surface-to-direct static bridge. This is an executable
certificate checker, not a Tamarin trace, adversary or natural-language proof.
The Python parser and source-operation checker remain explicit trusted inputs.
Unlike a digest-only bridge, the complete numeric facts and terms are checked.
Ternary verify is encoded with an arity-specific function tag and an ordered
pair of its last two arguments; no argument or variable is discarded. -/
namespace SylphTRFormal.CanonicalBridgeV1

inductive SurfaceTerm where
  | var (binder : Nat) (sort : TamSort)
  | atom (name : Nat)
  | pair (left right : SurfaceTerm)
  | app1 (symbol : Nat) (argument : SurfaceTerm)
  | app2 (symbol : Nat) (left right : SurfaceTerm)
  | app3 (symbol : Nat) (first second third : SurfaceTerm)
  deriving DecidableEq, Repr

def SurfaceTerm.variables : SurfaceTerm → List Nat
  | .var n _ => [n]
  | .atom _ => []
  | .pair a b => a.variables ++ b.variables
  | .app1 _ a => a.variables
  | .app2 _ a b => a.variables ++ b.variables
  | .app3 _ a b c => a.variables ++ (b.variables ++ c.variables)

def encode : SurfaceTerm → TamTerm
  | .var n s => .var n s
  | .atom n => .publicConst n
  | .pair a b => .pair (encode a) (encode b)
  | .app1 f a => .app1 (3 * f) (encode a)
  | .app2 f a b => .app2 (3 * f + 1) (encode a) (encode b)
  | .app3 f a b c => .app2 (3 * f + 2) (encode a) (.pair (encode b) (encode c))

theorem encode_preserves_variables (term : SurfaceTerm) :
    (encode term).variables = term.variables := by
  induction term <;> simp_all [encode, TamTerm.variables, SurfaceTerm.variables]

structure SurfaceFact where
  rule : RuleId
  position : RulePosition
  signature : TamFactSig
  arguments : List SurfaceTerm
  deriving DecidableEq, Repr

def encodeFact (fact : SurfaceFact) : FactOccurrence :=
  ⟨fact.rule, fact.position, ⟨fact.signature, fact.arguments.map encode⟩⟩

theorem encodeFact_preserves_header (fact : SurfaceFact) :
    (encodeFact fact).rule = fact.rule ∧
    (encodeFact fact).position = fact.position ∧
    (encodeFact fact).fact.signature = fact.signature := by
  exact ⟨rfl, rfl, rfl⟩

structure Surface where
  facts : List SurfaceFact
  binders : List (RuleId × BinderId)
  sealedRules : List RuleId
  deriving DecidableEq, Repr

def lower (source : Surface) : PartialTheory :=
  ⟨source.facts.map encodeFact, source.binders, source.sealedRules, 0, []⟩

def checkB (source : Surface) (claimed : PartialTheory) (contract : ProtocolContract) : Bool :=
  decide (claimed = lower source) && readyToFinishB claimed &&
    contractCoveredB claimed.materialize contract

theorem checkB_sound (checked : checkB source claimed contract = true) :
    claimed = lower source ∧ ReadyToFinish claimed ∧
    StaticGood claimed.materialize ∧ ContractCovered claimed.materialize contract := by
  simp only [checkB, Bool.and_eq_true] at checked
  rcases checked with ⟨⟨same, ready⟩, covered⟩
  have readyProof := readyToFinishB_sound ready
  exact ⟨of_decide_eq_true same, readyProof, readyProof.1, contractCoveredB_sound covered⟩

theorem checkB_complete
    (same : claimed = lower source) (ready : ReadyToFinish claimed)
    (covered : ContractCovered claimed.materialize contract) :
    checkB source claimed contract = true := by
  simp only [checkB, Bool.and_eq_true]
  exact ⟨⟨decide_eq_true same, readyToFinishB_complete ready⟩, contractCoveredB_complete covered⟩

#print axioms encode_preserves_variables
#print axioms encodeFact_preserves_header
#print axioms checkB_sound
#print axioms checkB_complete
end SylphTRFormal.CanonicalBridgeV1

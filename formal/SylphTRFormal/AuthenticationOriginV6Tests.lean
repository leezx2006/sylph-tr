import SylphTRFormal.AuthenticationOriginV6

/-! Small checker witnesses. These are synthetic structural tests, not actual
protocol tool experiments and not a substitute for the exported public input. -/
namespace SylphTRFormal.AuthenticationOriginV6Tests
open CanonicalTraceV4 MessageTheoryV4 AdversaryV4 RegistryProvenanceV6
open AuthenticationOriginV6 PropertySemanticsV4

def factSig (name arity : Nat) (persistent : Bool := false) : TamFactSig :=
  ⟨name, arity, persistent, .ordinary⟩

def config : Config := ⟨10, 11, factSig 100 4, factSig 101 4⟩
def registration : Registration := ⟨0, 0, 0, factSig 1 2 true, factSig 2 2 true⟩
def challenge : MessageTheoryV4.Term := .var 1 .msg
def received : MessageTheoryV4.Term := .var 3 .msg
def signature : MessageTheoryV4.Term := .var 4 .msg
def publicKey : MessageTheoryV4.Term := .var 5 .msg
def privateKey : MessageTheoryV4.Term := .var 2 .msg
def body : MessageTheoryV4.Term := transcript config challenge
def pending (value : MessageTheoryV4.Term) : Fact MessageTheoryV4.Term :=
  ⟨factSig 3 2, [.publicName 11, value]⟩

def setup : Rule MessageTheoryV4.Term :=
  ⟨0, [], [], [], [privateFact registration (.var 0 .fresh), publicFact registration (.var 0 .fresh)],
    [], [0], [], [.pk (.var 0 .fresh)], []⟩

def challengeRule : Rule MessageTheoryV4.Term :=
  ⟨1, [], [], [pending (.var 1 .fresh)], [], [], [1], [], [.var 1 .fresh], []⟩

def response : Rule MessageTheoryV4.Term :=
  ⟨2, [], [privateFact registration privateKey], [], [], [runningFact config challenge], [], [challenge],
    [.pair body (.sign body privateKey)], []⟩

def acceptRule : Rule MessageTheoryV4.Term :=
  ⟨3, [pending challenge], [⟨registration.publicSig, [.publicName registration.owner, publicKey]⟩], [], [],
    [commitFact config challenge received], [], [.pair received signature], [],
    [(body, received), (.verify signature body publicKey, .truth)]⟩

def rules := [setup, challengeRule, response, acceptRule]

example : checkB config registration rules = true := by decide
example : KeySecrecyV6.checkB rules registration = true := by decide

theorem generic_checked_authentication (run : Run sourceAlgebra rules (initialState _) trace after) :
    Authentication false config.commit config.running trace :=
  checked_authentication (registration := registration) (by decide) (by decide) run

/- Correct signature bytes alone cannot replace the required Running event. -/
example : outputB config { response with events := [] } (.sign body privateKey) = false := by decide
example : checkB config registration [setup, challengeRule, { response with events := [] }, acceptRule] = false := by decide

/- Identity and transcript order are not inferred from variable names. -/
example : outputB config response (.sign (transcript { config with sender := 12 } challenge) privateKey) = false := by decide
example : outputB config { response with events := [runningFact config received] } (.sign body privateKey) = false := by decide
example : outputB config { response with events := [⟨config.running,
    [.publicName config.recipient, .publicName config.sender, challenge, body]⟩] } (.sign body privateKey) = false := by decide
example : outputB config response (.sign (.pair challenge (.pair (.publicName 10) (.publicName 11))) privateKey) = false := by decide

/- The same firing valuation must bind the public premise, input and guard. -/
example : commitB config registration { acceptRule with persistentPremises := [] }
    (commitFact config challenge received) = false := by decide
example : commitB config registration { acceptRule with persistentPremises :=
    [⟨registration.publicSig, [.publicName 99, publicKey]⟩] }
    (commitFact config challenge received) = false := by decide
example : commitB config registration { acceptRule with equalities :=
    [(body, received), (.verify signature body (.var 6 .msg), .truth)] }
    (commitFact config challenge received) = false := by decide
example : commitB config registration { acceptRule with inputs := [received] }
    (commitFact config challenge received) = false := by decide
example : commitB config registration { acceptRule with inputs := [.pair received (.var 6 .msg)] }
    (commitFact config challenge received) = false := by decide

/- Missing comparison, verification and mismatched Commit parameters fail. -/
example : commitB config registration { acceptRule with equalities := [(body, received)] }
    (commitFact config challenge received) = false := by decide
example : commitB config registration { acceptRule with equalities := [(.verify signature body publicKey, .truth)] }
    (commitFact config challenge received) = false := by decide
example : commitB config registration acceptRule (commitFact config (.var 6 .msg) received) = false := by decide
example : commitB config registration acceptRule (commitFact { config with sender := 12 } challenge received) = false := by decide

/- Exact input retransmission and nested pair projection remain admissible;
an unrelated same-looking binder is not an available input. -/
example : outputB config response challenge = true := by decide
example : outputB config response received = false := by decide
example : outputB config { response with inputs := [.pair (.publicName 0) (.pair challenge signature)] }
    signature = true := by decide
example : outputB config response (.pair body (.pair (.publicName 99) (.sign body privateKey))) = true := by decide

/- All extra rules and all output slots are checked, including signatures
created by a newly inserted honest rule without the required event. -/
example : checkB config registration (rules ++ [{ response with ruleId := 50, events := [] }]) = false := by decide
example : checkB config registration [setup, challengeRule,
    { response with outputs := response.outputs ++ [.sign received privateKey] }, acceptRule] = false := by decide

/- Repeated registration is not prohibited by either checker. -/
example : checkB config registration (setup :: rules) = true := by decide
example : KeySecrecyV6.checkB (setup :: rules) registration = true := by decide

end SylphTRFormal.AuthenticationOriginV6Tests

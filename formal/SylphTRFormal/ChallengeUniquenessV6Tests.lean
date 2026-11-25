import SylphTRFormal.ChallengeUniquenessV6

/- Finite profile witnesses exercise structural rejection. They are not
Tamarin protocol experiments or a claim of complete attack detection. -/
namespace SylphTRFormal.ChallengeUniquenessV6Tests
open MessageTheoryV4 CanonicalTraceV4 AdversaryV4 ChallengeUniquenessV6

def sig (name arity : Nat) (persistent : Bool := false) : TamFactSig :=
  ⟨name, arity, persistent, .ordinary⟩

def profile : Profile := ⟨sig 10 2, 1, sig 20 4, 2⟩
def challenge : MessageTheoryV4.Term := .var 0 .fresh
def received : MessageTheoryV4.Term := .var 0 .msg
def args : List MessageTheoryV4.Term :=
  [.publicName 2, .publicName 3, received, .pair (.publicName 2) received]

def silent : Rule MessageTheoryV4.Term :=
  {ruleId:=0, linearPremises:=[], persistentPremises:=[], linearConclusions:=[],
    persistentConclusions:=[], events:=[], freshBinders:=[], inputs:=[], outputs:=[], equalities:=[]}
def produce : Rule MessageTheoryV4.Term :=
  {silent with
    ruleId:=1, freshBinders:=[0], linearConclusions:=[token profile challenge],
    outputs:=[challenge], events:=[⟨sig 30 1, [challenge]⟩]}
def consume : Rule MessageTheoryV4.Term :=
  {silent with
    ruleId:=2, linearPremises:=[token profile received],
    events:=[⟨profile.commit, args⟩]}
def rules := [silent, produce, consume]

example : checkB rules profile = true := by decide
example (run : Run sourceAlgebra rules (initialState _) trace after) :
    PropertySemanticsV4.UniqueCommit profile.commit trace := checked_unique_commit (by decide) run
example (run : Run targetAlgebra (rules.map (mapRule encode)) (initialState _) trace after) :
    PropertySemanticsV4.UniqueCommit profile.commit trace :=
  checked_target_unique_commit (by decide) run

-- Unrelated rules can allocate arbitrary fresh keys, access persistent facts,
-- output terms and emit non-Commit events. No single-registration restriction.
example : checkB [
    {silent with
      freshBinders:=[5,6],
      persistentPremises:=[⟨sig 40 1 true,[.var 7 .msg]⟩],
      persistentConclusions:=[⟨sig 41 1 true,[.pk (.var 5 .fresh)]⟩],
      outputs:=[.pk (.var 5 .fresh)], events:=[⟨sig 42 1,[.var 6 .fresh]⟩]},
    produce, consume] profile = true := by decide
example : checkB [produce, {consume with events:=[]}] profile = true := by decide
example : checkB [produce, {consume with events:=consume.events ++ consume.events}] profile = true := by decide

-- The rule-batch time interpretation is deliberate: duplicate events within
-- one firing are at the same timepoint. Separate firing cannot consume twice.
example : checkB [produce, {consume with linearConclusions:=[token profile received]}] profile = false := by decide
example : checkB [produce, {consume with linearPremises:=[]}] profile = false := by decide
example : checkB [produce, {consume with
    linearPremises:=[],
    persistentPremises:=[token profile received]}] profile = false := by decide
example : checkB [produce, {consume with linearPremises:=
    [token profile received, token profile received]}] profile = false := by decide
example : checkB [produce, {consume with linearPremises:=
    [⟨profile.state,[received,.publicName profile.owner]⟩]}] profile = false := by decide
example : checkB [produce, {consume with linearPremises:=
    [⟨profile.state,[.publicName 9, received]⟩]}] profile = false := by decide
example : checkB [produce, {consume with events:=
    [⟨profile.commit,[.publicName 2,.publicName 3,.var 1 .msg,received]⟩]}] profile = false := by decide
example : checkB [produce, {consume with events:=
    [⟨profile.commit,[.publicName 2,.publicName 3]⟩]}] profile = false := by decide
example : checkB [produce, consume] {profile with challengeIndex:=3} = false := by decide
example : checkB [produce, consume] {profile with state:={profile.state with persistent:=true}} = false := by decide
example : checkB [{produce with freshBinders:=[]}, consume] profile = false := by decide
example : checkB [{produce with freshBinders:=[1]}, consume] profile = false := by decide
example : checkB [{produce with linearConclusions:=[token profile (.publicName 4)]}, consume] profile = false := by decide
example : checkB [{produce with linearConclusions:=[token profile (.var 0 .msg)]}, consume] profile = false := by decide
example : checkB [{produce with linearConclusions:=produce.linearConclusions ++ produce.linearConclusions},
    consume] profile = false := by decide
example : checkB [produce, consume, {silent with events:=consume.events}] profile = false := by decide
example : checkB [{produce with events:=consume.events}, consume] profile = false := by decide
example : checkB [produce, consume,
    {produce with ruleId:=4, linearConclusions:=[token profile (.freshName 99)]}] profile = false := by decide

-- A post-consumption challenge cannot reappear, even through arbitrarily many
-- other sessions, repeated registration rules or adversarial fresh steps.
example (checked : checkB rs profile = true)
    (run : Run sourceAlgebra rs before trace after) (spent : Spent profile name before)
    (occurred : PropertySemanticsV4.Occurs ⟨profile.commit, arguments⟩ index trace) :
    arguments[profile.challengeIndex]? ≠ some (.freshName name) :=
  spent_excludes_commit_run (checkB_sound checked) run spent occurred

end SylphTRFormal.ChallengeUniquenessV6Tests

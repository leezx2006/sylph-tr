import SylphTRFormal.SourceReflectionV6
import SylphTRFormal.ConcreteExecutionV6
import SylphTRFormal.ExistentialFormulaV6
import SylphTRFormal.EqualityRestrictionV6
import SylphTRFormal.KeySecrecyV6
import SylphTRFormal.VerificationOriginV6

namespace SylphTRFormal.RefinementV6Tests
open MessageTheoryV4 CanonicalTraceV4 AdversaryV4

def sig (name arity : Nat) (persistent : Bool := false) : TamFactSig :=
  ⟨name, arity, persistent, .ordinary⟩

def base : SourceAtomicV5.Program :=
  {ruleId:=7, actor:=0, keys:=[], equality:=sig 99 2, publicValues:=[], operations:=[],
   completion:=sig 100 0, completionFields:=[]}

def state : SourceStatefulV6.StateDecl :=
  {reference:=0, owner:=0, access:=[0], signature:=sig 301 3, fields:=[0,1]}

def source : SourceStatefulV6.Program :=
  {base:=base, states:=[state], operations:=[.fresh 0 0 0, .fresh 0 1 1, .create 0], completion:=false}

def target : Rule MessageTheoryV4.Term :=
  {ruleId:=7, linearPremises:=[], persistentPremises:=[], persistentConclusions:=[],
   linearConclusions:=[⟨sig 301 3, [.publicName 0,.var 0 .fresh,.var 1 .fresh]⟩],
   events:=[], freshBinders:=[1,0], inputs:=[], outputs:=[], equalities:=[]}

-- Fr premise serialization may permute; payload argument order may not.
example : SourceStatefulV6.checkB source target = true := by decide
example : SourceStatefulV6.checkB source
    {target with linearConclusions:=[⟨sig 301 3,[.publicName 0,.var 1 .fresh,.var 0 .fresh]⟩]} = false := by decide
example : SourceStatefulV6.checkB {source with states:=[{state with owner:=1}]} target = false := by decide
example : SourceStatefulV6.checkB {source with states:=[{state with access:=[1]}]} target = false := by decide
example : SourceStatefulV6.checkB {source with operations:=[.fresh 1 0 0,.fresh 0 1 1,.create 0]} target = false := by decide
example : SourceStatefulV6.checkB {source with operations:=[.core .terminate,.fresh 0 0 0]} target = false := by decide

def bindings : List (Nat × MessageTheoryV4.Term) := [(0,.freshName 7),(1,.freshName 9)]
def effect := (SourceStatefulV6.evaluate source (ConcreteExecutionV6.valuation bindings)).getD {}
def next := SourceStatefulV6.resultState (initialState _) effect [] [7,9]

example : ConcreteExecutionV6.executionB source bindings (initialState _) [] next [] [7,9] = true := by decide
example : ConcreteExecutionV6.readyB bindings {initialState MessageTheoryV4.Term with usedNames:=[7]} effect [] [7,9] = false := by decide
example : ConcreteExecutionV6.assignmentB bindings [0,1] [9,7] = false := by decide
example : SourceStatefulV6.Execution source (ConcreteExecutionV6.valuation bindings) (initialState _) [] next :=
  ConcreteExecutionV6.execution_sound (remainder := []) (names := [7,9]) (by decide)
example : ∃ batch after, Step sourceAlgebra [target] (initialState _) batch after ∧
    [].Perm batch ∧ WorldEquivalenceV6.Equivalent next after := by
  have execution : SourceStatefulV6.Execution source (ConcreteExecutionV6.valuation bindings) (initialState _) [] next :=
    ConcreteExecutionV6.execution_sound (remainder := []) (names := [7,9]) (by decide)
  exact SourceStatefulV6.checked_execution_simulates (p := source) (target := target) (by decide) execution

example : ¬ SourceReflectionV6.Covered [] [target] := by simp [SourceReflectionV6.Covered]

def registration : RegistryProvenanceV6.Registration :=
  {setupRule:=0, owner:=0, binder:=0, privateSig:=sig 501 2 true, publicSig:=sig 502 2 true}
def setup : Rule MessageTheoryV4.Term :=
  {ruleId:=0,linearPremises:=[],persistentPremises:=[],linearConclusions:=[],
   persistentConclusions:=[RegistryProvenanceV6.privateFact registration (.var 0 .fresh),
     RegistryProvenanceV6.publicFact registration (.var 0 .fresh)],
   events:=[],freshBinders:=[0],inputs:=[],outputs:=[.pk (.var 0 .fresh)],equalities:=[]}
def roguePrivate : Rule MessageTheoryV4.Term :=
  {setup with
    ruleId:=1
    freshBinders:=[]
    outputs:=[]
    persistentConclusions:=[RegistryProvenanceV6.privateFact registration (.publicName 3)]}
def roguePublic : Rule MessageTheoryV4.Term :=
  {setup with
    ruleId:=1
    freshBinders:=[]
    outputs:=[]
    persistentConclusions:=[RegistryProvenanceV6.publicFact registration (.publicName 3)]}

example : RegistryProvenanceV6.checkB [setup] registration = true := by decide
example : RegistryProvenanceV6.checkB [setup,roguePrivate] registration = false := by decide
example : RegistryProvenanceV6.checkB [setup,roguePublic] registration = false := by decide
example : RegistryProvenanceV6.checkB [{setup with freshBinders:=[]}] registration = false := by decide
example : RegistryProvenanceV6.checkB [setup] {registration with owner:=1} = false := by decide
example : KeySecrecyV6.checkB [setup] registration = true := by decide
example : KeySecrecyV6.checkB [{setup with outputs:=[.var 0 .fresh]}] registration = false := by decide
example : KeySecrecyV6.checkB [{setup with outputs:=[.pair (.pk (.var 0 .fresh)) (.var 0 .fresh)]}] registration = false := by decide
example (run : Run sourceAlgebra [setup] (initialState _) trace after)
    (present : RegistryProvenanceV6.privateFact registration (.freshName name) ∈ after.persistent) :
    ¬ DY sourceAlgebra after.knowledge (.freshName name) :=
  KeySecrecyV6.registered_private_not_deducible (by decide) run present
example : DY sourceAlgebra [.pair (.publicName 1) (.freshName 0)] (.freshName 0) :=
  .right (x := .publicName 1) (.known (by simp [sourceAlgebra]))
example : 0 ∈ IntruderExposureV6.exposure (.pair (.publicName 1) (.freshName 0)) := by decide

def successful : MessageTheoryV4.Term :=
  .verify (.sign (.first (.pair (.publicName 1) (.publicName 2))) (.freshName 7))
    (.publicName 1) (.pk (.freshName 7))
example : EqualModulo successful .truth := by decide
example : MessageTheoryV4.Equation successful .truth :=
  (MessageTheoryV4.equal_modulo_iff_equation _ _).mp (by decide)
example : ¬ MessageTheoryV4.Equation
    (.verify (.sign (.publicName 1) (.freshName 7)) (.publicName 1) (.pk (.freshName 9))) .truth := by
  intro same
  have equal := MessageTheoryV4.equation_preserves_normalization same
  contradiction

open FormulaSemanticsV6
example : Interpret sourceAlgebra [] (.allTime 0 (.boolean false)) (fun _ => .truth) (fun _ => 0) := by
  simp [Interpret]
example : ¬ Interpret sourceAlgebra [] (.existsTime 0 (.boolean true)) (fun _ => .truth) (fun _ => 0) := by
  simp [Interpret]
example : Interpret sourceAlgebra [] (.messageEqual (.bound 0) .truth) (fun _ => successful) (fun _ => 0) := by
  change EqualModulo successful .truth
  decide
example : Interpret sourceAlgebra [[⟨sig 700 1,[.truth]⟩]] (.action (sig 700 1) [.bound 0] 0)
    (fun _ => successful) (fun _ => 0) := by
  change ⟨sig 700 1,[normalize successful]⟩ ∈ ([⟨sig 700 1,[.truth]⟩] : List (Fact MessageTheoryV4.Term))
  decide
example : ExistentialFormulaV6.checkB [] (fun _ => .truth) (fun _ => 0)
    (.existsMessage 0 (.boolean true)) (.message (.publicName 0) .leaf) = true := by decide
example : ExistentialFormulaV6.checkB [] (fun _ => .truth) (fun _ => 0)
    (.existsMessage 0 (.boolean true)) (.message (.var 0 .msg) .leaf) = false := by decide
example : ExistentialFormulaV6.finiteEval [] (fun _ => .truth) (fun _ => 0)
    (.neg (.allMessage 0 (.boolean true))) = none := by decide
example : ExistentialFormulaV6.checkB [] (fun _ => .truth) (fun _ => 0)
    (.neg (.allMessage 0 (.boolean true))) .leaf = false := by decide

def eqRule : Rule MessageTheoryV4.Term :=
  {setup with
    persistentConclusions:=[]
    freshBinders:=[]
    outputs:=[]
    events:=[⟨sig 99 2,[successful,.truth]⟩],equalities:=[(successful,.truth)]}
example : EqualityRestrictionV6.checkB (sig 99 2) [eqRule] = true := by decide
example : EqualityRestrictionV6.checkB (sig 99 2) [{eqRule with equalities:=[]}] = false := by decide
example : EqualityRestrictionV6.checkB (sig 99 2)
    [{eqRule with events:=[⟨sig 99 2,[.truth,successful]⟩]}] = false := by decide
example (run : Run sourceAlgebra [eqRule] (initialState _) trace after) :
    Interpret sourceAlgebra trace (EqualityRestrictionV6.equalityFormula (sig 99 2)) values times :=
  EqualityRestrictionV6.all_runs_satisfy (by decide) run

namespace VerificationSites
open VerificationOriginV6

def site : Site := ⟨.var 2 .msg, .var 1 .msg, .var 3 .msg⟩
def receiving : Rule MessageTheoryV4.Term :=
  {ruleId:=17, linearPremises:=[], persistentPremises:=[publicPremise registration site],
   linearConclusions:=[], persistentConclusions:=[], events:=[], freshBinders:=[],
   inputs:=[.pair (.var 1 .msg) (.pair (.publicName 7) (.var 2 .msg))], outputs:=[],
   equalities:=[(.verify site.signature site.message site.publicKey, .truth)]}

-- The positive and minimally changed negative sites share the same input,
-- guard and registration identities. These are specification witnesses, not
-- actual candidate tool results or protocol authentication experiments.
example : checkB registration receiving site = true := by decide
example : checkB registration {receiving with inputs:=[site.signature]} site = true := by decide
example : checkB registration {receiving with inputs:=[]} site = false := by decide
example : checkB registration {receiving with equalities:=[]} site = false := by decide
example : checkB registration {receiving with persistentPremises:=[]} site = false := by decide
example : checkB {registration with owner:=1} receiving site = false := by decide
example : checkB {registration with publicSig:=sig 503 2 true} receiving site = false := by decide
example : checkB registration receiving {site with message:=.var 4 .msg} = false := by decide
example : checkB registration receiving {site with publicKey:=.var 4 .msg} = false := by decide
example : checkB registration receiving {site with signature:=.var 4 .msg} = false := by decide
example : checkB registration
    {receiving with equalities:=[(.truth, .verify site.signature site.message site.publicKey)]}
    site = false := by decide
example : inputContainsB (.freshName 4) (.sign (.publicName 1) (.freshName 4)) = false := by decide
example : inputContainsB (.publicName 1) (.sign (.publicName 1) (.freshName 4)) = false := by decide
example : ¬ EqualModulo (.verify (.sign (.publicName 1) (.freshName 4))
    (.publicName 2) (.pk (.freshName 4))) .truth := by decide
example : ¬ EqualModulo (.verify (.sign (.publicName 1) (.freshName 4))
    (.publicName 1) (.pk (.freshName 5))) .truth := by decide

end VerificationSites

namespace ReusedInputs
-- A response retransmits the received challenge and signs the same
-- transcript. The input binder may contain an attacker-chosen term, rather
-- than only an honest fresh challenge; availability follows from DY input.
def transcript : MessageTheoryV4.Term :=
  .pair (.publicName 0) (.pair (.publicName 1) (.var 12 .msg))
def response : Rule MessageTheoryV4.Term :=
  {ruleId:=18, linearPremises:=[], persistentPremises:=[],
   linearConclusions:=[], persistentConclusions:=[], events:=[], freshBinders:=[],
   inputs:=[transcript], outputs:=[.pair transcript (.sign transcript (.var 13 .msg))], equalities:=[]}

example : KeySecrecyV6.checkB [setup,response] registration = true := by decide
example : KeySecrecyV6.checkB [setup,{response with inputs:=[]}] registration = false := by decide
example : KeySecrecyV6.checkB [setup,{response with inputs:=[.var 12 .msg]}] registration = true := by decide
example : KeySecrecyV6.checkB [setup,{response with inputs:=[.var 11 .msg]}] registration = false := by decide
example : KeySecrecyV6.checkB [setup,{response with inputs:=[.var 12 .fresh]}] registration = false := by decide
example : KeySecrecyV6.checkB [setup,{response with inputs:=[.pk (.var 12 .msg)]}] registration = false := by decide
example : KeySecrecyV6.checkB
    [setup,{response with inputs:=[.sign (.publicName 0) (.var 12 .msg)]}] registration = false := by decide
example : KeySecrecyV6.checkB
    [setup,{response with outputs:=[.pair transcript (.var 13 .msg)]}] registration = false := by decide
example : KeySecrecyV6.checkB
    [{setup with inputs:=[.pk (.var 0 .fresh)], outputs:=[.var 0 .fresh]}] registration = false := by decide
example : KeySecrecyV6.checkB
    [{setup with inputs:=[.var 12 .msg], outputs:=[.var 12 .msg]}] registration = true := by decide
example (run : Run sourceAlgebra [setup,response] (initialState _) trace after)
    (present : RegistryProvenanceV6.privateFact registration (.freshName name) ∈ after.persistent) :
    ¬ DY sourceAlgebra after.knowledge (.freshName name) :=
  KeySecrecyV6.registered_private_not_deducible (by decide) run present
end ReusedInputs

end SylphTRFormal.RefinementV6Tests

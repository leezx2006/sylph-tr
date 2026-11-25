import SylphTRFormal.SourceAtomicV5

namespace SylphTRFormal.SourceAtomicV5Tests
open SourceAtomicV5 MessageTheoryV4 AdversaryV4 CanonicalTraceV4

def ltk : TamFactSig := ⟨1, 2, true, .ordinary⟩
def pkSig : TamFactSig := ⟨2, 2, true, .ordinary⟩
def eqSig : TamFactSig := ⟨3, 2, false, .ordinary⟩
def doneSig : TamFactSig := ⟨4, 0, false, .ordinary⟩
def otherLtk : TamFactSig := ⟨5, 2, true, .ordinary⟩
def verifiedSig : TamFactSig := ⟨6, 1, false, .ordinary⟩

def keys : List Key :=
  [⟨0, 7, 0, false, ltk⟩, ⟨1, 7, 0, true, pkSig⟩, ⟨2, 7, 2, false, otherLtk⟩]

def signing : Program :=
  ⟨11, 7, keys, eqSig, [(10, 19)], [.sign 0 0 10 11, .send 7 [11]], doneSig, []⟩

def signingRule : Rule MessageTheoryV4.Term :=
  ⟨11, [], [⟨ltk, [.publicName 7, .var 0 .msg]⟩], [], [], [⟨doneSig, []⟩], [], [],
    [.sign (.publicName 19) (.var 0 .msg)], []⟩

example : checkB signing signingRule = true := by decide

/- Equal constructed signatures do not erase the declared registration
identity: the second private key has the SAME owner and uses the SAME binder.
The old core equality check has no source-operation argument. This demonstrates
an obligation of that interface, not a production admission vulnerability. -/
def wrongSourceKey : Program :=
  { signing with operations := [.sign 2 0 10 11, .send 7 [11]] }
example : CanonicalTraceV4.checkB [signingRule] [mapRule encode signingRule] = true := by decide
example : checkB wrongSourceKey signingRule = false := by decide

def repeatedSigning : Program :=
  { signing with operations := [.sign 0 0 10 11, .sign 0 0 10 11, .send 7 [11]] }
example : checkB repeatedSigning signingRule = true := by decide

def verifying : Program :=
  ⟨12, 8, keys, eqSig, [(10, 19)], [.receive 8 [(10, 2), (11, 3)], .verify 1 4 11 10 12,
    .emit verifiedSig [12] [12], .terminate],
    doneSig, []⟩

def verifyingRule : Rule MessageTheoryV4.Term :=
  let result := MessageTheoryV4.Term.verify (.var 3 .msg) (.publicName 19) (.var 4 .msg)
  ⟨12, [], [⟨pkSig, [.publicName 7, .var 4 .msg]⟩], [], [],
    [⟨doneSig, []⟩, ⟨eqSig, [result, .truth]⟩, ⟨verifiedSig, [result]⟩], [],
    [.pair (.publicName 19) (.var 3 .msg)], [], [(result, .truth)]⟩

example : checkB verifying verifyingRule = true := by decide
example : checkB { verifying with operations := verifying.operations ++ [.send 8 [10]] } verifyingRule = false := by decide

def valuation (wrong : Bool) : Nat → MessageTheoryV4.Term
  | 3 => .sign (.publicName 19) (.freshName 101)
  | 4 => .pk (.freshName (if wrong then 102 else 101))
  | _ => .publicName 0

def guardsAccepted (effect : Effect) : Bool :=
  effect.guards.all (fun (left, right) => decide (normalize left = normalize right))

example : (evaluate verifying (valuation false)).map guardsAccepted = some true := by decide
example : (evaluate verifying (valuation true)).map guardsAccepted = some false := by decide
example : evaluate { signing with actor := 8 } (valuation false) = none := by decide

def overwrittenVerification : Program :=
  { verifying with operations := [.receive 8 [(10, 2), (11, 3)], .verify 1 4 11 10 12,
      .build 12 [10], .emit verifiedSig [12] [12], .terminate] }
example : lower overwrittenVerification = none := by decide
example : evaluate { signing with operations := [.receive 8 [(10, 2)]] } (valuation false) = none := by decide

end SylphTRFormal.SourceAtomicV5Tests

import SylphTRFormal.AuthenticationInputV6

namespace SylphTRFormal.AuthenticationInputV6Tests
open AuthenticationInputV6 MessageTheoryV4

def names : ReferenceMap := [("Alice", 3), ("Bob", 7), ("challenge", 2)]

example : mapCheckB names = true := by decide
example : checkB names ["Alice", "Bob", "challenge"] [3, 7, 2] = true := by decide
example : checkB names ["Alice", "Alice"] [3, 3] = true := by decide
example : checkB names ["Alice", "Bob", "challenge"] [7, 3, 2] = false := by decide
example : checkB names ["Alice", "Bob", "challenge"] [3, 7] = false := by decide
example : checkB names ["unknown"] [0] = false := by decide
example : mapCheckB [("Alice", 3), ("Bob", 3)] = false := by decide
example : mapCheckB [("Alice", 3), ("Alice", 7)] = false := by decide

/- Runtime lookup, including shadowing, is the existing interpreter's lookup.
The correspondence is recalculated for the current locals; it does not carry
an old value or assertion across a rebind with the same source name. -/
example : namedRead (interpretNames names [(2, .freshName 11), (3, .publicName 0), (7, .publicName 1)])
    ["Alice", "Bob", "challenge"] = some [.publicName 0, .publicName 1, .freshName 11] := by decide
example : namedRead (interpretNames names [(2, .freshName 12), (2, .freshName 11)])
    ["challenge"] = some [.freshName 12] := by decide
example : namedRead (interpretNames names [(3, .publicName 0), (7, .publicName 1)])
    ["Alice", "Bob", "challenge"] = none := by decide
example : (namedRead (interpretNames names [(2, .freshName 11), (3, .publicName 0), (7, .publicName 1)])
    ["Alice", "Bob", "challenge"]).bind SourceAtomicV5.pack =
      some (.pair (.publicName 0) (.pair (.publicName 1) (.freshName 11))) := by decide

end SylphTRFormal.AuthenticationInputV6Tests

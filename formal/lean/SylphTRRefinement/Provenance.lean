/-!
# Hash/provenance binding

The first theorem is unconditional when the replacement digest is observed to
differ. Uniqueness for equal digests requires an explicit injectivity (or
collision-resistance abstraction) assumption; Lean does not silently assume
cryptographic hash functions are collision free.
-/

namespace SylphTR

def HashBound {Artifact : Type u} {Digest : Type v}
    (hash : Artifact → Digest) (recorded : Digest) (artifact : Artifact) : Prop :=
  hash artifact = recorded

theorem changed_digest_rejects_substitution
    {Artifact : Type u} {Digest : Type v}
    {hash : Artifact → Digest} {recorded : Digest}
    {original replacement : Artifact}
    (originalBound : HashBound hash recorded original)
    (digestChanged : hash replacement ≠ hash original) :
    ¬ HashBound hash recorded replacement := by
  intro replacementBound
  apply digestChanged
  exact replacementBound.trans originalBound.symm

theorem bound_artifact_unique_of_injective_hash
    {Artifact : Type u} {Digest : Type v}
    {hash : Artifact → Digest}
    (injectiveHash : Function.Injective hash)
    {recorded : Digest} {left right : Artifact}
    (leftBound : HashBound hash recorded left)
    (rightBound : HashBound hash recorded right) :
    left = right := by
  apply injectiveHash
  exact leftBound.trans rightBound.symm

end SylphTR

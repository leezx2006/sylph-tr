/-!
Concrete ground constructor fragment for the signature/encryption extension.
This file does not model Python execution, adversarial deduction, freshness,
state, events, or Tamarin traces. `decode` is a meta-level syntax decoder, NOT
a network operation that reveals a signature's message or decrypts a cipher.
Keys carry identity separately from owner. There are no user axioms and no
simulation hypotheses hiding a desired compiler theorem.
-/
set_option autoImplicit false

namespace SylphTRFormal.SignatureCryptoTerms

structure Key where
  owner : Nat
  id : Nat
  deriving DecidableEq

inductive Message where
  | atom : Nat → Message
  | pub : Key → Message
  | pair : Message → Message → Message
  | signed : Message → Key → Message
  | encrypted : Message → Key → Message
  deriving DecidableEq

inductive Symbol where
  | pair | sign | aenc
  deriving DecidableEq

inductive Target where
  | atom : Nat → Target
  | privateKey : Key → Target
  | publicKey : Target → Target
  | binary : Symbol → Target → Target → Target
  deriving DecidableEq

def encode : Message → Target
  | .atom n => .atom n
  | .pub k => .publicKey (.privateKey k)
  | .pair a b => .binary .pair (encode a) (encode b)
  | .signed m k => .binary .sign (encode m) (.privateKey k)
  | .encrypted m k => .binary .aenc (encode m) (.publicKey (.privateKey k))

def decode : Target → Option Message
  | .atom n => some (.atom n)
  | .publicKey (.privateKey k) => some (.pub k)
  | .binary .pair a b => do
      let left ← decode a
      let right ← decode b
      pure (.pair left right)
  | .binary .sign m (.privateKey k) => (decode m).map (fun v => .signed v k)
  | .binary .aenc m (.publicKey (.privateKey k)) =>
      (decode m).map (fun v => .encrypted v k)
  | _ => none

-- Match the symbolic signing/verification equation, not message recovery.
def verifyTarget (message signature publicKey : Target) : Bool :=
  match signature, publicKey with
  | .binary .sign m (.privateKey signer), .publicKey (.privateKey verifier) =>
      decide (m = message) && decide (signer = verifier)
  | _, _ => false

-- Checked decryption in the constructor image; arbitrary destructor terms
-- are not treated as successful plaintexts.
def decryptTarget (ciphertext : Target) (privateKey : Key) : Option Target :=
  match ciphertext with
  | .binary .aenc m (.publicKey (.privateKey recipient)) =>
      if recipient = privateKey then some m else none
  | _ => none

theorem decode_encode (m : Message) : decode (encode m) = some m := by
  induction m <;> simp_all [encode, decode]

theorem encode_injective : Function.Injective encode := by
  intro m n same
  have decoded := congrArg decode same
  simpa only [decode_encode, Option.some.injEq] using decoded

theorem matching_signature_verifies (m : Message) (k : Key) :
    verifyTarget (encode m) (encode (.signed m k)) (encode (.pub k)) = true := by
  simp [encode, verifyTarget]

theorem different_key_does_not_verify (m : Message) (k other : Key)
    (different : k.id ≠ other.id) :
    verifyTarget (encode m) (encode (.signed m k)) (encode (.pub other)) = false := by
  have distinct : k ≠ other := fun same => different (congrArg Key.id same)
  simp [encode, verifyTarget, distinct]

theorem different_message_does_not_verify (m n : Message) (k : Key)
    (different : m ≠ n) :
    verifyTarget (encode n) (encode (.signed m k)) (encode (.pub k)) = false := by
  have distinct : encode m ≠ encode n := fun same => different (encode_injective same)
  simp [encode, verifyTarget, distinct]

theorem matching_decryption_recovers (m : Message) (k : Key) :
    decryptTarget (encode (.encrypted m k)) k = some (encode m) := by
  simp [encode, decryptTarget]

theorem different_key_does_not_decrypt (m : Message) (k other : Key)
    (different : k.id ≠ other.id) :
    decryptTarget (encode (.encrypted m k)) other = none := by
  have distinct : k ≠ other := fun same => different (congrArg Key.id same)
  simp [encode, decryptTarget, distinct]

theorem encryption_signature_nesting_distinct (m : Message) (signer recipient : Key) :
    encode (.encrypted (.signed m signer) recipient) ≠
      encode (.signed (.encrypted m recipient) signer) := by
  simp [encode]

end SylphTRFormal.SignatureCryptoTerms

import SignatureCryptoTerms

open SylphTRFormal.SignatureCryptoTerms

-- These are ground-term obligations, not Python or Tamarin trace refinement.
example (m : Message) : decode (encode m) = some m := decode_encode m

example (m n : Message) (h : encode m = encode n) : m = n :=
  encode_injective h

example (m : Message) (k : Key) :
    verifyTarget (encode m) (encode (.signed m k)) (encode (.pub k)) = true :=
  matching_signature_verifies m k

example (m : Message) (k other : Key) (different : k.id ≠ other.id) :
    verifyTarget (encode m) (encode (.signed m k)) (encode (.pub other)) = false :=
  different_key_does_not_verify m k other different

example (m n : Message) (k : Key) (different : m ≠ n) :
    verifyTarget (encode n) (encode (.signed m k)) (encode (.pub k)) = false :=
  different_message_does_not_verify m n k different

example (m : Message) (k : Key) :
    decryptTarget (encode (.encrypted m k)) k = some (encode m) :=
  matching_decryption_recovers m k

example (m : Message) (k other : Key) (different : k.id ≠ other.id) :
    decryptTarget (encode (.encrypted m k)) other = none :=
  different_key_does_not_decrypt m k other different

example (m : Message) (signer recipient : Key) :
    encode (.encrypted (.signed m signer) recipient) ≠
      encode (.signed (.encrypted m recipient) signer) :=
  encryption_signature_nesting_distinct m signer recipient

#print axioms decode_encode
#print axioms encode_injective
#print axioms matching_signature_verifies
#print axioms different_key_does_not_verify
#print axioms different_message_does_not_verify
#print axioms matching_decryption_recovers
#print axioms different_key_does_not_decrypt
#print axioms encryption_signature_nesting_distinct

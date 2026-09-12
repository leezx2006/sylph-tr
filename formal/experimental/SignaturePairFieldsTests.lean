import SignaturePairFields

set_option autoImplicit false
open SylphTRFormal.SignatureCryptoTerms
open SylphTRFormal.SignaturePairFields

example (left right : Message) (k : Key) :
    decryptFields (encode (.encrypted (.pair left right) k)) k =
      some (encode left, encode right) := encrypted_fields_recover left right k

example (m : Message) (signer recipient : Key) :
    decryptFields (encode (.encrypted (.signed m signer) recipient)) recipient = none :=
  decrypted_signature_is_not_pair m signer recipient

example (cipher : Target) (key : Key) (left right : Target)
    (success : decryptFields cipher key = some (left, right)) :
    cipher = .binary .aenc (.binary .pair left right) (.publicKey (.privateKey key)) :=
  successful_fields_have_matching_cipher_image cipher key left right success

#print axioms encrypted_fields_recover
#print axioms decrypted_signature_is_not_pair
#print axioms successful_fields_have_matching_cipher_image
#print axioms successful_decryption_has_matching_image

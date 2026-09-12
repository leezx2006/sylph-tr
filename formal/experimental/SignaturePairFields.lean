import SignatureCryptoTerms

/-!
Checked field recovery in the ground constructor fragment. The function
composes checked decryption with a binary-pair match. This is the intended
successful-destructor semantics, not yet a proof of Python's generated Eq
restriction or arbitrary Tamarin rewriting/substitutions.
-/
set_option autoImplicit false
namespace SylphTRFormal.SignaturePairFields
open SignatureCryptoTerms

def fields (t : Target) : Option (Target × Target) :=
  match t with
  | .binary .pair left right => some (left, right)
  | _ => none

def decryptFields (cipher : Target) (key : Key) : Option (Target × Target) :=
  (decryptTarget cipher key).bind fields

theorem encrypted_fields_recover (left right : Message) (k : Key) :
    decryptFields (encode (.encrypted (.pair left right) k)) k =
      some (encode left, encode right) := by
  simp [decryptFields, decryptTarget, fields, encode]

theorem decrypted_signature_is_not_pair (m : Message) (signer recipient : Key) :
    decryptFields (encode (.encrypted (.signed m signer) recipient)) recipient = none := by
  simp [decryptFields, decryptTarget, fields, encode]

theorem successful_decryption_has_matching_image (cipher : Target) (key : Key)
    (plaintext : Target) (success : decryptTarget cipher key = some plaintext) :
    cipher = .binary .aenc plaintext (.publicKey (.privateKey key)) := by
  cases cipher with
  | atom n => simp [decryptTarget] at success
  | privateKey k => simp [decryptTarget] at success
  | publicKey t => simp [decryptTarget] at success
  | binary s m k =>
    cases s <;> simp only [decryptTarget] at success
    · contradiction
    · contradiction
    · split at success
      next recipient matched =>
        split at success
        next same =>
          simp only [Option.some.injEq] at success
          subst plaintext
          subst key
          exact matched
        next different => contradiction
      next invalid => contradiction

theorem successful_fields_have_matching_cipher_image (cipher : Target) (key : Key)
    (left right : Target) (success : decryptFields cipher key = some (left, right)) :
    cipher = .binary .aenc (.binary .pair left right) (.publicKey (.privateKey key)) := by
  unfold decryptFields at success
  cases decrypted : decryptTarget cipher key with
  | none => simp [decrypted] at success
  | some plaintext =>
      simp only [decrypted, Option.bind_some] at success
      have matching := successful_decryption_has_matching_image cipher key plaintext decrypted
      cases plaintext with
      | atom n => simp [fields] at success
      | privateKey k => simp [fields] at success
      | publicKey t => simp [fields] at success
      | binary s a b =>
          cases s <;> simp [fields] at success
          rcases success with ⟨rfl, rfl⟩
          exact matching

end SylphTRFormal.SignaturePairFields

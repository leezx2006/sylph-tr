# Public-Key Encrypted Message

A sender encrypts a fresh application message under the receiver's public key.
Only the public key is released.  The receiver decrypts the ciphertext and
records the sender identity and plaintext.  The message must remain secret and
the case deliberately makes no sender-authentication claim: anybody can encrypt
under a public key.

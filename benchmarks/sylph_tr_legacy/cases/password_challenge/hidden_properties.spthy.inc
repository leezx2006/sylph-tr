lemma SylphTR_PasswordSecrecy:
  "All pw #i. PasswordSecret(pw) @ i
   ==> not (Ex #j. K(pw) @ j)"

lemma SylphTR_AcceptHasResponse:
  "All A n #i. Accepted(A,n) @ i
   ==> (Ex #j. ResponseCreated(A,n) @ j)"

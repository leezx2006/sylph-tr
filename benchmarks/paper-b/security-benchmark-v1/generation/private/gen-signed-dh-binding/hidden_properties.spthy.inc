lemma SylphTR_KeyAgreement:
  "All A B k #i. Commit(A,B,k) @ i
   ==> (Ex #j. ResponderKey(B,A,k) @ j)"

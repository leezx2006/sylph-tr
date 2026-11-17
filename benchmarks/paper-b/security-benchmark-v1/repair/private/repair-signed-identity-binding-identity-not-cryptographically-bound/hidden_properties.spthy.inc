lemma SylphTR_IdentityBinding:
  "All A B n #i. Commit(B,A,n) @ i
   ==> (Ex #j. Running(A,B,n) @ j)"

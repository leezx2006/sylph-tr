lemma SylphTR_Reach_Response: exists-trace
  "Ex A B n #i. ResponseCreated(B,A,n) @ i"

lemma SylphTR_Reach_Commit: exists-trace
  "Ex A B n #i. Commit(A,B,n) @ i"

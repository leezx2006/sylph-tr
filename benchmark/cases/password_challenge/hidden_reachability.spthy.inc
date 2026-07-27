lemma SylphTR_Reach_Response: exists-trace
  "Ex A n #i. ResponseCreated(A,n) @ i"

lemma SylphTR_Reach_Accepted: exists-trace
  "Ex A n #i. Accepted(A,n) @ i"

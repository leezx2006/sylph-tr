lemma SylphTR_Reach_Responder: exists-trace
  "Ex A B k #i. ResponderKey(B,A,k) @ i"

lemma SylphTR_Reach_Commit: exists-trace
  "Ex A B k #i. Commit(A,B,k) @ i"

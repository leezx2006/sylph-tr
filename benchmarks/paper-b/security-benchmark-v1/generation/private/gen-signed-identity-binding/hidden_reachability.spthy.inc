lemma SylphTR_Reach_Running: exists-trace
  "Ex A B n #i. Running(A,B,n) @ i"

lemma SylphTR_Reach_Commit: exists-trace
  "Ex A B n #i. Commit(B,A,n) @ i"

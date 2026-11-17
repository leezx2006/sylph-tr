lemma SylphTR_Reach_Sent: exists-trace
  "Ex A B m #i. Sent(A,B,m) @ i"

lemma SylphTR_Reach_Received: exists-trace
  "Ex A B m #i. Received(B,A,m) @ i"

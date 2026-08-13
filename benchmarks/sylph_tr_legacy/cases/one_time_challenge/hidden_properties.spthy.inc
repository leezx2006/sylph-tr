lemma SylphTR_CommitHasResponse:
  "All A B n #i. Commit(A,B,n) @ i
   ==> (Ex #j. ResponseCreated(B,A,n) @ j)"

lemma SylphTR_UniqueCommit:
  "All A B n #i #j.
     Commit(A,B,n) @ i & Commit(A,B,n) @ j
   ==> #i = #j"

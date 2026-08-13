lemma SylphTR_MessageSecrecy:
  "All m #i. MessageSecret(m) @ i
   ==> not (Ex #j. K(m) @ j)"

lemma SylphTR_ReceiveAuthenticity:
  "All A B m #i. Received(B,A,m) @ i
   ==> (Ex #j. Sent(A,B,m) @ j)"

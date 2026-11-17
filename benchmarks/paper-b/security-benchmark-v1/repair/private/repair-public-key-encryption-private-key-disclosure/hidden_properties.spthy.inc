lemma SylphTR_MessageSecrecy:
  "All m #i. MessageSecret(m) @ i
   ==> not (Ex #j. K(m) @ j)"

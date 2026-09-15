lemma SylphTR_GeneratedSecretNotKnown:
  "All secret #i. Generated(secret) @ i
   ==> not (Ex #j. K(secret) @ j)"

lemma SylphTR_PublishedValueNotKnown:
  "All value #i. Published(value) @ i
   ==> not (Ex #j. K(value) @ j)"

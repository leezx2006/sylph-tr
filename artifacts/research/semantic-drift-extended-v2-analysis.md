# Semantic-drift development analysis

> Development-only mechanism study; not a frozen natural-generation result.

## Mutually exclusive terminal outcomes

| Outcome | Mutants |
|---|---:|
| Analyzed by Tamarin; at least one lemma falsified | 3 |
| Rejected by Typed DSL / deterministic compilation | 6 |
| All generated lemmas verified; independent contract failed | 16 |

Among static survivors, 84.2% were verified but inadequate (Wilson 95% CI 62.4%–94.5%).

## Correlated payload-erasure controls

| Condition | N | Static pass | Tamarin all-lemma verified | Contract pass |
|---|---:|---:|---:|---:|
| model only | 3 | 0 | 0 | 0 |
| property only | 3 | 0 | 0 | 0 |
| joint | 3 | 3 | 2 | 0 |

The three correlation groups are development mechanisms, not an inferential sample. The table supports the causal escape pattern but not a population prevalence claim.

## Paired semantic-gate intervention

| Population | Candidates | Verified-only accepted | Adequacy-gated accepted |
|---|---:|---:|---:|
| Gold | 6 | 6 | 6 |
| Semantic mutants | 25 | 16 | 0 |

On this development mutation suite, the gate reduces false acceptance by 64.0% absolute (100.0% relative) while retaining 100.0% of gold models.
This is a same-candidate counterfactual intervention, not a claim about natural-generation accuracy or a frozen test set.

## By protocol family

| Family | Mutants | Static survivors | Verified inadequate | Certificate killed |
|---|---:|---:|---:|---:|
| compromise_boundary | 2 | 2 | 2 | 2 |
| public_key | 5 | 3 | 2 | 5 |
| replay_resistant_challenge | 2 | 2 | 1 | 2 |
| signature | 8 | 6 | 5 | 8 |
| signed_diffie_hellman | 2 | 2 | 2 | 2 |
| symmetric | 6 | 4 | 4 | 6 |

Analysis hash: `9ee3c736f9ba72f270c81ad4565ea3039b17017ceecffa944374b39bba431af9`

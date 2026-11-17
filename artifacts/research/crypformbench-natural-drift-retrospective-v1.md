# Retrospective natural-generation semantic-drift audit

> This is historical candidate-informed evidence, not a frozen candidate-blind prevalence estimate.

- Persisted candidates: 193
- Completed real Tamarin analysis: 9
- All generated lemmas verified: 1
- Verified security lemma with missing/falsified positive trace: 5
- Strong retrospective verified-drift cases: 1
- Raw-source adequacy certificate rejected: 4 / 9 analyzed candidates

## Strong case

### `018_Minimal_HashChain.spthy`

All generated lemmas are verified, but the candidate emits no action facts, has no exists-trace lemma, and every lemma event is unresolved. The independent reference emits `ChainKey`, `IsSmaller`, `Loop`, `Start`, `Success`.

Candidate: `benchmark/reproduction/tamarin/claude_generation/018_Minimal_HashChain.spthy`  
Reference: `knowledge_base/sources/tamarin-prover-official/examples/loops/Minimal_HashChain.spthy`  
Unresolved lemma events: Check, FinalKey, Key, Success

Requirement evidence:

> #### Goals The primary goal of this protocol is to establish a mechanism for verifying that a given key is indeed a part of the hash chain, thus ensuring the authenticity of messages sent over a potentially insecure channel.
> - **Check**: The verification process involves iterating through the hash chain, checking each key against the original key.
> - **Success**: If the verification process successfully reaches the final key, it concludes that the original key is valid.

## Interpretation

The strong case is a natural instance of correlated event-channel drift: protocol progress is encoded only as state facts in rule conclusions while generated lemmas refer to the same vocabulary as trace actions. Tamarin proves the universal implications because their action antecedents are unreachable. A positive-trace and action-producer adequacy contract rejects it.

Report hash: `0e7a21daec65585132957180ec48d8b0540ef11b281b374067a4fa8cec1372b6`

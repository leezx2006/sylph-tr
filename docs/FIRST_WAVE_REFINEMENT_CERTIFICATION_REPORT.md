# First-wave refinement and certification report

Date: 2026-08-29

## Toolchain

The active verifier is Tamarin 1.12.0 with Maude 3.2.1. Tamarin reports both
the Maude version and installation check as OK. Certificates bind the Tamarin
binary hash, Tamarin version, Maude binary hash, and Maude version. Maude 3.5.1
remains installed side-by-side but is not selected for these runs because it
caused a material proof-search regression on the ISO 9798 models.

## Certified pairs

Seven correct/mutant/repair pairs passed the complete acceptance vector:

| Family | Rule checkpoints | Correct | Mutant | Repair |
|---|---:|---|---|---|
| Needham-Schroeder-Lowe | 21 | executable, secrecy and injective agreement verified | executable; secrecy and injective agreement falsified | exact correct model; all properties verified |
| ISO 9798-2-4 | 30 | five frozen properties verified | `agree_b` falsified; noninjective agreement preserved | all five verified |
| ISO 9798-3-4 | 30 | five frozen properties verified | `agree_b` falsified; noninjective agreement preserved | all five verified |
| ISO 9798-4-4 | 27 | five frozen properties verified | `agree_b` falsified; noninjective agreement preserved | all five verified |
| WPA2 four-way handshake | 27 | thirteen frozen properties verified | three injectivity/freshness targets falsified; noninjective and secrecy properties preserved | all thirteen verified |
| OpenID4VCI holder binding | 42 | execution and holder continuity verified | execution verified; holder continuity falsified in 22 steps | both properties verified |
| IKEv2 | 27 | execution, initiator agreement, and key secrecy verified | execution verified; agreement and secrecy falsified | all three properties verified |

Total: 204 variant-rule checkpoints. The public LLM catalog contains exactly
these seven signed pairs. Repairs are byte-equal to the pinned correct model,
so the semantic-preservation claim is limited to exact model restoration; it
does not claim natural-language-to-model fidelity.

## New protocol normalization

OpenID4VCI selects the upstream `FIXED` and `VULNERABLE` configurations. The
upstream response ciphertext exposed an unused probabilistic-encryption random
variable in a receiving pattern, which strict Tamarin could not derive. The
local model replaces only that response protection with Tamarin's built-in
public-key encryption. Holder-binding state, proof checks, target events, and
the `pkH_cred = pkH_pres` repair remain unchanged.

IKEv2 keeps the upstream correct model except for line-ending normalization.
The injected evaluation fault replaces the initiator's trusted responder-key
lookup with attacker input. It is an evaluation mutation, not a claim that
IKEv2 itself has this vulnerability.

Bluetooth replaces the upstream non-subterm-convergent ad-hoc DH equation with
Tamarin's supported Diffie-Hellman theory. Correct and A1-vulnerable variants
both pass canonical IR round-trip, conservative local derivability, 36 Rule
Seals each, and a 37-step honest numeric-comparison execution proof. The
long-running `data_steal_from_A` security proof is still pending, so Bluetooth
is structurally admitted but is not certified or LLM-eligible.

## Refinement and Seal boundary

Imported-model refinement is exact over Tamarin's canonical typed theory:

`render(import_ir(Tamarin(source))) = Tamarin(source)`

The importer preserves generated restrictions between rules and excludes
single-quoted public constants from variable-origin obligations. Every rule
checkpoint binds its canonical rule hash and local derivability result to a
strict Tamarin check of the complete property-free rule context. This supports
valid models whose source order is not producer-before-consumer, such as IKEv2.

The result does not prove RFC/specification fidelity, computational security,
or implementation correctness. Those remain independent review/refinement
obligations.

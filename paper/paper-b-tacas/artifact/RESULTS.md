# V6 result status

Full experiment: `7f821fff7803c1dd3036b1d157eb92724ef64c3ab797f4e46eb7777bb8c835d9`

The proof endpoint is implemented and calibrated, but the 720-cell V6 matrix is
not complete; no comparative method effect is claimed.

Real-Tamarin calibration evidence:

- Negative legacy candidate: structurally successful under the old bounded
  contract, but `SylphTRB_Executable` is falsified in 1 step and
  `SylphTRB_Authentication` is falsified in 2 steps. Primary endpoint: false.
- Positive ordered-session fixture: executability verified in 4 steps and
  authentication verified in 3 steps. Primary endpoint: true.
- Positive non-leaking fixture: executability verified in 3 steps, secrecy in 2,
  and forward secrecy in 2. Primary endpoint: true.
- Negative leaking fixture: executability remains verified in 3 steps, while
  secrecy and forward secrecy are both falsified in 3 steps. Primary endpoint:
  false, with counterexample evidence retained.
- First real V6 Codex `posthoc_action_sequence` sample: rejected at `SealRule`
  because a later-rule fresh-sort variable had no same-rule `Fr` origin.
- First real V6 Codex `raw_text` sample: event contract covered, but base Tamarin
  rejected illegal equation syntax. Both samples remain failures in the V6
  denominator.

The prior deterministic conformance evidence remains diagnostic: 40/40 gold
traces, 500/500 model-visible prefixes, 80/80 Lean boundary checks, 9/9 stable
certificate classes, and 40/40 canonical syntax/wellformedness checks.

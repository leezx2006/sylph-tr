# Environment fingerprint

- Host: Windows, Asia/Shanghai timezone.
- Lean: 4.33.0, existing installation under `D:\Lean4\elan`.
- Tamarin: 1.12.0 at `/usr/local/bin/tamarin-prover` in WSL Ubuntu 24.04.
- Maude: 3.2. Tamarin reports this exact version as unsupported; the warning is
  retained and is a threat to validity.
- Provider: ChatGPT-authenticated Codex CLI, `gpt-5.6-sol`, reasoning effort
  `low`. Temperature and sampling-seed control are not exposed. Provider model,
  CLI hash, call audit, and usage are saved per workflow.
- Bridge: `tools/environment/tamarin-wsl.cmd` and `.ps1`; no Tamarin or Maude
  redeployment was performed for the experiment.

The final package manifest records source, experiment, state, rendered source,
and result hashes. Secrets and `.env.local` are excluded.

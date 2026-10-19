# Experiment budgets and byte-bound proof execution

Paper-B uses one monotonic deadline per frozen workflow cell, including generation,
provider format/schema retries, Lean checks, static checks and final security
proofs. `max_tamarin_calls_per_workflow` counts host Tamarin invocation attempts;
a rejected startup consumes a reservation and is never refunded. Each call is
limited by the remaining workflow and experiment time. A static invocation with
`--prove` counts once; each subsequent per-lemma subprocess counts separately.
This is a host process budget, not a count of Tamarin's internal proof steps.

`execution_budget.py` shares counters through nested context scopes. Parallel
checker workers copy the context and reserve under shared locks. Supported
DeepSeek HTTP attempts and Codex CLI host invocations reserve at their transport
boundaries, so host retries consume the same allowance. The independent
compatibility canonical pipeline also creates a workflow budget; it cannot
reset an enclosing Paper-B budget.

Historical manifests without a `budget.global_budget` use the full registered
matrix size times the per-workflow caps. Optional stricter global fields are
`max_wall_seconds`, `max_model_calls`, `max_tamarin_calls`, and
`max_observed_tokens` when a token ceiling is configured. Scheduling filters do
not create a fresh global allowance. Future manifests should freeze explicit
global caps as part of their new version; existing frozen inputs are not edited.

The runner atomically persists `execution-budget.json` before dispatch and after
observing usage. Resume checks its digest and experiment identity, includes
archived infrastructure attempts, and retains per-cell usage across those
retries. An interrupted workflow without a terminal record requires artifact
reconciliation before resume. Old records lacking budget evidence are preserved
and cannot silently acquire a fresh budget. Record/checkpoint hashes protect
against accidental corruption within the trusted host; they are not signatures
against an attacker controlling the output directory. A budget exhaustion,
cancellation, or infrastructure failure gives a nonzero CLI exit. A completed
experiment may legitimately contain negative security endpoints; those remain
in its frozen denominator.

Token accounting is an after-call observation. One indivisible provider call
can cross the observed ceiling, at which point the workflow fails and no next
request is allowed. Missing usage is reported explicitly. Estimated context
tokens, requested output limits and observed tokens are different values.
Codex CLI internal sampling/reconnection attempts are not fully observable or
hard limited by the host request count. These controls are not an exact token
or monetary spending guarantee.

`check_file` and standalone `run_proof` execute private byte-exact snapshots.
The result binds the source hash, a relative dependency manifest and its bundle
hash, actual snapshot path, effective timeout, command and runtime identity.
Confined quoted relative includes are copied; escaping or unsupported include
syntax and unbound verifier parameters are rejected. Original files and the
execution snapshot are checked after the invocation. Changes, deletion, capture
errors, unknown, timeout and cancellation cannot become positive evidence.
Resumable queues keep their existing per-attempt snapshot and bind the nested
adapter's actual execution cwd and timeout when validating supervisor receipts.

Phase-4 preflight now uses the same bounded supervisor, source snapshots and
verified toolchain identity, serially. It requires demonstrated hard memory
enforcement and rechecks identity after each attempt. `--vm` fails before any
SSH connection because no bounded, identity-bound SSH transport is implemented.
Missing WSL2 enforcement remains a deployment blocker; neither preflight nor an
offline passing test overrides it. Echoed comments and duplicate verdict rows
are rejected by the common proof parser.

Offline regression commands (no real model or Tamarin calls):

```powershell
New-Item -ItemType Directory -Path 'D:\sylph-tr\.local\tmp\proof' -Force | Out-Null
$env:TEMP='D:\sylph-tr\.local\tmp\proof'; $env:TMP=$env:TEMP
D:\sylph-tr\.venv\Scripts\python.exe -m pytest tests/unit/test_experiment_execution_budget.py tests/unit/test_direct_proof_snapshot.py tests/unit/test_proof_evidence_binding.py tests/unit/test_resumable_proofs.py tests/unit/test_checker.py tests/integration/test_canonical_pipeline.py tests/integration/test_codex_cli_provider.py tests/regression/test_paper_b_security_endpoint.py tests/regression/test_paper_b_runner_endpoint_prompt.py -q
```

Real verification still requires the authorized original frozen manifests,
supported memory enforcement, configured provider and independent fidelity trust,
and a separately approved real-experiment budget. This repair does not supply
missing historical inputs, run paid inference, reboot Windows, convert WSL, or
claim a successful real security experiment.

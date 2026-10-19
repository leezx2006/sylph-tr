# Checked static certificates in canonical search

Version `sylph-tr.bound-stable-error/2.0` connects the existing nine stable-error
families to independent Lean checks. No new security or compiler-refinement
theorem is claimed. `stable_error_certificate_sound`, `rejection_sound` and the
goal-parametric no-false-rejection results apply to static completions which
preserve the committed fragment: sealed rules, their binders and occurrences.
They do not cover arbitrary protocol redesign, beam completeness, source
fidelity, Tamarin's full execution semantics or external prover soundness.

The canonical runtime supplies its host contract/lineage hash, workflow branch,
cancellation callback and cumulative search budget to
`search_with_retrieval_context`. Both the goal and environment candidate loops
consume `CanonicalCertificateSearch` before selecting a candidate. The actual
candidate compiler emits the target, then the independent canonical surface
lowering reads its bytes. Each real materialized candidate is inspected as a
chain of draft/sealed rule prefixes. This is **after candidate materialization**;
it is not incremental checking of the knowledge graph's partial enumeration.
The ordinary canonical kernel gate independently checks the selected artifact
later. A search check cannot stand in for that gate or final acceptance.

Materializers now carry a request-local `CompiledCandidate` proposal. Its
ordinary JSON artifact remains unchanged; the private projection is copied on
read and bound to the actual environment/plan. The certificate entry avoids
one repeated compile, then performs independent lowering and current kernel
checks. An explicit host compiler override still executes. No checked/prunable
flag is cached. This does not implement partial knowledge-graph certificate
pruning or establish general search speedup; the scoped comparison and limits
are documented in the [architecture update](../architecture/architecture-remediation-20261018.md).

| Outcome | Consequence |
| --- | --- |
| Draft lacks binder, fresh origin or input producer | Open obligation; the branch may still be completed. |
| A producer rule has not been added yet | Open global obligation; no stable impossibility certificate is inferred. |
| Valid nonempty stable certificate, rechecked by the independent kernel | Prune only that committed static branch. |
| Incorrect, stale, malformed or cross-branch certificate | Stop without semantic pruning. |
| Unsupported lowering, missing tool, unknown result, timeout, cancellation or budget exhaustion | Stop with the actual reason; never infer that no static completion exists. |
| Ranking, candidate limit, exact-graph exclusions or finite schedule enumeration | Separate candidate/search control classification; no stable-error or search-completeness theorem. |

`generate_dynamic_constraints` may propose a witness but cannot hide every
operation merely because the Python finder returned one. The unchecked helper
never grants `branch_prunable`. The proof-backed engine also rejects an empty
certificate inventory rather than approving it by vacuous universal checking.
The direct generator checks the real prefix before schema/model dispatch.

Each proposed certificate binds the exact state, its parent, host contract,
branch, parent branch, semantics version and current checker identity. A prefix
inventory must preserve its committed parents. Certificate shape, bounded
indices, checksums and bindings are validated before any kernel execution.
Independent Lean then checks the witness against the actual state. Plain
Boolean or model-generated `passed`/`verified` values are not accepted as
certificate authority. The production pruning guard requires a real
`LeanKernelClient`, a checked dispatch receipt, the independently reconstructed
probe hash, the pinned actual Lean version and the current checker identity.
A synthetic checker with a correct witness still stops without pruning.
Control-flow tests replace a separate host authority seam explicitly; transport
boundary and real-Lean tests retain the production guard.

`StableCertificateCache` persists **witness proposals only**, never an accepted
or prunable flag. Every cache read validates the current binding and repeats
the independent check. A digest protects against corruption, not an attacker
who controls storage; a rehashed bogus proposal still fails its content check.
The runtime does not silently create a global cache. A host may inject an
engine with a workflow-scoped cache root; paths are not taken from HTTP input.

Kernel execution uses one cumulative search timeout and the surrounding
workflow/global deadline. Each call receives the minimum remaining allowance;
prefix iteration cannot renew either budget. Native children use the owned
process-tree transport. The known WSL Lean adapter additionally runs an owned
Linux process group with a monotonic deadline and a host heartbeat lease.
Cancellation/disconnection terminates that group. A nonce and process-birth
check protect fallback cleanup from signalling an unrelated process. The
supervisor is a lifetime guard, **not a demonstrated hard memory limit**;
existing Tamarin hard-memory/WSL1 rejection is unchanged.

Execution receipts record the probe bytes, actual Lean version, command,
timeout, elapsed time and current source/compiled-olean/transport hashes.
Configured remote executable, interpreter and operating system remain in the
TCB. Hashing source and oleans records both identities; it is not a standalone
proof that arbitrary stale oleans implement different source. New bridge
definitions are checked inline, and the formal artifact build/audit remains a
separate mandatory verification step.

Counters distinguish `kernel_check_attempts` from `kernel_process_calls` and
retain completed receipts on failure. The latter counts host transport dispatch
attempts, including startup failures, rather than successful Lean evaluations,
internal Lean steps or Tamarin proofs. Synthetic kernels report zero real
dispatches and no formal authority. The legacy `lean_checked` field remains a
control-boundary flag for compatibility; only `kernel_authority=real_lean` with
valid execution receipts denotes a real kernel check.

Regression commands, keeping temporary files inside the local checkout:

```powershell
New-Item -ItemType Directory -Path 'D:\sylph-tr\.local\tmp\proof' -Force | Out-Null
$env:TEMP='D:\sylph-tr\.local\tmp\proof'; $env:TMP=$env:TEMP
.venv/Scripts/python.exe -m pytest tests/unit/test_checked_search_certificates.py -m "not real_lean" -q
.venv/Scripts/python.exe -m pytest tests/unit/test_checked_search_certificates.py tests/unit/test_direct_tamarin_online.py tests/unit/test_direct_tamarin_generator.py -m real_lean -q
```

The real group fails when the installed Lean toolchain is unavailable; it does
not skip. It covers all nine original certificates, wrong witnesses, actual
candidate target drift and next-candidate survival, and marker-controlled WSL
Lean cancellation. Offline process/control doubles are explicitly separate.
No language-model request or real Tamarin proof is made by these regressions.

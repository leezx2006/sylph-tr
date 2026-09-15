"""Real prover regression for queue integrity; deliberately damaged test data.

Never point this at an existing directory. No LLM, production queue or historic
experiment is used. The fresh local HMAC key is test-only, not a release signer.
"""
from __future__ import annotations

import argparse
from copy import deepcopy
import hashlib
import json
from pathlib import Path
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "src"))

from sylph_tr.hashing import canonical_sha256
from sylph_tr.verification.checker import CheckConfig, check_file
from sylph_tr.verification.resumable_proofs import ResumableProofConfig, ResumableProofQueue, proof_endpoint_from_queue
from dataclasses import asdict


MODEL = '''theory QueueBindingVerification
begin
rule Start:
  [ Fr(~n) ] --[ Done(~n) ]-> []
lemma Reach:
  exists-trace
  "Ex n #i. Done(n) @ i"
lemma Unique:
  "All n #i #j. Done(n) @ i & Done(n) @ j ==> #i = #j"
end
'''
PROPERTIES = [{"id": "Reach", "kind": "exists_trace"}, {"id": "Unique", "kind": "trace_property"}]


def digest(path):
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


def write(path, data):
    Path(path).write_text(json.dumps(data, ensure_ascii=False, indent=2) + "\n", encoding="utf-8", newline="\n")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    output = args.output.resolve()
    output.mkdir(parents=True, exist_ok=False)
    launcher = str(ROOT / "tools/environment/tamarin-wsl.cmd")
    summary = {"development_only": True, "contains_intentionally_invalid_evidence": True,
               "model_calls": 0, "new_proof_calls": 0, "cache_reuses": 0, "checks": [],
               "source_root": str(ROOT), "reproduce": f'python -B tools/evaluation/verify_proof_evidence_binding.py --output "<new-directory>"'}
    paths = [Path(__file__), ROOT / "src/sylph_tr/verification/resumable_proofs.py",
             ROOT / "src/sylph_tr/verification/proofs.py", ROOT / "src/sylph_tr/verification/environment.py"]
    summary["source_sha256"] = {str(p.relative_to(ROOT)): digest(p) for p in paths}
    summary["git_head"] = subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=ROOT, text=True).strip()
    summary["git_status"] = subprocess.check_output(["git", "status", "--porcelain"], cwd=ROOT, text=True, encoding="utf-8", errors="replace")

    def record(name, passed, **details):
        row = {"name": name, "passed": passed, **details}
        summary["checks"].append(row)
        write(output / "summary.json", summary)
        print(json.dumps(row, ensure_ascii=False), flush=True)
        if not passed:
            raise AssertionError(name)

    model = output / "original.spthy"
    model.write_bytes(MODEL.encode("utf-8"))
    check = asdict(check_file(model, CheckConfig(tamarin=launcher, timeout_seconds=60, extra_args=("--derivcheck-timeout=59",))))
    write(output / "static-check.json", check)
    record("real_static_check", check["status"] == "passed" and check["return_code"] == 0,
           status=check["status"], model_sha256=digest(model))
    queue = ResumableProofQueue(ResumableProofConfig(tamarin=launcher, store_dir=output / "test-proof-store",
                               timeout_seconds=60, extra_args=("--derivcheck-timeout=59",)))
    write(output / "toolchain.json", queue.toolchain)
    queue.create_or_load(run_id="original", model_source=MODEL, properties=PROPERTIES)
    first = queue.resume("original", on_progress=lambda row: print(json.dumps({"lemma": row["lemma"], "state": row["state"]}), flush=True))
    summary["new_proof_calls"] = sum(row["attempt_count"] for row in first["lemmas"])
    before = proof_endpoint_from_queue(first, queue=queue)
    write(output / "before-manifest.json", first)
    write(output / "before-endpoint.json", before)
    for row in first["lemmas"]:
        write(output / (row["lemma"] + "-proof.json"), row["result"])
    record("new_real_proofs", before["proof_endpoint_passed"] and summary["new_proof_calls"] == 2,
           states={row["lemma"]: row["state"] for row in first["lemmas"]})

    queue.create_or_load(run_id="valid-cache", model_source=MODEL, properties=PROPERTIES)
    reused = queue.resume("valid-cache")
    summary["cache_reuses"] = sum(row["cache_hit"] for row in reused["lemmas"])
    record("valid_cache_reused", proof_endpoint_from_queue(reused, queue=queue)["proof_endpoint_passed"]
           and summary["cache_reuses"] == 2 and all(row["attempt_count"] == 0 for row in reused["lemmas"]))
    write(output / "cache-reuse-manifest.json", reused)

    # This target is exclusively owned by this new regression run.
    changed = queue.jobs_dir / "original/model.spthy"
    if changed.resolve().parent != (queue.jobs_dir / "original").resolve():
        raise ValueError("unexpected test target")
    changed.write_bytes(b"theory Changed\nbegin\nend\n")
    drift_endpoint = proof_endpoint_from_queue(first, queue=queue)
    record("endpoint_rejects_model_drift", not drift_endpoint["proof_endpoint_passed"], endpoint=drift_endpoint)
    try:
        queue.resume("original")
    except ValueError as exc:
        record("resume_rejects_model_drift", True, diagnostic=str(exc), changed_model_sha256=digest(changed))
    else:
        record("resume_rejects_model_drift", False)

    # Cache corruption is likewise restricted to this test's freshly produced data.
    cache = queue.cache_dir / (first["lemmas"][0]["proof_key"] + ".json")
    payload = json.loads(cache.read_text(encoding="utf-8"))
    corrupt = deepcopy(payload)
    corrupt["result"]["status"] = "tool_error"
    corrupt["result"]["return_code"] = 1
    corrupt["cache_record_sha256"] = canonical_sha256({k: v for k, v in corrupt.items() if k not in {"cache_record_sha256", "cache_authentication"}})
    write(cache, corrupt)
    queue.create_or_load(run_id="invalid-cache", model_source=MODEL, properties=PROPERTIES)
    try:
        queue.resume("invalid-cache")
    except ValueError as exc:
        record("resume_rejects_cache_corruption", True, diagnostic=str(exc))
    else:
        record("resume_rejects_cache_corruption", False)
    summary["passed"] = all(row["passed"] for row in summary["checks"])
    summary["artifact_sha256"] = {str(p.relative_to(output)): digest(p) for p in output.rglob("*")
                                  if p.is_file() and p.name not in {"summary.json", ".proof-evidence-key", ".proof-run.lock"}}
    summary["key_warning"] = "Fresh test-only local key; do not publish .proof-evidence-key or treat this damaged test store as production certification."
    write(output / "summary.json", summary)
    print(str(output), flush=True)


if __name__ == "__main__":
    main()

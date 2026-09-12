"""Check tuple normalization against the configured local Tamarin toolchain."""
from dataclasses import asdict
import hashlib
import json
from pathlib import Path
import shutil
import tempfile

from sylph_tr.verification.proofs import ProofConfig, run_proof


def main():
    root = Path(__file__).resolve().parents[2]
    output = Path(tempfile.mkdtemp(prefix="tuple-probe-", dir=root / "artifacts"))
    model = output / "model.spthy"
    shutil.copyfile(root / "tests/fixtures/transcript-tuple-semantics.spthy", model)
    summary = {"development_only": True, "model_calls": 0, "cases": [],
               "model_sha256": hashlib.sha256(model.read_bytes()).hexdigest(),
               "runner_sha256": hashlib.sha256(Path(__file__).read_bytes()).hexdigest()}
    shutil.copyfile(__file__, output / Path(__file__).name)
    for lemma, quantifier, expected in [
        ("Executable", "exists-trace", "verified"),
        ("RightAssociation", "all-traces", "verified"),
        ("WrongLeftAssociation", "all-traces", "falsified"),
        ("PreserveExplicitNesting", "all-traces", "verified"),
        ("WrongFlattening", "all-traces", "falsified"),
    ]:
        proof = asdict(run_proof(model, lemma, quantifier, ProofConfig(
            tamarin=str(root / "tools/environment/tamarin-wsl.cmd"), timeout_seconds=180,
            extra_args=("--derivcheck-timeout=59",))))
        (output / (lemma + ".json")).write_text(json.dumps(proof, ensure_ascii=False, indent=2), encoding="utf-8")
        row = {"lemma": lemma, "status": proof["status"], "expected": expected, "return_code": proof["return_code"]}
        summary["cases"].append(row)
        (output / "summary.json").write_text(json.dumps(summary, ensure_ascii=False, indent=2), encoding="utf-8")
        print(json.dumps(row), flush=True)
    print(output, flush=True)
    if any(r["status"] != r["expected"] or r["return_code"] != 0 for r in summary["cases"]):
        raise SystemExit(1)


if __name__ == "__main__":
    main()

"""Real DSL alpha-capture regression on a fresh development fixture."""
import argparse
from dataclasses import asdict
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[2]
sys.path[:0] = [str(ROOT), str(ROOT / "src"), str(ROOT / "tests")]
from tools.evaluation.verify_authentication_evidence import write_json, sha, collect_proof_toolchain_fingerprint, run_proof, ProofConfig
from unit.test_protocol_dsl import challenge_response
from sylph_tr.generation.protocol_dsl import compile_protocol_dsl

parser = argparse.ArgumentParser(description=__doc__)
parser.add_argument("--output", type=Path, required=True)
args = parser.parse_args()
output = args.output.resolve()
output.mkdir(parents=True, exist_ok=False)
launcher = str(ROOT / "tools/environment/tamarin-wsl.cmd")
identity = collect_proof_toolchain_fingerprint(launcher)
write_json(output / "toolchain.json", identity)
if identity.get("verified_identity") is not True or identity["runtime"].get("tamarin_version") != "1.12.0" or identity["runtime"].get("maude_version") != "3.2.1":
    raise RuntimeError("locked toolchain unavailable")
report = {"new_proofs": 0, "cache_reuses": 0, "old_output_reparses": 0, "model_calls": 0, "cases": []}
for shared in ["Nb2", "Nb22", "i2"]:
    folder = output / shared
    folder.mkdir()
    dsl = challenge_response()
    prop = dsl["security_properties"][1]
    prop["kind"] = "injective_agreement"
    for event in prop["events"]:
        for term in event["arguments"]:
            if term.get("kind") == "variable" and term["name"] == "Na": term["name"] = shared
    compiled = compile_protocol_dsl(dsl)
    # Independent reference: uniqueness per challenge, not a complete response
    # authentication claim. This fixture intentionally has only binary evidence.
    reference = "All x y #k. Event_Complete('Alice','Bob',x,y)@k ==> ((Ex #i. Event_SendChallenge('Alice','Bob',x)@i & i < k) & (All y2 #j. Event_Complete('Alice','Bob',x,y2)@j ==> #j = #k))"
    source = compiled["model_spthy"].rsplit("\nend", 1)[0] + '\nlemma Reference: "' + reference + '"\nend\n'
    write_json(folder / "input.json", dsl)
    write_json(folder / "property-ast.json", compiled["property_ast"])
    path = folder / "model.spthy"
    path.write_bytes(source.encode())
    case = {"name": shared, "proofs": []}
    for lemma, quantifier in [(dsl["security_properties"][0]["id"], "exists-trace"), (prop["id"], "all-traces"), ("Reference", "all-traces")]:
        result = run_proof(path, lemma, quantifier, ProofConfig(tamarin=launcher, timeout_seconds=60))
        write_json(folder / (lemma + ".json"), {**asdict(result), "model_sha256": sha(path.read_bytes()), "stdout_sha256": sha(result.stdout.encode()), "stderr_sha256": sha(result.stderr.encode())})
        row = {"lemma": lemma, "expected": "verified", "actual": result.status, "return_code": result.return_code, "matched": result.status == "verified" and result.return_code == 0}
        case["proofs"].append(row)
        report["new_proofs"] += 1
        print({"case": shared, **row}, flush=True)
    report["cases"].append(case)
    report["passed"] = all(p["matched"] for c in report["cases"] for p in c["proofs"])
    write_json(output / "report.json", report)
raise SystemExit(0 if report["passed"] else 1)

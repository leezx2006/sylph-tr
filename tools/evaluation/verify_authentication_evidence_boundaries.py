"""Additional real binding, comparison and occurrence tests; no model calls."""
import argparse
from copy import deepcopy
from dataclasses import asdict
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[2]
sys.path[:0] = [str(ROOT), str(ROOT / "src"), str(ROOT / "tests")]
from tools.evaluation.verify_authentication_evidence import (
    evidence, chain, write_json, sha, compile_evidence, render_formula,
    collect_proof_toolchain_fingerprint, run_proof, ProofConfig, _forbid_oracle)
sys.addaudithook(_forbid_oracle)


def fixtures():
    for name in ["inequality", "local_equality", "two_occurrences_missing", "two_occurrences_present", "alpha_names"]:
        value = evidence()
        branch = value["alternatives"][0]
        reference = "All s n a k #i. Commit(s,n,a,k)@i ==> (Ex #r #m. Running(s,n,a,k)@r & Middle(s,n,a,k)@m & r < m & m < i)"
        mode = "normal"
        expected = "verified"
        if name == "inequality":
            args = value["trigger"]["arguments"]
            branch["constraints"] = [{"left": deepcopy(args[0]), "operator": "!=", "right": deepcopy(args[1])}]
            branch["order"].append({"left": "run", "operator": "!=", "right": "commit"})
            reference = "All s n a k #i. Commit(s,n,a,k)@i ==> (Ex #r #m. Running(s,n,a,k)@r & Middle(s,n,a,k)@m & r < m & m < i & not (s = n) & not (#r = #i))"
        if name in {"local_equality", "alpha_names"}:
            branch["witnesses"][1]["arguments"][3]["name"] = "Nb2"
            branch["locals"] = ["Nb2"]
            branch["constraints"] = [{"left": deepcopy(branch["witnesses"][1]["arguments"][3]), "operator": "=", "right": deepcopy(value["trigger"]["arguments"][3])}]
            if name == "alpha_names":
                mapping = {"sid": "auth_commit_time", "nonce": "Nb22", "peer": "auth_witness_time", "key": "Nb"}
                value["bindings"] = {"shared": list(mapping.values()), "correlation": ["auth_commit_time"]}
                for event in [value["trigger"], *branch["witnesses"]]:
                    for arg in event["arguments"]: arg["name"] = mapping.get(arg["name"], arg["name"])
                branch["constraints"][0]["right"]["name"] = "Nb"
        if name.startswith("two_occurrences"):
            extra = deepcopy(branch["witnesses"][1])
            extra["id"] = "middle_again"
            branch["witnesses"].append(extra)
            branch["order"] = [{"left": a, "operator": "<", "right": b} for a, b in [("run", "middle"), ("middle", "middle_again"), ("middle_again", "commit")]]
            reference = "All s n a k #i. Commit(s,n,a,k)@i ==> (Ex #r #m #m2. Running(s,n,a,k)@r & Middle(s,n,a,k)@m & Middle(s,n,a,k)@m2 & r < m & m < m2 & m2 < i)"
            if name.endswith("present"): mode = "multiple"
            else: expected = "falsified"
        yield name, value, chain("Test", mode), reference, expected


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    output = args.output.resolve()
    output.mkdir(parents=True, exist_ok=False)
    launcher = str(ROOT / "tools/environment/tamarin-wsl.cmd")
    identity = collect_proof_toolchain_fingerprint(launcher)
    write_json(output / "toolchain.json", identity)
    if not identity.get("verified_identity") or identity["runtime"].get("tamarin_version") != "1.12.0" or identity["runtime"].get("maude_version") != "3.2.1":
        raise RuntimeError("locked toolchain unavailable")
    report = {"new_proofs": 0, "cache_reuses": 0, "old_output_reparses": 0, "model_calls": 0, "cases": []}
    for name, value, rules, reference, expected in fixtures():
        folder = output / name
        folder.mkdir()
        write_json(folder / "input.json", value)
        lemmas = [("Executable", "exists-trace", "Ex s n a k #i. Commit(s,n,a,k)@i", "verified"),
            ("Compiled", "all-traces", render_formula(compile_evidence(value)), expected),
            ("Reference", "all-traces", reference, expected)]
        source = "theory BindingBoundary begin\n" + rules + "\n" + "\n".join(f'lemma {lemma}: {quantifier} "{formula}"' for lemma, quantifier, formula, _ in lemmas) + "\nend\n"
        path = folder / "model.spthy"
        path.write_bytes(source.encode())
        case = {"name": name, "proofs": []}
        for lemma, quantifier, _, expected in lemmas:
            result = run_proof(path, lemma, quantifier, ProofConfig(tamarin=launcher, timeout_seconds=60))
            record = {**asdict(result), "model_sha256": sha(path.read_bytes()), "stdout_sha256": sha(result.stdout.encode()), "stderr_sha256": sha(result.stderr.encode())}
            write_json(folder / (lemma + ".json"), record)
            row = {"lemma": lemma, "expected": expected, "actual": result.status, "return_code": result.return_code, "matched": expected == result.status and result.return_code == 0}
            case["proofs"].append(row)
            report["new_proofs"] += 1
            print({"case": name, **row}, flush=True)
        report["cases"].append(case)
        report["passed"] = all(p["matched"] for c in report["cases"] for p in c["proofs"])
        write_json(output / "report.json", report)
    return 0 if report["passed"] else 1


if __name__ == "__main__":
    raise SystemExit(main())

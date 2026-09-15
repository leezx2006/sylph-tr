"""Fresh real Tamarin formula micro-models, with independent handwritten oracles.

Not protocol generation, standards compliance, or a compiler refinement proof.
No LLM; refuses existing output folders; never loads a protocol catalog.
"""
from __future__ import annotations
import argparse
from copy import deepcopy
from dataclasses import asdict
import hashlib
import json
from pathlib import Path
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[2]
sys.path[:0] = [str(ROOT / "src"), str(ROOT), str(ROOT / "tests")]
from tools.evaluation.verify_canonical_trust_tamarin import _forbid_oracle
sys.addaudithook(_forbid_oracle)

from sylph_tr.generation.authentication_evidence import compile_evidence, VERSION
from sylph_tr.generation.property_ast import compile_property
from sylph_tr.generation.tamarin_ast import render_formula
from sylph_tr.verification.environment import collect_proof_toolchain_fingerprint
from sylph_tr.verification.proofs import run_proof, ProofConfig


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def write_json(path, value):
    path.write_text(json.dumps(value, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")


def evidence(alternative=False, simultaneous=False):
    args = [{"kind": "variable", "name": name, "type": "message"} for name in ["sid", "nonce", "peer", "key"]]
    event = lambda name, action: {"id": name, "action": action, "arguments": deepcopy(args)}
    branch = {"id": "primary", "witnesses": [event("run", "Running"), event("middle", "Middle")],
        "locals": [], "constraints": [], "order": [{"left": "run", "operator": "=" if simultaneous else "<", "right": "middle"},
        {"left": "middle", "operator": "<", "right": "commit"}]}
    branches = [branch]
    if alternative:
        other = deepcopy(branch)
        other["id"] = "secondary"
        for row in other["witnesses"]: row["action"] += "Alt"
        branches.append(other)
    return {"schema_version": VERSION, "mode": "noninjective", "trigger": event("commit", "Commit"),
        "bindings": {"shared": ["sid", "nonce", "peer", "key"], "correlation": ["sid"]},
        "compromise_exceptions": [], "alternatives": branches}


# Handwritten independently of the AST/compiler and checked on the same model.
REFERENCE_CHAIN = "All s n a k #i. Commit(s,n,a,k)@i ==> (Ex #r #m. Running(s,n,a,k)@r & Middle(s,n,a,k)@m & r < m & m < i)"
REFERENCE_ALTERNATIVE = "All s n a k #i. Commit(s,n,a,k)@i ==> ((Ex #r #m. Running(s,n,a,k)@r & Middle(s,n,a,k)@m & r < m & m < i) | (Ex #u #v. RunningAlt(s,n,a,k)@u & MiddleAlt(s,n,a,k)@v & u < v & v < i))"
REFERENCE_SIMULTANEOUS = "All s n a k #i. Commit(s,n,a,k)@i ==> (Ex #r #m. Running(s,n,a,k)@r & Middle(s,n,a,k)@m & #r = #m & m < i)"
REFERENCE_NONINJECTIVE = "All s n a k #i. Commit(s,n,a,k)@i ==> (Ex #r. Running(s,n,a,k)@r & r < i)"
REFERENCE_INJECTIVE = "All s n a k #i. Commit(s,n,a,k)@i ==> ((Ex #r. Running(s,n,a,k)@r & r < i) & (All n2 a2 k2 #j. Commit(s,n2,a2,k2)@j ==> #j = #i))"


def chain(prefix, mode="normal", run="Running", mid="Middle"):
    actual = "s,n,'Alice',k"
    wrong = {"wrong_session": "other,n,'Alice',k", "wrong_nonce": "s,other,'Alice',k",
             "wrong_identity": "s,n,'Bob',k", "wrong_key": "s,n,'Alice',other"}.get(mode, actual)
    start_actions = f"{run}(~s,~n,'Alice',~k)"
    if mode == "simultaneous": start_actions += ", Middle(~s,~n,'Alice',~k)"
    rows = [f"rule {prefix}Start: [Fr(~s),Fr(~n),Fr(~k)] --[ {start_actions} ]-> [{prefix}S0(~s,~n,~k)]"]
    middle = "" if mode in {"skip", "late", "simultaneous"} else f"{mid}({wrong})"
    rows.append(f"rule {prefix}Middle: [{prefix}S0(s,n,k),Fr(~other)] --[ {middle.replace('other', '~other')} ]-> [{prefix}S1(s,n,k)]")
    pre = f"{prefix}S1(s,n,k)"
    if mode == "multiple":
        rows.append(f"rule {prefix}Again: [{pre}] --[ Middle({actual}) ]-> [{prefix}S2(s,n,k)]")
        pre = f"{prefix}S2(s,n,k)"
    post = f"{prefix}Later(s,n,k)" if mode == "late" else f"{prefix}Replay(s,n,k)" if mode == "replay" else ""
    rows.append(f"rule {prefix}Finish: [{pre}] --[ Commit({actual}) ]-> [{post}]")
    if mode == "late": rows.append(f"rule {prefix}Late: [{post}] --[ Middle({actual}) ]-> []")
    if mode == "replay": rows.append(f"rule {prefix}ReplayFinish: [{post}] --[ Commit({actual}) ]-> []")
    return "\n".join(rows)


def models():
    modes = ["normal", "skip", "wrong_session", "wrong_nonce", "wrong_identity", "wrong_key", "late", "multiple", "simultaneous", "alternative", "mixed", "replay"]
    for mode in modes:
        alt, simultaneous = mode in {"alternative", "mixed"}, mode == "simultaneous"
        value = evidence(alt, simultaneous)
        signatures = {name: ["message"] * 4 for name in ["Commit", "Running", "Middle", "RunningAlt", "MiddleAlt"]}
        compiled = render_formula(compile_evidence(value, signatures))
        reference = REFERENCE_ALTERNATIVE if alt else REFERENCE_SIMULTANEOUS if simultaneous else REFERENCE_CHAIN
        rules = chain("Good", "simultaneous" if simultaneous else "normal")
        if alt:
            rules += "\n" + chain("Alt", run="RunningAlt", mid="MiddleAlt")
            if mode == "mixed": rules += "\n" + chain("Mixed", run="Running", mid="MiddleAlt")
        elif mode not in {"normal", "simultaneous"}: rules += "\n" + chain("Test", mode)
        good = mode in {"normal", "multiple", "simultaneous", "alternative", "replay"}
        lemmas = [("Executable", "exists-trace", "Ex s n a k #i. Commit(s,n,a,k)@i", "verified"),
                  ("Compiled", "all-traces", compiled, "verified" if good else "falsified"),
                  ("Reference", "all-traces", reference, "verified" if good else "falsified")]
        if mode in {"normal", "replay"}:
            for injective in [False, True]:
                name = "Injective" if injective else "Noninjective"
                prop = {"kind": "agreement", "lemma_name": name, "goal": None,
                    "trigger": {"action": "Commit", "arguments": ["sid", "nonce", "peer", "key"]},
                    "witness": {"action": "Running", "arguments": ["sid", "nonce", "peer", "key"]},
                    "agreement_variables": ["sid", "nonce", "peer", "key"], "injective": injective, "unique_by": ["sid"] if injective else []}
                formula = render_formula(compile_property(prop)["formula"])
                expected = "falsified" if injective and mode == "replay" else "verified"
                lemmas += [(name, "all-traces", formula, expected), (name + "Reference", "all-traces", REFERENCE_INJECTIVE if injective else REFERENCE_NONINJECTIVE, expected)]
            lemmas.append(("TwoCompletions", "exists-trace", "Ex s1 s2 n1 n2 k1 k2 #i #j. Commit(s1,n1,'Alice',k1)@i & Commit(s2,n2,'Alice',k2)@j & i < j" + (" & s1 = s2" if mode == "replay" else " & not (s1 = s2)"), "verified"))
        source = "theory Authentication_" + mode + " begin\n" + rules + "\n" + "\n".join(f'lemma {name}:\n {quantifier}\n "{formula}"' for name, quantifier, formula, _ in lemmas) + "\nend\n"
        yield mode, value, source, lemmas


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--case", choices=[name for name, *_ in models()])
    args = parser.parse_args()
    output = args.output.resolve()
    output.mkdir(parents=True, exist_ok=False)
    launcher = str(ROOT / "tools/environment/tamarin-wsl.cmd")
    identity = collect_proof_toolchain_fingerprint(launcher)
    write_json(output / "toolchain.json", identity)
    if identity.get("verified_identity") is not True or identity.get("runtime", {}).get("tamarin_version") != "1.12.0" or identity.get("runtime", {}).get("maude_version") != "3.2.1":
        raise RuntimeError("locked toolchain unavailable")
    report = {"model_calls": 0, "new_proofs": 0, "cache_reuses": 0, "old_output_reparses": 0, "cases": [],
        "git_head": subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=ROOT, text=True).strip(),
        "git_status": subprocess.check_output(["git", "status", "--porcelain"], cwd=ROOT, text=True, encoding="utf-8"),
        "scope": "handwritten symbolic formula fixtures, not LLM protocol generation"}
    for name, value, source, lemmas in models():
        if args.case and name != args.case: continue
        folder = output / name
        folder.mkdir()
        path = folder / "model.spthy"
        path.write_bytes(source.encode("utf-8"))
        write_json(folder / "evidence-input.json", value)
        case = {"name": name, "input_sha256": sha(path.read_bytes()), "proofs": []}
        for lemma, quantifier, _, expected in lemmas:
            result = run_proof(path, lemma, quantifier, ProofConfig(tamarin=launcher, timeout_seconds=60))
            raw = asdict(result)
            raw.update(model_sha256=sha(path.read_bytes()), stdout_sha256=sha(result.stdout.encode()), stderr_sha256=sha(result.stderr.encode()))
            write_json(folder / (lemma + ".json"), raw)
            row = {"lemma": lemma, "expected": expected, "actual": result.status, "return_code": result.return_code,
                "matched": result.status == expected and result.return_code == 0}
            case["proofs"].append(row)
            report["new_proofs"] += 1
            print(json.dumps({"case": name, **row}), flush=True)
        report["cases"].append(case)
        report["passed"] = all(p["matched"] for c in report["cases"] for p in c["proofs"])
        write_json(output / "report.json", report)
    return 0 if report["passed"] else 1


if __name__ == "__main__":
    raise SystemExit(main())

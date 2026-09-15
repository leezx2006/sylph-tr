"""Fresh real Tamarin formula-boundary and queue-control experiments, no LLM."""
from __future__ import annotations
import argparse
from copy import deepcopy
from dataclasses import asdict
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[2]
sys.path[:0] = [str(ROOT / "src"), str(ROOT), str(ROOT / "tests")]
from tools.evaluation.verify_canonical_trust_tamarin import _forbid_oracle
sys.addaudithook(_forbid_oracle)

from sylph_tr.generation.protocol_dsl import compile_protocol_dsl, _compile_protocol_properties
from sylph_tr.generation.tamarin_ast import render_formula
from sylph_tr.verification.checker import CheckConfig, check_file
from sylph_tr.verification.proofs import ProofConfig, run_proof
from sylph_tr.verification.environment import collect_proof_toolchain_fingerprint
from sylph_tr.verification.resumable_proofs import ResumableProofConfig, ResumableProofQueue
from unit.test_dsl_semantic_boundaries import authentication_fixture


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--queue-only", action="store_true")
    args = parser.parse_args()
    out = args.output.resolve()
    out.mkdir(parents=True, exist_ok=False)
    tamarin = str(ROOT / "tools/environment/tamarin-wsl.cmd")
    report = {"cases": [], "llm_calls": 0, "old_output_reparses": 0, "cache_hits": 0,
              "scope": "Property compiler on independent symbolic rule fixtures; not whole compiler refinement or LLM generation",
              "git_head": subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=ROOT, text=True).strip()}
    report["toolchain_before"] = collect_proof_toolchain_fingerprint(tamarin)
    report["queue_only"] = args.queue_only
    def save():
        (out / "report.json").write_text(json.dumps(report, indent=2, ensure_ascii=False), encoding="utf-8")
    def prove(name, rules, lemmas):
        if args.queue_only:
            return
        path = out / (name + ".spthy")
        model = "theory Test_" + name + "\nbegin\n" + rules + "\n"
        for lemma, quantifier, formula, expected in lemmas:
            model += f'lemma {lemma}: {"exists-trace" if quantifier == "exists-trace" else ""}\n "{formula}"\n'
        model += "end\n"
        path.write_bytes(model.encode())
        row = {"name": name, "model_sha256": hashlib.sha256(path.read_bytes()).hexdigest(), "proofs": []}
        report["cases"].append(row)
        row["static"] = asdict(check_file(path, CheckConfig(tamarin=tamarin, timeout_seconds=60, max_output_chars=1_000_000)))
        save()
        for lemma, quantifier, formula, expected in lemmas:
            result = asdict(run_proof(path, lemma, quantifier, ProofConfig(tamarin=tamarin, timeout_seconds=60, max_output_chars=1_000_000)))
            result.update(expected=expected, formula_sha256=hashlib.sha256(formula.encode()).hexdigest(),
                          stdout_sha256=hashlib.sha256(result["stdout"].encode()).hexdigest(),
                          stderr_sha256=hashlib.sha256(result["stderr"].encode()).hexdigest())
            row["proofs"].append(result)
            save()
            print(json.dumps({"case": name, "lemma": lemma, "status": result["status"], "expected": expected}), flush=True)
        return path, row

    auth = authentication_fixture()
    auth["security_properties"][1]["authentication_compromise_timing"] = "before_commit"
    auth_formula = render_formula(compile_protocol_dsl(auth)["property_ast"]["properties"][1]["formula_ast"])
    plain = deepcopy(auth)
    plain["security_properties"][1]["compromise_exceptions"] = []
    del plain["security_properties"][1]["authentication_compromise_timing"]
    plain_formula = render_formula(compile_protocol_dsl(plain)["property_ast"]["properties"][1]["formula_ast"])
    # Independent literal reference: never compiled by the function under test.
    reference = "All m #c. Event_Delivered('Alice','Bob',m)@c ==> ((Ex #r. Event_Sent('Alice','Bob',m)@r & r<c) | (Ex #v. Reveal_alice_key('Alice')@v & v<c))"
    honest = "rule Honest: [Fr(~m)] --[Event_Sent('Alice','Bob',~m), Reveal_alice_key('Alice')]-> [H(~m)]\nrule Deliver: [H(m)] --[Event_Delivered('Alice','Bob',m)]-> []\n"
    for name, action, post, expected in [
        ("uncompromised_forgery", "", "", "falsified"),
        ("third_party_reveal", "Reveal_other('Mallory')", "", "falsified"),
        ("target_before", "Reveal_alice_key('Alice')", "", "verified"),
        ("target_after", "", "rule Late: [Late(m)] --[Reveal_alice_key('Alice')]-> []", "falsified")]:
        rules = honest + f"rule Forge: [Fr(~m)] --[{action}]-> [F(~m)]\nrule Accept: [F(m)] --[Event_Delivered('Alice','Bob',m)]-> [{ 'Late(m)' if post else ''}]\n" + post
        prove(name, rules, [("Reach", "exists-trace", "Ex m #i. Event_Delivered('Alice','Bob',m)@i", "verified"),
              ("Compiled", "all-traces", auth_formula, expected), ("Reference", "all-traces", reference, expected),
              ("NoException", "all-traces", plain_formula, "falsified")])

    # The occurrence field denotes a rule instance in honest_trace. Variables
    # are explicit formula bindings: x and y intentionally denote different runs.
    event = lambda name, variable, occurrence: {"action": name, "arguments": [{"kind": "variable", "name": variable, "type": "nonce"}], "occurrence": occurrence}
    witness = {"id": "CompiledDouble", "kind": "exists_trace", "events": [event("A", "x", 0), event("A", "y", 1)]}
    document = {"roles": [], "transitions": [{"id": "Step", "emitted_actions": [{"name": "A"}, {"name": "B"}]}], "security_properties": [witness]}
    double = render_formula(_compile_protocol_properties(document, {"A": ["nonce"], "B": ["nonce"]})[0]["properties"][0]["formula_ast"])
    witness["events"] = [event("A", "x", 0), event("B", "x", 0)]
    simultaneous = render_formula(_compile_protocol_properties(document, {"A": ["nonce"], "B": ["nonce"]})[0]["properties"][0]["formula_ast"])
    for name, repeatable, expected in [("once", False, "falsified"), ("repeatable", True, "verified")]:
        # A linear ticket indexed by a fixed public value can be made repeatedly
        # only in the positive. InitOnce is an explicit fixture restriction about
        # initialization cardinality, not a restriction excluding an attack.
        rules = ("rule Init: [] --[Init()]-> [Ticket()]\n" +
                 ("" if repeatable else 'restriction InitOnce: "All #i #j. Init()@i & Init()@j ==> #i=#j"\n') +
                 "rule Step: [Ticket(), Fr(~n)] --[Event_A(~n),Event_B(~n)]-> []\n")
        prove(name, rules, [("Single", "exists-trace", "Ex x #i. Event_A(x)@i", "verified"),
            ("CompiledDouble", "exists-trace", double, expected),
            ("ReferenceDouble", "exists-trace", "Ex x y #i #j. Event_A(x)@i & Event_A(y)@j & i<j", expected),
            ("CompiledTogether", "exists-trace", simultaneous, "verified"),
            ("ReferenceTogether", "exists-trace", "Ex x #i. Event_A(x)@i & Event_B(x)@i", "verified")])

    queue = ResumableProofQueue(ResumableProofConfig(tamarin=tamarin, store_dir=out / "queue", timeout_seconds=60))
    source = 'theory QueueTest\nbegin\nrule Start: [Fr(~n)] --[A(~n)]-> []\nlemma Reach: exists-trace "Ex n #i. A(n)@i"\nlemma Safe: "All n #i. A(n)@i ==> not(Ex #j. K(n)@j)"\nend\n'
    properties = [{"id": "Reach", "kind": "exists_trace"}, {"id": "Safe", "kind": "secrecy"}]
    queue.create_or_load(run_id="realpause", model_source=source, properties=properties)
    paused = queue.resume("realpause", on_progress=lambda row: queue.pause("realpause") if row["state"] == "verified" else None)
    report["queue_paused"] = paused
    save()
    resumed = queue.resume("realpause")
    report["queue_resumed"] = resumed
    report["queue_check"] = (paused["state"] == "paused" and [r["state"] for r in paused["lemmas"]] == ["verified", "pending"] and resumed["state"] == "verified" and all(r["attempt_count"] == 1 for r in resumed["lemmas"]))
    report["toolchain_after"] = collect_proof_toolchain_fingerprint(tamarin)
    report["passed"] = report["queue_check"] and report["toolchain_before"] == report["toolchain_after"] and all(
        case["static"]["status"] == "passed" and all(p["status"] == p["expected"] and p["return_code"] == 0 for p in case["proofs"]) for case in report["cases"])
    report["new_proof_calls"] = sum(len(c["proofs"]) for c in report["cases"]) + sum(r["attempt_count"] for r in resumed["lemmas"])
    save()
    return 0 if report["passed"] else 1


if __name__ == "__main__":
    raise SystemExit(main())

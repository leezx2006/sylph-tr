"""Fresh, bounded Tamarin regressions for Property AST binder hygiene.

No model calls or caches. Each execution creates a new artifact directory.
The independent reference formula below is handwritten, not compiler output.
"""

from __future__ import annotations

from dataclasses import asdict
from datetime import datetime, timezone
import hashlib
import json
from pathlib import Path
import subprocess
import sys
from uuid import uuid4


ROOT = Path(__file__).resolve().parents[2]
# A D:\sylph-tr editable install can otherwise shadow this checkout.
sys.path.insert(0, str(ROOT / "src"))

from sylph_tr.generation import property_ast as compiler  # noqa: E402
from sylph_tr.verification.checker import CheckConfig, check_file  # noqa: E402
from sylph_tr.verification.environment import collect_proof_toolchain_fingerprint  # noqa: E402
from sylph_tr.verification.proofs import ProofConfig, run_proof  # noqa: E402


REFERENCE = '''// Handwritten reference: preserve n and independently bind both actors.
lemma ReferenceAuthentication:
  "All actor peer nonce #commitTime.
    Commit(actor, peer, nonce) @ #commitTime ==>
    (Ex #runningTime. Running(actor, peer, nonce) @ #runningTime
      & #runningTime < #commitTime
      & not (Ex otherActor otherPeer #otherTime.
          Commit(otherActor, otherPeer, nonce) @ #otherTime
          & not (#commitTime = #otherTime)))"
'''

TWO_COMMITS = '''lemma TwoCommits:
  exists-trace
  "Ex nonce #first #second.
    Commit('alice', 'bob', nonce) @ #first
    & Commit('alice', 'bob', nonce) @ #second
    & #first < #second"
'''


def sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def write_json(path: Path, value) -> None:
    with path.open("x", encoding="utf-8", newline="\n") as handle:
        json.dump(value, handle, ensure_ascii=False, indent=2, sort_keys=True)
        handle.write("\n")


def write_text(path: Path, value: str) -> None:
    with path.open("x", encoding="utf-8", newline="\n") as handle:
        handle.write(value)


def document() -> tuple[dict, dict]:
    trigger = {"action": "Commit", "arguments": ["a", "a2", "n"]}
    witness = {"action": "Running", "arguments": ["a", "a2", "n"]}
    properties = [{
        "kind": "reachability", "lemma_name": "Executable", "goal": None,
        "events": [witness, trigger], "ordered": True,
    }]
    for name, injective in (("Authentication", True), ("Noninjective", False)):
        properties.append({
            "kind": "agreement", "lemma_name": name, "goal": "authenticate",
            "trigger": trigger, "witness": witness,
            "agreement_variables": ["a", "a2", "n"],
            "injective": injective, "unique_by": ["n"] if injective else [],
        })
    ir = {
        "action_facts": [{"name": name, "arity": 3} for name in ("Running", "Commit")],
        "goal_lemma_map": [{"lemma": name, "goal": "authenticate"}
                           for name in ("Authentication", "Noninjective")],
    }
    return {"schema_version": "1.0", "properties": properties}, ir


def build_model(name: str, *, duplicate: bool, compiled: dict) -> str:
    second = '''
rule CommitSecond:
  [ S2(n) ] --[ Commit('alice', 'bob', n) ]-> []
''' if duplicate else ""
    conclusion = "[ S2(n) ]" if duplicate else "[]"
    return f'''theory {name}
begin

rule Start:
  [ Fr(~n) ] --[ Running('alice', 'bob', ~n) ]-> [ S1(~n) ]

rule CommitFirst:
  [ S1(n) ] --[ Commit('alice', 'bob', n) ]-> {conclusion}
{second}
''' + "\n\n".join(compiled["rendered_lemmas"]) + "\n\n" + REFERENCE + "\n" + TWO_COMMITS + "\nend\n"


def save_result(folder: Path, name: str, result: dict, model_hash: str, toolchain_hash: str) -> dict:
    for stream in ("stdout", "stderr"):
        write_text(folder / f"{name}.{stream}.txt", result[stream])
    evidence = {
        **result, "model_sha256": model_hash, "toolchain_sha256": toolchain_hash,
        "stdout_sha256": sha256(folder / f"{name}.stdout.txt"),
        "stderr_sha256": sha256(folder / f"{name}.stderr.txt"),
        "execution_kind": "fresh_process_no_cache", "timeout_seconds": 60,
        "working_directory": str(folder),
    }
    write_json(folder / f"{name}.json", evidence)
    return evidence


def main() -> int:
    if not Path(compiler.__file__).resolve().is_relative_to(ROOT / "src"):
        raise RuntimeError("compiler import is not from the current checkout")
    stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    output = ROOT / "artifacts" / "security-verdict-hardening-20260905" / f"real-property-{stamp}-{uuid4().hex[:8]}"
    output.mkdir(parents=True, exist_ok=False)
    tamarin = str(ROOT / "tools" / "environment" / "tamarin-wsl.cmd")
    source_paths = [Path(__file__).resolve(), *(
        ROOT / "src" / "sylph_tr" / item for item in (
            "generation/property_ast.py", "generation/tamarin_ast.py",
            "verification/checker.py", "verification/proofs.py", "verification/environment.py",
        )
    )]
    source_hashes = {str(path.relative_to(ROOT)): sha256(path) for path in source_paths}
    toolchain = collect_proof_toolchain_fingerprint(tamarin)
    write_json(output / "toolchain.json", toolchain)
    runtime = toolchain.get("runtime", {})
    if (toolchain.get("verified_identity") is not True
            or runtime.get("tamarin_version") != "1.12.0"
            or runtime.get("maude_version") != "3.2.1"):
        print(json.dumps({"passed": False, "output": str(output), "reason": "required existing toolchain unavailable"}, ensure_ascii=False))
        return 2
    toolchain_hash = hashlib.sha256(json.dumps(toolchain, sort_keys=True, separators=(",", ":")).encode()).hexdigest()
    raw, ir = document()
    compiled = compiler.compile_property_ast(raw, ir, expected_lemmas=["Executable", "Authentication", "Noninjective"])
    write_json(output / "property-ast.json", raw)
    write_json(output / "protocol-ir-declarations.json", ir)
    write_json(output / "compilation.json", compiled)
    if not compiled["passed"]:
        raise RuntimeError(f"Property AST rejected: {compiled['violations']}")
    runs = []
    all_passed = True
    for variant, duplicate in (("negative", True), ("positive", False)):
        folder = output / variant
        folder.mkdir()
        model = folder / "model.spthy"
        write_text(model, build_model("PropertyHygiene" + variant.title(), duplicate=duplicate, compiled=compiled))
        model_hash = sha256(model)
        check = asdict(check_file(model, CheckConfig(tamarin=tamarin, timeout_seconds=60, extra_args=("--derivcheck-timeout=59",), max_output_chars=0)))
        save_result(folder, "static", check, model_hash, toolchain_hash)
        static_passed = (check["status"] == "passed" and check["return_code"] == 0
                         and check["output_truncated"] is False and sha256(model) == model_hash)
        all_passed = all_passed and static_passed
        expectations = {
            "Executable": ("exists-trace", "verified"),
            "Noninjective": ("all-traces", "verified"),
            "Authentication": ("all-traces", "falsified" if duplicate else "verified"),
            "ReferenceAuthentication": ("all-traces", "falsified" if duplicate else "verified"),
            "TwoCommits": ("exists-trace", "verified" if duplicate else "falsified"),
        }
        if not static_passed:
            runs.append({"variant": variant, "static_passed": False, "proofs": [], "model_sha256": model_hash})
            print(f"{variant}: static rejected; proofs not run", flush=True)
            continue
        proof_rows = []
        for lemma, (quantifier, expected) in expectations.items():
            result = asdict(run_proof(model, lemma, quantifier, ProofConfig(
                tamarin=tamarin, timeout_seconds=60, extra_args=("--derivcheck-timeout=59",), max_output_chars=0,
            )))
            evidence = save_result(folder, lemma, result, model_hash, toolchain_hash)
            matched = (result["status"] == expected and result["return_code"] == 0
                       and result["output_truncated"] is False and sha256(model) == model_hash)
            all_passed = all_passed and matched
            proof_rows.append({"lemma": lemma, "expected": expected, "observed": result["status"],
                               "return_code": result["return_code"], "matched": matched,
                               "result_sha256": sha256(folder / f"{lemma}.json"),
                               "duration_seconds": evidence["duration_seconds"]})
            print(f"{variant}/{lemma}: expected={expected} observed={result['status']} exit={result['return_code']}", flush=True)
        runs.append({"variant": variant, "static_passed": True, "model_sha256": model_hash, "proofs": proof_rows})
    current_hashes = {str(path.relative_to(ROOT)): sha256(path) for path in source_paths}
    source_stable = current_hashes == source_hashes
    after_toolchain = collect_proof_toolchain_fingerprint(tamarin)
    toolchain_stable = toolchain == after_toolchain
    all_passed = all_passed and source_stable and toolchain_stable
    report = {
        "schema_version": "sylph-tr.property-hygiene-real-regression/1.0",
        "passed": all_passed, "output": str(output), "runs": runs,
        "source_sha256_before": source_hashes, "source_sha256_after": current_hashes,
        "source_stable": source_stable, "toolchain_stable": toolchain_stable,
        "toolchain": toolchain, "toolchain_sha256": toolchain_hash,
        "git_head": subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=ROOT, text=True).strip(),
        "compiler_import_path": str(Path(compiler.__file__).resolve()),
        "execution_kind": "fresh_process_no_cache", "llm_calls": 0,
        "boundary": "Concrete binder-hygiene regressions; not full Python-to-Tamarin refinement or general protocol security.",
    }
    write_json(output / "report.json", report)
    print(json.dumps({"passed": all_passed, "output": str(output), "source_stable": source_stable,
                      "toolchain_stable": toolchain_stable, "fresh_static_calls": 2,
                      "fresh_proof_calls": sum(len(row["proofs"]) for row in runs)}, ensure_ascii=False), flush=True)
    return 0 if all_passed else 1


if __name__ == "__main__":
    raise SystemExit(main())

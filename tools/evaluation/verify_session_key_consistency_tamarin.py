"""Fresh, isolated key-agreement regressions; no LLM, oracle or proof cache.

Each invocation creates a new output directory. Negative traces must remain
attacks; this tool neither repairs their rules nor issues certificates.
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
sys.path.insert(0, str(ROOT / "src"))
sys.path.insert(1, str(ROOT / "tests"))

from sylph_tr.generation.protocol_dsl import compile_protocol_dsl
from sylph_tr.generation.semantic_action_plan import compile_semantic_action_plan
from sylph_tr.verification.checker import CheckConfig, check_file
from sylph_tr.verification.environment import collect_proof_toolchain_fingerprint
from sylph_tr.verification.proofs import ProofConfig, run_proof
from unit.test_session_key_consistency import local_key_fixture, transported_key_fixture


# Independently handwritten: full actor/context matching plus explicit key
# equality. Do not produce this reference with the compiler under test.
REFERENCE = '''lemma IndependentKeyEquality:
  "All a b ctx kb #j.
     Event_BobCommit(a,b,ctx,kb) @ #j ==>
     (Ex ka #i. Event_AliceRunning(a,b,ctx,ka) @ #i
       & #i < #j & ka = kb)"
'''


def sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def write_text(path: Path, value: str) -> None:
    with path.open("x", encoding="utf-8", newline="\n") as handle:
        handle.write(value)


def write_json(path: Path, value) -> None:
    write_text(path, json.dumps(value, ensure_ascii=False, sort_keys=True, indent=2) + "\n")


def build_variant(variant: str) -> tuple[dict, dict]:
    env, plan = local_key_fixture() if variant == "independent_keys" else transported_key_fixture()
    projection = compile_semantic_action_plan(plan, env)
    dsl = projection["protocol_dsl"]
    if variant in {"wrong_peer", "wrong_context"}:
        action = next(a for t in dsl["transitions"] for a in t["emitted_actions"] if a["name"] == "BobCommit")
        index, value, type_name = (0, "OtherParty", "agent") if variant == "wrong_peer" else (2, "OtherSession", "nonce")
        action["arguments"][index] = {"kind": "public_constant", "value": value, "type": type_name}
    compiled = compile_protocol_dsl(dsl)
    return {"requirement_environment": env, "semantic_action_plan": plan, "executed_protocol_dsl": dsl,
            "mutation": variant if variant in {"wrong_peer", "wrong_context"} else None}, compiled


def save_result(folder: Path, label: str, result: dict, model_hash: str, toolchain_hash: str) -> dict:
    for stream in ("stdout", "stderr"):
        write_text(folder / f"{label}.{stream}.txt", result[stream])
    evidence = {**result, "model_sha256": model_hash, "toolchain_sha256": toolchain_hash,
                "stdout_sha256": sha256(folder / f"{label}.stdout.txt"),
                "stderr_sha256": sha256(folder / f"{label}.stderr.txt"),
                "execution_kind": "fresh_process_no_cache", "timeout_seconds": 60,
                "working_directory": str(folder)}
    write_json(folder / f"{label}.json", evidence)
    return evidence


def main() -> int:
    stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    output = ROOT / "artifacts" / "key-consistency-fix-20260905" / f"real-{stamp}-{uuid4().hex[:8]}"
    output.mkdir(parents=True, exist_ok=False)
    print(f"output={output}", flush=True)
    tamarin = str(ROOT / "tools/environment/tamarin-wsl.cmd")
    toolchain = collect_proof_toolchain_fingerprint(tamarin)
    write_json(output / "toolchain.json", toolchain)
    runtime = toolchain.get("runtime", {})
    if (toolchain.get("verified_identity") is not True or runtime.get("tamarin_version") != "1.12.0"
            or runtime.get("maude_version") != "3.2.1"):
        write_json(output / "report.json", {"passed": False, "reason": "existing locked toolchain unavailable"})
        return 2
    toolchain_hash = hashlib.sha256(json.dumps(toolchain, sort_keys=True, separators=(",", ":")).encode()).hexdigest()
    source_paths = [Path(__file__).resolve(), ROOT / "tests/unit/test_session_key_consistency.py", *(
        ROOT / "src/sylph_tr" / item for item in (
            "generation/semantic_action_plan.py", "generation/protocol_dsl.py",
            "generation/requirement_semantic_plan.py", "generation/property_ast.py",
            "generation/tamarin_ast.py", "verification/checker.py", "verification/proofs.py",
            "verification/bounded_process.py", "verification/environment.py",
        )
    )]
    source_hashes = {str(path.relative_to(ROOT)): sha256(path) for path in source_paths}
    write_json(output / "source-before.json", source_hashes)
    write_text(output / "git-status.txt", subprocess.check_output(["git", "status", "--short"], cwd=ROOT, text=True, encoding="utf-8"))
    all_passed, runs, static_calls, proof_calls = True, [], 0, 0
    for variant in ("independent_keys", "transported_key", "wrong_peer", "wrong_context"):
        folder = output / variant
        folder.mkdir()
        inputs, compiled = build_variant(variant)
        write_json(folder / "input.json", inputs)
        write_json(folder / "compilation.json", compiled)
        source = compiled["model_spthy"]
        if not source.endswith("end\n"):
            raise ValueError("unexpected compiler model ending")
        model = folder / "model.spthy"
        write_text(model, source[:-4] + REFERENCE + "\nend\n")
        model_hash = sha256(model)
        check = asdict(check_file(model, CheckConfig(tamarin=tamarin, timeout_seconds=60,
                            extra_args=("--derivcheck-timeout=59",), max_output_chars=1_000_000)))
        static_calls += 1
        save_result(folder, "static", check, model_hash, toolchain_hash)
        static_ok = check["status"] == "passed" and check["return_code"] == 0 and not check["output_truncated"] and sha256(model) == model_hash
        all_passed = all_passed and static_ok
        row = {"variant": variant, "static_passed": static_ok, "model_sha256": model_hash, "proofs": []}
        runs.append(row)
        print(f"{variant}/wellformedness: {check['status']} exit={check['return_code']}", flush=True)
        if not static_ok:
            continue
        security_result = "verified" if variant == "transported_key" else "falsified"
        for lemma, quantifier, expected in (
            ("HostDerivedExecutability", "exists-trace", "verified"),
            ("KeyConsistency", "all-traces", security_result),
            ("IndependentKeyEquality", "all-traces", security_result),
        ):
            result = asdict(run_proof(model, lemma, quantifier, ProofConfig(
                tamarin=tamarin, timeout_seconds=60, extra_args=("--derivcheck-timeout=59",), max_output_chars=1_000_000)))
            proof_calls += 1
            save_result(folder, lemma, result, model_hash, toolchain_hash)
            matched = result["status"] == expected and result["return_code"] == 0 and not result["output_truncated"] and sha256(model) == model_hash
            all_passed = all_passed and matched
            row["proofs"].append({"lemma": lemma, "expected": expected, "observed": result["status"],
                "return_code": result["return_code"], "matched": matched, "duration_seconds": result["duration_seconds"],
                "result_sha256": sha256(folder / f"{lemma}.json")})
            print(f"{variant}/{lemma}: expected={expected} observed={result['status']} exit={result['return_code']}", flush=True)
    after_hashes = {str(path.relative_to(ROOT)): sha256(path) for path in source_paths}
    source_stable = after_hashes == source_hashes
    toolchain_stable = collect_proof_toolchain_fingerprint(tamarin) == toolchain
    all_passed = all_passed and source_stable and toolchain_stable
    report = {"schema_version": "sylph-tr.session-key-consistency-regression/1.0", "passed": all_passed,
        "runs": runs, "source_sha256_before": source_hashes, "source_sha256_after": after_hashes,
        "source_stable": source_stable, "toolchain_stable": toolchain_stable, "toolchain_sha256": toolchain_hash,
        "git_head": subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=ROOT, text=True).strip(),
        "fresh_static_calls": static_calls, "fresh_proof_calls": proof_calls, "cache_hits": 0, "llm_calls": 0,
        "boundary": "Key/context/peer agreement regressions only. Positive model sends the key in clear; no secrecy, freshness, standard compliance, full refinement or certificate claim."}
    write_json(output / "report.json", report)
    print(json.dumps({"passed": all_passed, "output": str(output), "fresh_static_calls": static_calls,
                      "fresh_proof_calls": proof_calls, "source_stable": source_stable,
                      "toolchain_stable": toolchain_stable}, ensure_ascii=False), flush=True)
    return 0 if all_passed else 1


if __name__ == "__main__":
    raise SystemExit(main())

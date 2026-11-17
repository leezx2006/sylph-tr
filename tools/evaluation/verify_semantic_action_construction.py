"""Compile public development cases and replay their finite projections in Lean.

No provider, proof queue, Tamarin process or acceptance certificate is created.
Always use a new output directory so previous evidence is not overwritten.
"""
from __future__ import annotations

import argparse
from copy import deepcopy
import hashlib
import json
from pathlib import Path
import shutil
import subprocess
import sys

from sylph_tr.verification.semantic_action_construction_export import export_construction_trace


ROOT = Path(__file__).resolve().parents[2]


def development_cases():
    base = ROOT / "examples/bounded-signature-v1/normal"
    plan = json.loads((base / "plan.json").read_text(encoding="utf-8"))
    env = json.loads((base / "requirement.json").read_text(encoding="utf-8"))
    yield "normal", deepcopy(plan), deepcopy(env), "accepted"
    early = deepcopy(plan)
    ops = early["steps"][2]["operations"]
    ops[3], ops[4] = ops[4], ops[3]
    yield "early-commit", early, deepcopy(env), "rejected"
    # These two cases target the generic elaborator, not the stricter v1 profile.
    generic = deepcopy(env)
    generic.pop("translation_profile")
    network_env = deepcopy(generic)
    for value in network_env["values"]:
        if value["id"] == "verified_auth":
            value["public"] = True
    network_env["messages"][1]["fields"].append("verified_auth")
    network_plan = deepcopy(plan)
    network_plan["steps"][2]["operations"].pop(3)
    yield "network-verified-shape", network_plan, network_env, "rejected"
    state_env, state_plan = deepcopy(generic), deepcopy(plan)
    state_env["states"].append({
        "id": "VerifiedPending", "owner": "Bob", "access_roles": ["Bob"],
        "persistent": False, "initial": False,
        "fields": ["challenge", "auth_transcript", "verified_auth"],
    })
    ops = state_plan["steps"][2]["operations"]
    state_plan["steps"][2]["operations"] = ops[:4] + [
        {"kind": "create_state", "state_id": "VerifiedPending"}
    ]
    state_plan["steps"].append({
        "step_id": "BobFinalize", "role": "Bob", "operations": [
            {"kind": "consume_state", "state_id": "VerifiedPending"},
            {"kind": "emit_commit", "event_id": "BobCommit"}, {"kind": "terminate"},
        ],
    })
    yield "verified-state-continuation", state_plan, state_env, "accepted"
    for public in (False, True):
        key_plan, key_env = deepcopy(plan), deepcopy(generic)
        key_env["values"].append({
            "id": "advertised_pk", "type": {"kind": "VerificationKey", "owner": "Alice", "key_ref": "alice_sk"},
            "creator": None, "public": public,
        })
        key_plan["steps"][2]["operations"][3]["public_key_ref"] = "advertised_pk"
        yield ("public-key-in-scope" if public else "public-key-missing"), key_plan, key_env, ("accepted" if public else "rejected")
    order_plan, order_env = deepcopy(plan), deepcopy(generic)
    for value in order_env["values"]:
        if value["id"] == "verified_auth":
            value["public"] = True
    order_env["states"][0]["fields"] = ["verified_auth", "challenge"]
    ops = order_plan["steps"][0]["operations"]
    ops[0], ops[1] = ops[1], ops[0]
    yield "state-field-diagnostic-order", order_plan, order_env, "rejected"


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--lake", default=shutil.which("lake"))
    args = parser.parse_args()
    if args.lake is None:
        parser.error("Lean Lake is required; no proof result will be fabricated")
    output = args.output.resolve()
    output.mkdir(parents=True, exist_ok=False)
    summary = {
        "development_only": True, "full_refinement_proved": False,
        "certification_unlocked": False, "model_calls": 0, "tamarin_calls": 0,
        "cases": [], "status": "running",
    }

    def save(path, value):
        path.write_text(json.dumps(value, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")

    def command(name, arguments):
        proc = subprocess.run([args.lake, *arguments], cwd=ROOT / "formal",
                              capture_output=True, text=True, encoding="utf-8", timeout=60)
        record = {"command": [args.lake, *arguments], "exit_code": proc.returncode,
                  "stdout": proc.stdout, "stderr": proc.stderr}
        save(output / f"{name}.json", record)
        return record

    try:
        summary["toolchain"] = command("toolchain", ["env", "lean", "--version"])
        summary["build"] = command("build", ["build"])
        if summary["build"]["exit_code"]:
            raise RuntimeError("formal library build failed; see build.json")
        for name, plan, env, expected in development_cases():
            case_dir = output / name
            case_dir.mkdir()
            save(case_dir / "plan.json", plan)
            save(case_dir / "requirement.json", env)
            report = export_construction_trace(plan, env)
            save(case_dir / "export.json", report)
            witness = case_dir / "Witness.lean"
            witness.write_text(report["lean_source"], encoding="utf-8", newline="\n")
            if report["model_spthy"]:
                (case_dir / "model.spthy").write_text(report["model_spthy"], encoding="utf-8", newline="\n")
            replay = command(f"{name}-lean", ["env", "lean", str(witness)])
            record = {
                "name": name, "python_outcome": report["python_outcome"],
                "operation_count": report["operation_count"],
                "successful_operations": sum(x["checked"] for x in report["observations"]),
                "diagnostic": report["diagnostic"], "model_sha256": report["model_sha256"],
                "plan_sha256": report["source_plan_sha256"],
                "requirement_sha256": report["requirement_sha256"],
                "lean_source_sha256": report["lean_source_sha256"],
                "lean_exit_code": replay["exit_code"],
                "finite_projection_checked": replay["exit_code"] == 0,
                "full_refinement_proved": False,
            }
            summary["cases"].append(record)
            save(output / "summary.json", summary)
            if report["python_outcome"] != expected or replay["exit_code"]:
                raise RuntimeError(f"correspondence failed for {name}")
        normal = json.loads((output / "normal/export.json").read_text(encoding="utf-8"))
        lines = normal["lean_source"].splitlines()
        index = next(i for i, line in enumerate(lines)
                     if line.startswith("example : ") and ' ["verified_auth"] ' in line)
        lines[index] = lines[index].replace(' ["verified_auth"] ', " [] ")
        corrupted = output / "WrongExpectedCapability.lean"
        corrupted.write_text("\n".join(lines) + "\n", encoding="utf-8", newline="\n")
        negative = command("negative-control", ["env", "lean", str(corrupted)])
        summary["negative_control"] = {
            "exit_code": negative["exit_code"],
            "rejected_false_expectation": negative["exit_code"] != 0
                and "decide" in negative["stdout"] and "false" in negative["stdout"],
            "description": "Remove the actual verification capability from one expected post-state",
        }
        if not summary["negative_control"]["rejected_false_expectation"]:
            raise RuntimeError("wrong expected capability did not cause the expected proof failure")
        paths = {Path(__file__).resolve()}
        for name, module in list(sys.modules.items()):
            filename = getattr(module, "__file__", None)
            if name.startswith("sylph_tr.") and filename:
                source = Path(filename).resolve()
                if source.is_relative_to(ROOT / "src") and source.suffix == ".py":
                    paths.add(source)
        paths.update((ROOT / "formal/SylphTRFormal").glob("*.lean"))
        paths.add(ROOT / "formal/SylphTRFormal.lean")
        summary["source_sha256"] = {
            path.relative_to(ROOT).as_posix(): hashlib.sha256(path.read_bytes()).hexdigest()
            for path in sorted(paths)
        }
        summary["status"] = "passed"
    except Exception as error:
        summary["status"] = "failed"
        summary["error"] = f"{type(error).__name__}: {error}"
        raise
    finally:
        save(output / "summary.json", summary)
    print(f"{len(summary['cases'])} finite construction cases and one failing-expectation control checked: {output}")


if __name__ == "__main__":
    main()

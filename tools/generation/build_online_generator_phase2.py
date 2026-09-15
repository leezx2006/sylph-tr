"""Build a hash-bound phase-two online-generator contract and test artifact."""

from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path
import subprocess
import sys
from typing import Any, Mapping


ROOT = Path(__file__).resolve().parents[2]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from sylph_tr.hashing import canonical_sha256  # noqa: E402
from sylph_tr.generation.online_actions import (  # noqa: E402
    FORBIDDEN_OPERATION_KINDS,
    OPERATION_REGISTRY,
    apply_and_persist_online_operation,
    build_authorized_operation,
    operation_registry_contract,
    verify_persisted_online_workflow,
    verify_online_bindings,
)
from sylph_tr.generation.online_state import (  # noqa: E402
    ONLINE_STATE_SCHEMA_VERSION,
    OnlineStateStore,
    new_online_state,
    online_state_sha256,
)


def _write_json(path: Path, value: Mapping[str, Any]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(
        json.dumps(value, ensure_ascii=False, indent=2, sort_keys=True) + "\n",
        encoding="utf-8",
    )


def _file_sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for block in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(block)
    return digest.hexdigest()


def _run_test(command: list[str], log_path: Path) -> dict[str, Any]:
    completed = subprocess.run(
        command,
        cwd=ROOT,
        check=False,
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
    )
    log_path.write_text(
        completed.stdout + completed.stderr,
        encoding="utf-8",
    )
    return {
        "command": command,
        "exit_code": completed.returncode,
        "log": log_path.name,
        "log_sha256": _file_sha256(log_path),
    }


def build(output_dir: Path) -> dict[str, Any]:
    if output_dir.exists() and any(output_dir.iterdir()):
        raise RuntimeError(f"refusing to overwrite non-empty artifact directory: {output_dir}")
    output_dir.mkdir(parents=True, exist_ok=True)

    registry_path = output_dir / "OPERATION_REGISTRY.json"
    _write_json(registry_path, operation_registry_contract())

    corpus_path = ROOT / "knowledge_base" / "active" / "manifest.json"
    graph_path = ROOT / "knowledge_base" / "active" / "dependency_edges.jsonl"
    state = new_online_state(
        "phase2-contract-demo",
        protocol_id="PhaseTwoProtocol",
        security_goals=[
            {
                "id": "secret_na",
                "kind": "secrecy",
                "goal": "The nonce Na remains secret between Alice and Bob.",
            }
        ],
        evidence_bindings={
            "corpus_hash": _file_sha256(corpus_path),
            "graph_hash": _file_sha256(graph_path),
            "governance_hash": None,
            "retrieval_hash": None,
        },
        evidence_items=[
            {
                "evidence_id": "current-corpus-manifest",
                "source": str(corpus_path.relative_to(ROOT)).replace("\\", "/"),
                "content_sha256": _file_sha256(corpus_path),
            }
        ],
    )
    store = OnlineStateStore(output_dir / "STATE_STORE")
    initial_state_sha256 = store.create(state)
    for index, role in enumerate(("Alice", "Bob"), start=1):
        action = build_authorized_operation(
            state,
            "AddRole",
            {"role_id": role, "initial_knowledge": []},
            operation_id=f"phase2-add-role-{index}",
            provenance={
                "actor_kind": "backend",
                "actor_id": "phase2-artifact-builder",
                "evidence_ids": ["current-corpus-manifest"],
            },
        )
        state = apply_and_persist_online_operation(store, state, action)
    store_verification = store.verify("phase2-contract-demo")
    binding_verification = verify_online_bindings(state)
    replay_verification = verify_persisted_online_workflow(
        store, "phase2-contract-demo"
    )
    recomputation_path = output_dir / "RECOMPUTATION.json"
    _write_json(recomputation_path, binding_verification)

    test_runs = [
        _run_test(
            [sys.executable, "-m", "unittest", "-v", "tests.unit.test_online_generation"],
            output_dir / "phase2-tests.log",
        ),
        _run_test(
            [
                sys.executable,
                "-m",
                "unittest",
                "-v",
                "tests.unit.test_protocol_dsl",
                "tests.unit.test_deterministic_codegen",
                "tests.integration.test_obligation_workflow",
                "tests.regression.test_phase4_verifier_search",
                "tests.unit.test_online_generation",
            ],
            output_dir / "phase2-regression-tests.log",
        ),
    ]

    manifest_path = output_dir / "STATE_STORE" / "phase2-contract-demo" / "manifest.json"
    ledger_path = output_dir / "STATE_STORE" / "phase2-contract-demo" / "ledger.jsonl"
    git_commit = subprocess.run(
        ["git", "rev-parse", "HEAD"],
        cwd=ROOT,
        check=True,
        capture_output=True,
        text=True,
    ).stdout.strip()
    dirty = bool(
        subprocess.run(
            ["git", "status", "--porcelain"],
            cwd=ROOT,
            check=True,
            capture_output=True,
            text=True,
        ).stdout.strip()
    )
    passed = (
        all(run["exit_code"] == 0 for run in test_runs)
        and binding_verification["passed"] is True
        and replay_verification["passed"] is True
        and store_verification["transition_count"] == 2
        and not (FORBIDDEN_OPERATION_KINDS & set(OPERATION_REGISTRY))
    )
    report_body = {
        "schema_version": "sylph-tr.online-generator-phase2-report/1.0",
        "status": "passed" if passed else "failed",
        "git_commit": git_commit,
        "git_dirty": dirty,
        "online_state_schema_version": ONLINE_STATE_SCHEMA_VERSION,
        "state_tuple": ["A", "Gamma", "Sigma", "O", "F", "E"],
        "operation_count": len(OPERATION_REGISTRY),
        "operation_registry_sha256": operation_registry_contract()["registry_sha256"],
        "forbidden_operations": sorted(FORBIDDEN_OPERATION_KINDS),
        "initial_state_sha256": initial_state_sha256,
        "final_state_sha256": online_state_sha256(state),
        "evidence_root_sha256": state["E"]["evidence_root_sha256"],
        "binding_verification": binding_verification,
        "replay_verification": replay_verification,
        "state_store_verification": store_verification,
        "model_calls": {
            "count": 0,
            "models": [],
            "input_tokens": 0,
            "output_tokens": 0,
            "call_hashes": [],
        },
        "tamarin_calls": 0,
        "test_runs": test_runs,
        "artifacts": {
            "OPERATION_REGISTRY.json": _file_sha256(registry_path),
            "RECOMPUTATION.json": _file_sha256(recomputation_path),
            "STATE_STORE/phase2-contract-demo/manifest.json": _file_sha256(manifest_path),
            "STATE_STORE/phase2-contract-demo/ledger.jsonl": _file_sha256(ledger_path),
        },
    }
    report = {**report_body, "report_sha256": canonical_sha256(report_body)}
    _write_json(output_dir / "PHASE2.json", report)
    return report


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    report = build(args.output.resolve())
    print(json.dumps(report, ensure_ascii=False, indent=2, sort_keys=True))
    return 0 if report["status"] == "passed" else 1


if __name__ == "__main__":
    raise SystemExit(main())

"""Sign structural fidelity reviews and rerun the strict signature pilot gate.

The evaluator private key is required as an external input and must live
outside the experiment directory.  This command does not generate keys and
does not let the graph search author its own fidelity verdict.
"""

from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path
import sys
from typing import Any

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
)


ROOT = Path(__file__).resolve().parents[2]
SOURCE = ROOT / "src"
if str(SOURCE) not in sys.path:
    sys.path.insert(0, str(SOURCE))

from sylph_tr.benchmark.semantic_action_pipeline import (
    SemanticActionPipelineConfig,
    make_semantic_action_fidelity_evidence,
    run_semantic_action_pipeline,
)
from sylph_tr.benchmark.signature_operator_fidelity import (
    review_signature_goal_fidelity,
    review_signature_operator_fidelity,
)
from sylph_tr.verification.checker import resolve_tamarin_binary
from sylph_tr.benchmark.signature_common_goal_review import review_signature_goal_candidate


def _read_json(path: Path) -> dict[str, Any]:
    value = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(value, dict):
        raise ValueError(f"expected JSON object: {path}")
    return value


def _write_json(path: Path, value: Any) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(
        json.dumps(value, ensure_ascii=False, indent=2, sort_keys=True) + "\n",
        encoding="utf-8",
        newline="\n",
    )


def _file_sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def _strict_run_id(case_id: str) -> str:
    """Bound generated Rule Seal paths below legacy Windows MAX_PATH."""

    return "sr-" + hashlib.sha256(case_id.encode("utf-8")).hexdigest()[:12]


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--artifact-dir",
        type=Path,
        default=Path("artifacts/signature-operator-search-pilot-20260903/full10"),
    )
    parser.add_argument("--tamarin", default="tools/environment/tamarin-wsl.cmd")
    parser.add_argument("--source-dir", type=Path)
    parser.add_argument("--source-kind", choices=("composition", "workflow"), default="composition")
    parser.add_argument("--review-mode", choices=("legacy", "goal_common"), default="legacy")
    parser.add_argument("--private-key", type=Path, required=True)
    parser.add_argument(
        "--evaluator",
        default="researcher-signature-pilot-structural-review/1",
    )
    parser.add_argument("--rule-seal-timeout", type=float, default=180.0)
    parser.add_argument("--static-timeout", type=float, default=180.0)
    parser.add_argument("--proof-timeout", type=float, default=180.0)
    return parser.parse_args()


def main() -> int:
    args = parse_args()
    if args.source_kind == "workflow" and args.review_mode != "goal_common":
        raise SystemExit("workflow sources require common goal review")
    source_dir = args.source_dir or args.artifact_dir
    if args.review_mode == "goal_common" or args.source_dir is not None:
        if args.artifact_dir.exists():
            raise SystemExit("review output already exists; use a fresh artifact directory")
        if source_dir.resolve() == args.artifact_dir.resolve():
            raise SystemExit("common review requires a separate source directory")
    if args.artifact_dir.resolve() in args.private_key.resolve().parents:
        raise SystemExit("the evaluator private key must remain outside experiment artifacts")
    private_pem = args.private_key.resolve().read_bytes()
    private_key = serialization.load_pem_private_key(private_pem, password=None)
    if not isinstance(private_key, Ed25519PrivateKey):
        raise SystemExit("the evaluator key must be Ed25519")
    public_pem = private_key.public_key().public_bytes(
        serialization.Encoding.PEM,
        serialization.PublicFormat.SubjectPublicKeyInfo,
    )
    baseline = _read_json(source_dir / "REPORT.json")
    positive_ids = [
        str(row["case_id"])
        for row in baseline["records" if args.source_kind == "workflow" else "cases"]
        if args.source_kind == "workflow" or row.get("expected") == "synthesis_supported"
    ]
    if not positive_ids or len(set(positive_ids)) != len(positive_ids):
        raise SystemExit("review requires nonempty unique positive case ids")
    for case_id in positive_ids:
        if not case_id or any(c not in "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_-" for c in case_id):
            raise SystemExit("unsafe case id")
        if args.review_mode == "goal_common" and not (source_dir / case_id / "public-signature-goal.json").is_file():
            raise SystemExit("common review requires a frozen public signature goal for every case")
    tamarin = resolve_tamarin_binary(args.tamarin)
    records: list[dict[str, Any]] = []
    for case_id in positive_ids:
        case_dir = args.artifact_dir / case_id
        source_case = source_dir / case_id
        goal_path = source_case / "public-signature-goal.json"
        if args.source_kind == "workflow":
            workflow = _read_json(source_case / "workflow.json")
            if workflow.get("state") not in {"succeeded", "awaiting_fidelity", "failed", "rejected", "cancelled", "interrupted", "timeout"}:
                raise SystemExit("workflow source must be frozen before review")
            if (workflow.get("workflow_kind") != "semantic_action"
                    or workflow.get("options", {}).get("executable_operator_mode") is not False):
                raise SystemExit("workflow source must be a direct semantic-action candidate")
            inputs = workflow.get("input", {})
            if inputs.get("signature_goal") != _read_json(goal_path):
                raise SystemExit("workflow goal differs from frozen public goal")
            environment = inputs.get("requirement_environment")
            plan = workflow.get("semantic_action_plan")
            if not isinstance(environment, dict) or not environment:
                raise SystemExit("workflow source lacks its actual requirement environment")
            if not isinstance(plan, dict) or not plan:
                raise SystemExit("workflow source lacks its actual action plan")
            composition = None
        else:
            composition = _read_json(source_case / "synthesis-result.json")
            environment = composition["augmented_requirement_environment"]
            plan = composition["semantic_action_plan"]
        if args.review_mode == "goal_common":
            review = review_signature_goal_candidate(
                signature_goal=_read_json(goal_path),
                requirement_environment=environment,
                semantic_action_plan=plan,
                operator_composition=composition, evaluator=args.evaluator,
            )
        elif goal_path.exists():
            review = review_signature_goal_fidelity(
                signature_goal=_read_json(goal_path),
                operator_composition=composition,
                evaluator=args.evaluator,
            )
        else:
            review = review_signature_operator_fidelity(
                original_requirement_environment=_read_json(source_case / "public-requirement-environment.json"),
                operator_composition=composition,
                evaluator=args.evaluator,
            )
        review_path = case_dir / "structural-fidelity-review.json"
        _write_json(review_path, review)
        if review.get("passed") is not True or review.get("binding") is None:
            records.append({"case_id": case_id, "review_passed": False,
                "signed_evidence_verified": False, "executability_proved": False,
                "security_goal_proved": False, "strict_three_endpoint": False,
                "status": "review_rejected"})
            continue
        evidence = make_semantic_action_fidelity_evidence(
            review["binding"],
            checks=review["checks"],
            evaluator=args.evaluator,
            signing_private_key=private_pem,
            evaluation_report_sha256=hashlib.sha256(
                review_path.read_bytes()
            ).hexdigest(),
        )
        _write_json(case_dir / "signed-fidelity-evidence.json", evidence)
        strict_run_id = _strict_run_id(case_id)
        strict_result = run_semantic_action_pipeline(
            run_id=strict_run_id,
            requirement_environment=environment,
            semantic_action_plan=plan,
            operator_composition=composition,
            config=SemanticActionPipelineConfig(
                tamarin=tamarin,
                artifact_dir=args.artifact_dir / "strict",
                rule_seal_timeout_seconds=args.rule_seal_timeout,
                static_timeout_seconds=args.static_timeout,
                proof_timeout_seconds=args.proof_timeout,
                trusted_fidelity_evaluators={args.evaluator: public_pem},
            ),
            fidelity_evaluator=lambda _environment, _projection, bound=evidence: bound,
        )
        _write_json(case_dir / "strict-pipeline-result.json", strict_result)
        records.append(
            {
                "case_id": case_id,
                "strict_run_id": strict_run_id,
                "review_passed": review["passed"] is True,
                "signed_evidence_verified": strict_result.get(
                    "semantic_fidelity_passed"
                )
                is True,
                "executability_proved": strict_result.get(
                    "executability_proved"
                )
                is True,
                "security_goal_proved": strict_result.get(
                    "security_goal_proved"
                )
                is True,
                "strict_three_endpoint": (strict_result.get("accepted") is True
                    and strict_result.get("semantic_fidelity_passed") is True
                    and strict_result.get("executability_proved") is True
                    and strict_result.get("security_goal_proved") is True
                    and strict_result.get("status") == "verified"),
                "status": strict_result.get("status"),
            }
        )
    report = {
        "source_kind": args.source_kind,
        "review_mode": args.review_mode,
        "schema_version": "sylph-tr.signature-operator-strict-review-report/1.0",
        "evaluator": args.evaluator,
        "evaluator_public_key_sha256": hashlib.sha256(public_pem).hexdigest(),
        "private_key_inside_artifacts": False,
        "review_scope": (
            "researcher_controlled_deterministic_structural_review_not_external_expert_review"
        ),
        "records": records,
        "counts": {
            "positive": len(records),
            "review_passed": sum(row["review_passed"] for row in records),
            "semantic_fidelity_passed": sum(
                row["signed_evidence_verified"] for row in records
            ),
            "executability_proved": sum(
                row["executability_proved"] for row in records
            ),
            "security_goal_proved": sum(
                row["security_goal_proved"] for row in records
            ),
            "strict_three_endpoint": sum(
                row["strict_three_endpoint"] for row in records
            ),
        },
        "claim_boundary": (
            "A strict result means the six structural checks were signed by this "
            "allowlisted researcher evaluator and the complete Tamarin pipeline was "
            "rerun. It is not external expert validation of natural-language intent."
        ),
    }
    report_path = args.artifact_dir / "STRICT-REPORT.json"
    _write_json(report_path, report)
    _write_json(
        args.artifact_dir / "STRICT-MANIFEST.json",
        {
            "schema_version": (
                "sylph-tr.signature-operator-strict-review-manifest/1.0"
            ),
            "strict_report": str(report_path),
            "strict_report_sha256": _file_sha256(report_path),
            "baseline_report_sha256": _file_sha256(
                source_dir / "REPORT.json"
            ),
            "source_directory": str(source_dir.resolve()),
            "review_mode": args.review_mode,
            "source_kind": args.source_kind,
            "source_inputs": {
                str(path.relative_to(source_dir)): _file_sha256(path)
                for case_id in positive_ids
                for path in [source_dir / case_id / ("workflow.json" if args.source_kind == "workflow" else "synthesis-result.json"), source_dir / case_id / "public-signature-goal.json"]
                if path.is_file()
            },
            "common_reviewer_source_sha256": _file_sha256(ROOT / "src/sylph_tr/benchmark/signature_common_goal_review.py"),
            "knowledge_reviewer_source_sha256": _file_sha256(ROOT / "src/sylph_tr/benchmark/signature_knowledge_review.py"),
            "reviewer_source_sha256": _file_sha256(Path(__file__)),
            "fidelity_checker_source_sha256": _file_sha256(
                ROOT
                / "src"
                / "sylph_tr"
                / "benchmark"
                / "signature_operator_fidelity.py"
            ),
            "evaluator_public_key_sha256": hashlib.sha256(public_pem).hexdigest(),
            "private_key_inside_artifacts": False,
        },
    )
    print(json.dumps(report["counts"], ensure_ascii=False, indent=2))
    return 0 if report["counts"]["strict_three_endpoint"] == len(records) else 1


if __name__ == "__main__":
    raise SystemExit(main())

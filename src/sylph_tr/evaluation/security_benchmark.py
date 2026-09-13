"""Public/private contracts and scoring for the Paper-B security benchmark.

The public layer is the only layer that may be rendered into a model prompt.
The private layer binds hidden properties, reference models, mutations, proof
evidence, and human-review state to immutable hashes.
"""

from __future__ import annotations

import hashlib
import json
from pathlib import Path
from typing import Any, Iterable, Mapping, Sequence


SCHEMA_VERSION = "sylph-tr.security-benchmark/1.0"
PUBLIC_TASK_VERSION = "sylph-tr.security-benchmark-public-task/1.0"
PRIVATE_ORACLE_VERSION = "sylph-tr.security-benchmark-private-oracle/1.0"
LOCALIZATION_SCORE_VERSION = "sylph-tr.causal-localization-score/1.0"

_FORBIDDEN_PUBLIC_KEYS = {
    "property_ast",
    "hidden_lemma",
    "hidden_lemmas",
    "reference_model",
    "reference_source",
    "reference_sha256",
    "oracle",
    "ground_truth",
    "expected_verdict",
    "expected_status",
    "mutation_type",
    "mutation_operator",
    "fault_location",
    "fix_patch",
    "reference_fix",
    "attack_trace",
    "attack_evidence",
}


def canonical_json(value: Any) -> str:
    return json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":"))


def canonical_sha256(value: Any) -> str:
    return hashlib.sha256(canonical_json(value).encode("utf-8")).hexdigest()


def file_sha256(path: str | Path) -> str:
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


def _walk_keys(value: Any, path: str = "$") -> Iterable[tuple[str, str]]:
    if isinstance(value, Mapping):
        for key, child in value.items():
            child_path = f"{path}.{key}"
            yield str(key), child_path
            yield from _walk_keys(child, child_path)
    elif isinstance(value, list):
        for index, child in enumerate(value):
            yield from _walk_keys(child, f"{path}[{index}]")


def audit_public_task(task: Mapping[str, Any]) -> dict[str, Any]:
    """Fail closed if a prompt-facing record contains private oracle fields."""

    violations: list[dict[str, Any]] = []
    if task.get("schema_version") != PUBLIC_TASK_VERSION:
        violations.append({"code": "public.schema", "path": "$.schema_version"})
    if task.get("subset") not in {"generation", "repair"}:
        violations.append({"code": "public.subset", "path": "$.subset"})
    for key, path in _walk_keys(task):
        normalized = key.lower().replace("-", "_")
        if normalized in _FORBIDDEN_PUBLIC_KEYS:
            violations.append({"code": "public.private_key", "path": path, "key": key})
    required = {
        "schema_version",
        "task_id",
        "subset",
        "family",
        "requirements",
        "roles",
        "message_flow",
        "cryptographic_operations",
        "compromise_conditions",
        "visible_event_interface",
    }
    missing = sorted(required - set(task))
    if missing:
        violations.append({"code": "public.missing_fields", "fields": missing})
    if task.get("subset") == "repair" and not task.get("defective_model_path"):
        violations.append({"code": "public.repair_model_missing"})
    return {
        "passed": not violations,
        "violations": violations,
        "public_task_sha256": canonical_sha256(task),
    }


def audit_benchmark(root: str | Path) -> dict[str, Any]:
    """Check public/private separation and all manifest file bindings."""

    benchmark_root = Path(root)
    manifest_path = benchmark_root / "manifest.json"
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    violations: list[dict[str, Any]] = []
    public_reports: list[dict[str, Any]] = []
    for relative in (
        "generation/public/tasks.jsonl",
        "repair/public/tasks.jsonl",
        "stress/public/tasks.jsonl",
    ):
        path = benchmark_root / relative
        for line_number, line in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
            if not line.strip():
                continue
            task = json.loads(line)
            report = audit_public_task(task)
            report.update({"path": relative, "line": line_number, "task_id": task.get("task_id")})
            public_reports.append(report)
            violations.extend(
                {**row, "task_id": task.get("task_id"), "source": relative}
                for row in report["violations"]
            )
    file_reports = []
    for row in manifest.get("files", []):
        path = benchmark_root / str(row["path"])
        actual = file_sha256(path) if path.is_file() else None
        passed = actual == row.get("sha256")
        file_reports.append({"path": row["path"], "passed": passed, "actual_sha256": actual})
        if not passed:
            violations.append({"code": "manifest.file_binding", "path": row["path"]})
    return {
        "schema_version": SCHEMA_VERSION,
        "passed": not violations,
        "violations": violations,
        "public_reports": public_reports,
        "file_reports": file_reports,
        "manifest_sha256": file_sha256(manifest_path),
    }


def _unique_strings(values: Iterable[Any]) -> list[str]:
    return list(dict.fromkeys(str(value) for value in values if value is not None))


def score_causal_localization(
    ground_truth: Mapping[str, Any],
    analysis: Mapping[str, Any],
    *,
    top_k: Sequence[int] = (1, 3, 5),
) -> dict[str, Any]:
    """Score a conservative attack slice against hidden mutation locations.

    The score intentionally distinguishes *localization* from *repair*: a large
    backwards may-slice can be safe yet imprecise, while an exact mutated rule
    hit can still propose an unsafe rollback after the fault was introduced.
    """

    truth = _unique_strings(ground_truth.get("fault_rule_names", []))
    slice_data = analysis.get("backward_slice", analysis.get("slice", {}))
    predicted = _unique_strings(
        analysis.get("ranked_rule_names", [])
        or slice_data.get("implicated_rule_names", [])
        or analysis.get("implicated_rule_names", [])
    )
    truth_set, predicted_set = set(truth), set(predicted)
    overlap = truth_set & predicted_set
    precision = len(overlap) / len(predicted_set) if predicted_set else 0.0
    recall = len(overlap) / len(truth_set) if truth_set else 0.0
    f1 = 2 * precision * recall / (precision + recall) if precision + recall else 0.0
    expected_sequence = ground_truth.get("earliest_fault_generation_sequence")
    rollback = analysis.get("rollback_decision", {})
    target = rollback.get("target", {}) if isinstance(rollback, Mapping) else {}
    observed_sequence = target.get("sequence")
    rollback_available = observed_sequence is not None
    rollback_safe = (
        rollback_available
        and isinstance(expected_sequence, int)
        and isinstance(observed_sequence, int)
        and observed_sequence <= expected_sequence
    )
    exact_set_match = bool(truth_set) and predicted_set == truth_set
    topk = {
        str(k): bool(truth_set.intersection(predicted[: int(k)]))
        for k in top_k
        if int(k) > 0
    }
    body = {
        "schema_version": LOCALIZATION_SCORE_VERSION,
        "fault_rule_names": truth,
        "predicted_rule_names": predicted,
        "true_positive_rules": sorted(overlap),
        "precision": round(precision, 6),
        "recall": round(recall, 6),
        "f1": round(f1, 6),
        "exact_rule_set_match": exact_set_match,
        "top_k_any_fault_hit": topk,
        "rollback_available": rollback_available,
        "rollback_sequence": observed_sequence,
        "earliest_fault_generation_sequence": expected_sequence,
        "rollback_safe_before_or_at_fault": rollback_safe,
        "claim_boundary": (
            "rule-level ground truth for injected mutations; does not claim a unique "
            "root cause for naturally occurring protocol vulnerabilities"
        ),
    }
    return {**body, "score_sha256": canonical_sha256(body)}


def load_public_tasks(root: str | Path, subset: str) -> list[dict[str, Any]]:
    if subset not in {"generation", "repair"}:
        raise ValueError("subset must be generation or repair")
    path = Path(root) / subset / "public" / "tasks.jsonl"
    rows = [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines() if line.strip()]
    for row in rows:
        report = audit_public_task(row)
        if not report["passed"]:
            raise ValueError(f"public task leakage: {report['violations']}")
    return rows


__all__ = [
    "LOCALIZATION_SCORE_VERSION",
    "PRIVATE_ORACLE_VERSION",
    "PUBLIC_TASK_VERSION",
    "SCHEMA_VERSION",
    "audit_benchmark",
    "audit_public_task",
    "canonical_json",
    "canonical_sha256",
    "file_sha256",
    "load_public_tasks",
    "score_causal_localization",
]

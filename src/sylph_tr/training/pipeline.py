"""Small dependency-free data pipeline and genuine low-rank training smoke.

The smoke model is intentionally tiny and is not presented as the production
Sylph-TR model.  It exercises real optimization, checkpointing, reload, and
inference on the same task schema that the full PEFT configuration consumes.
"""

from __future__ import annotations

from collections import Counter
import hashlib
import json
import math
from pathlib import Path
import random
import re
from typing import Any, Iterable, Mapping, Sequence

from sylph_tr.requirements.layer2_input import layer2_instructions
from sylph_tr.requirements.layer2_input import assert_public_input
from sylph_tr.training.layer2 import LAYER2_TASKS, group_leakage, validate_layer2_sample


TASKS = ("IntentParse", "DSLFill", "DiagnosticClassify", "RepairSelect", "CandidateRank")
SCHEMA_VERSION = "1.0"


def _canonical(value: Any) -> str:
    return json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":"))


def _hash(value: Any) -> str:
    return hashlib.sha256(_canonical(value).encode("utf-8")).hexdigest()


def _tokens(text: str) -> list[str]:
    return re.findall(r"[A-Za-z][A-Za-z0-9_]+|[\u4e00-\u9fff]", text.lower())


def validate_dataset(
    rows: Sequence[Mapping[str, Any]],
    *,
    benchmark_hashes: Iterable[str] = (),
    rag_hashes: Iterable[str] = (),
) -> dict[str, Any]:
    violations: list[dict[str, Any]] = []
    ids: list[str] = []
    families: dict[str, set[str]] = {}
    forbidden = set(benchmark_hashes) | set(rag_hashes)
    content_hashes: list[str] = []
    for index, row in enumerate(rows):
        sample_id = row.get("id")
        task = row.get("task")
        split = row.get("split")
        family = row.get("protocol_family")
        source = row.get("source")
        if not isinstance(sample_id, str) or not sample_id:
            violations.append({"code": "data.id", "path": f"rows[{index}].id"})
        else:
            ids.append(sample_id)
        if task not in TASKS + LAYER2_TASKS:
            violations.append({"code": "data.task", "path": f"rows[{index}].task", "observed": task})
        if split not in {"train", "dev", "test", "ood"}:
            violations.append({"code": "data.split", "path": f"rows[{index}].split", "observed": split})
        if not isinstance(family, str) or not family:
            violations.append({"code": "data.family", "path": f"rows[{index}].protocol_family"})
        else:
            families.setdefault(family, set()).add(str(split))
        if not isinstance(source, Mapping) or not all(
            isinstance(source.get(field), str) and source.get(field)
            for field in ("uri", "revision", "license", "sha256")
        ):
            violations.append({"code": "data.provenance", "path": f"rows[{index}].source"})
        payload = {"instruction": row.get("instruction"), "input": row.get("input"), "output": row.get("output")}
        content_hash = _hash(payload)
        content_hashes.append(content_hash)
        if content_hash in forbidden:
            violations.append({"code": "data.leakage", "path": f"rows[{index}]", "sha256": content_hash})
        if isinstance(source, Mapping) and source.get("sha256") in forbidden:
            violations.append({"code": "data.source_leakage", "path": f"rows[{index}].source", "sha256": source["sha256"]})
        if task in LAYER2_TASKS:
            try:
                validate_layer2_sample(row)
            except (ValueError, TypeError, KeyError) as exc:
                violations.append({"code": "data.layer2_contract", "path": f"rows[{index}]", "message": str(exc)})
            rejected = row.get("rejected_output")
            if rejected is not None:
                if rejected == row.get("output"):
                    violations.append({"code": "data.preference_identical", "path": f"rows[{index}].rejected_output"})
                try:
                    assert_public_input(rejected)
                except ValueError as exc:
                    violations.append({"code": "data.preference_private", "path": f"rows[{index}].rejected_output",
                                       "message": str(exc)})
    duplicate_ids = sorted(name for name, count in Counter(ids).items() if count > 1)
    duplicate_content = sorted(name for name, count in Counter(content_hashes).items() if count > 1)
    if duplicate_ids:
        violations.append({"code": "data.duplicate_id", "path": "rows", "ids": duplicate_ids})
    if duplicate_content:
        violations.append({"code": "data.duplicate_content", "path": "rows", "hashes": duplicate_content})
    family_leaks = {family: sorted(splits) for family, splits in families.items() if "train" in splits and ({"test", "ood"} & splits)}
    if family_leaks:
        violations.append({"code": "data.family_leakage", "path": "rows", "families": family_leaks})
    violations.extend(group_leakage(rows))
    return {"schema_version": SCHEMA_VERSION, "passed": not violations, "violations": violations, "sample_count": len(rows), "task_counts": dict(sorted(Counter(str(row.get("task")) for row in rows).items())), "split_counts": dict(sorted(Counter(str(row.get("split")) for row in rows).items())), "content_hashes": content_hashes}


def build_manifest(rows: Sequence[Mapping[str, Any]], validation: Mapping[str, Any]) -> dict[str, Any]:
    payload = {"schema_version": SCHEMA_VERSION, "samples": [{"id": row.get("id"), "task": row.get("task"), "protocol_family": row.get("protocol_family"), "split": row.get("split"), "sha256": validation.get("content_hashes", [None] * len(rows))[index]} for index, row in enumerate(rows)], "validation": {key: value for key, value in validation.items() if key != "content_hashes"}}
    payload["manifest_sha256"] = _hash(payload)
    return payload


def export_sft_rows(
    rows: Sequence[Mapping[str, Any]], *, benchmark_hashes: Iterable[str] = (),
    rag_hashes: Iterable[str] = (),
) -> list[dict[str, Any]]:
    report = validate_dataset(rows, benchmark_hashes=benchmark_hashes, rag_hashes=rag_hashes)
    if not report["passed"]:
        raise ValueError(f"training.export: dataset validation failed: {report['violations'][:5]}")
    result = []
    for row in rows:
        if row.get("split") != "train":
            continue
        structured = row["task"] in LAYER2_TASKS
        system = layer2_instructions(row["input"]) if structured else f"Sylph-TR task: {row['task']}"
        packet = row["input"] if structured else {"instruction": row["instruction"], "input": row["input"]}
        item = {"id": row["id"], "task": row["task"], "messages": [{"role": "system", "content": system},
                {"role": "user", "content": _canonical(packet)}, {"role": "assistant", "content": _canonical(row["output"])}],
                "source_sha256": row["source"]["sha256"]}
        if structured:
            item.update(semantic_fidelity_verified=False, layer1_input_kind=row["audit"]["layer1_input_kind"],
                        annotation_status=row["audit"]["annotation_status"], lineage=row["lineage"])
        result.append(item)
    return result


def export_preference_rows(
    rows: Sequence[Mapping[str, Any]], *, benchmark_hashes: Iterable[str] = (),
    rag_hashes: Iterable[str] = (),
) -> list[dict[str, Any]]:
    report = validate_dataset(rows, benchmark_hashes=benchmark_hashes, rag_hashes=rag_hashes)
    if not report["passed"]:
        raise ValueError(f"training.export: dataset validation failed: {report['violations'][:5]}")
    result = []
    for row in rows:
        rejected = row.get("rejected_output")
        if row.get("split") == "train" and rejected is not None:
            structured = row["task"] in LAYER2_TASKS
            prompt = row["input"] if structured else {"instruction": row["instruction"], "input": row["input"]}
            item = {"id": row["id"], "task": row["task"], "prompt": _canonical(prompt),
                    "chosen": _canonical(row["output"]), "rejected": _canonical(rejected),
                    "preference_reason": row.get("preference_reason", "deterministic_constraint_gate")}
            if structured:
                item.update(semantic_fidelity_verified=False,
                            layer1_input_kind=row["audit"]["layer1_input_kind"],
                            annotation_status=row["audit"]["annotation_status"],
                            lineage=row["lineage"])
            result.append(item)
    return result


def mutate_sample(row: Mapping[str, Any], mutation: str) -> dict[str, Any]:
    mutated = json.loads(json.dumps(dict(row), ensure_ascii=False))
    mutated["id"] = f"{row['id']}__{mutation}"
    mutated["mutation"] = {"operator": mutation, "parent_id": row["id"]}
    output = mutated.get("output")
    if mutation == "drop_required_field" and isinstance(output, Mapping) and output:
        output.pop(sorted(output)[0], None)
    elif mutation == "invalid_option" and isinstance(output, Mapping):
        output["option_id"] = "not_in_machine_options"
    elif mutation == "swap_rank" and isinstance(output, Mapping) and isinstance(output.get("ranking"), list):
        output["ranking"] = list(reversed(output["ranking"]))
    else:
        mutated["input"] = {**dict(mutated.get("input", {})), "injected_failure": mutation}
    return mutated


class AdapterSmokeModel:
    """A frozen hashed-feature base plus a trainable rank-r adapter."""

    schema_version = SCHEMA_VERSION
    base_revision = "sylph-tr-toy-frozen-base-v1"

    def __init__(self, *, dimensions: int = 64, rank: int = 4, seed: int = 20260815) -> None:
        self.dimensions = dimensions
        self.rank = rank
        self.seed = seed
        rng = random.Random(seed)
        # Frozen open toy base.  The adapter is the only optimized parameter.
        self.base = [[rng.uniform(-0.01, 0.01) for _ in range(dimensions)] for _ in TASKS]
        self.a = [[0.0 for _ in range(rank)] for _ in TASKS]
        self.b = [[rng.uniform(-0.02, 0.02) for _ in range(dimensions)] for _ in range(rank)]
        self.steps = 0
        self.loss_history: list[float] = []

    def features(self, text: str) -> list[float]:
        vector = [0.0] * self.dimensions
        for token in _tokens(text):
            digest = hashlib.sha256(token.encode("utf-8")).digest()
            index = int.from_bytes(digest[:4], "big") % self.dimensions
            sign = 1.0 if digest[4] & 1 else -1.0
            vector[index] += sign
        norm = math.sqrt(sum(value * value for value in vector)) or 1.0
        return [value / norm for value in vector]

    def logits(self, text: str, *, adapter: bool = True) -> list[float]:
        x = self.features(text)
        hidden = [sum(self.b[r][d] * x[d] for d in range(self.dimensions)) for r in range(self.rank)]
        return [sum(self.base[c][d] * x[d] for d in range(self.dimensions)) + (sum(self.a[c][r] * hidden[r] for r in range(self.rank)) if adapter else 0.0) for c in range(len(TASKS))]

    def predict(self, text: str, *, adapter: bool = True) -> str:
        logits = self.logits(text, adapter=adapter)
        return TASKS[max(range(len(logits)), key=lambda index: (logits[index], -index))]

    def train(self, rows: Sequence[Mapping[str, Any]], *, steps: int = 40, learning_rate: float = 0.5) -> dict[str, Any]:
        train_rows = [row for row in rows if row.get("split") == "train" and row.get("task") in TASKS]
        if not train_rows:
            raise ValueError("adapter smoke needs at least one train row")
        for step in range(steps):
            row = train_rows[step % len(train_rows)]
            text = _canonical({"instruction": row.get("instruction"), "input": row.get("input")})
            x = self.features(text)
            hidden = [sum(self.b[r][d] * x[d] for d in range(self.dimensions)) for r in range(self.rank)]
            logits = self.logits(text)
            peak = max(logits)
            exps = [math.exp(value - peak) for value in logits]
            total = sum(exps)
            probabilities = [value / total for value in exps]
            target = TASKS.index(str(row["task"]))
            loss = -math.log(max(probabilities[target], 1e-12))
            gradient = [probabilities[index] - (1.0 if index == target else 0.0) for index in range(len(TASKS))]
            old_a = [values[:] for values in self.a]
            for c in range(len(TASKS)):
                for r in range(self.rank):
                    self.a[c][r] -= learning_rate * gradient[c] * hidden[r]
            for r in range(self.rank):
                for d in range(self.dimensions):
                    self.b[r][d] -= learning_rate * sum(gradient[c] * old_a[c][r] for c in range(len(TASKS))) * x[d]
            self.steps += 1
            self.loss_history.append(loss)
        return {"steps": self.steps, "initial_loss": self.loss_history[0], "final_loss": self.loss_history[-1], "seed": self.seed}

    def save(self, path: Path) -> dict[str, Any]:
        payload = {"schema_version": self.schema_version, "base_revision": self.base_revision, "dimensions": self.dimensions, "rank": self.rank, "seed": self.seed, "steps": self.steps, "a": self.a, "b": self.b, "loss_history": self.loss_history}
        payload["adapter_sha256"] = _hash(payload)
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(json.dumps(payload, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
        return payload

    @classmethod
    def load(cls, path: Path) -> "AdapterSmokeModel":
        payload = json.loads(path.read_text(encoding="utf-8"))
        expected = payload.pop("adapter_sha256")
        if _hash(payload) != expected:
            raise ValueError("adapter checkpoint hash mismatch")
        model = cls(dimensions=int(payload["dimensions"]), rank=int(payload["rank"]), seed=int(payload["seed"]))
        model.a = payload["a"]
        model.b = payload["b"]
        model.steps = int(payload["steps"])
        model.loss_history = list(payload["loss_history"])
        return model

from __future__ import annotations

import difflib
import hashlib
import json
import re
from pathlib import Path
from typing import Any


ROOT = Path(__file__).resolve().parents[2]
CATALOG = ROOT / "knowledge_base" / "semantic_sketches-v3" / "catalog.json"
FAMILIES = ROOT / "knowledge_base" / "verified_sketches-v2" / "families"
OUTPUT = ROOT / "knowledge_base" / "semantic_sketches-v3" / "repair-patches"
THEORY_RE = re.compile(r"(?m)^\s*theory\s+([A-Za-z0-9_]+)\b")


def _sha(value: str) -> str:
    return hashlib.sha256(value.encode("utf-8")).hexdigest()


def _same_theory_name(target: str, source: str) -> str:
    source_match = THEORY_RE.search(source)
    target_match = THEORY_RE.search(target)
    if source_match is None or target_match is None:
        raise ValueError("source or repair model has no theory declaration")
    return target[: target_match.start(1)] + source_match.group(1) + target[target_match.end(1) :]


def _line_offsets(lines: list[str]) -> list[int]:
    result = [0]
    for line in lines:
        result.append(result[-1] + len(line))
    return result


def build_patch(mutant: str, reviewed_repair: str, *, typed_path: list[Any]) -> dict[str, Any]:
    target = _same_theory_name(reviewed_repair, mutant)
    before_lines = mutant.splitlines(keepends=True)
    after_lines = target.splitlines(keepends=True)
    before_offsets = _line_offsets(before_lines)
    matcher = difflib.SequenceMatcher(a=before_lines, b=after_lines, autojunk=False)
    operations: list[dict[str, Any]] = []
    for tag, i1, i2, j1, j2 in matcher.get_opcodes():
        if tag == "equal":
            continue
        start, end = before_offsets[i1], before_offsets[i2]
        operations.append({
            "operation": "splice_exact",
            "start": start,
            "end": end,
            "before": mutant[start:end],
            "after": "".join(after_lines[j1:j2]),
            "source_line_start": i1 + 1,
            "source_line_end": i2,
        })
    operations.sort(key=lambda row: int(row["start"]), reverse=True)
    current = mutant
    for row in operations:
        start, end = int(row["start"]), int(row["end"])
        if current[start:end] != row["before"]:
            raise ValueError("generated exact splice is stale")
        current = current[:start] + str(row["after"]) + current[end:]
    if current != target:
        raise ValueError("generated repair patch does not reconstruct normalized reviewed repair")
    return {
        "schema_version": "sylph-tr.deterministic-repair-patch/2.0",
        "mutant_model_sha256": _sha(mutant),
        "repair_model_sha256": _sha(target),
        "reviewed_repair_model_sha256": _sha(reviewed_repair),
        "theory_name_normalized_before_diff": True,
        "typed_path": typed_path,
        "operations": operations,
        "operation_count": len(operations),
        "changed_source_characters": sum(len(str(row["before"])) for row in operations),
        "changed_repair_characters": sum(len(str(row["after"])) for row in operations),
        "claim_boundary": (
            "The patch is a deterministic exact diff from the reviewed mutant to rule-equivalent reviewed repair. "
            "It is construction evidence, not a security proof or a unique-root-cause claim."
        ),
    }


def main() -> int:
    catalog = json.loads(CATALOG.read_text(encoding="utf-8"))
    count = 0
    for pilot in catalog["pilots"]:
        family_id = str(pilot["family_id"])
        for diagnostic in pilot["diagnostic_profiles"]:
            mutant = (FAMILIES / family_id / str(diagnostic["mutant_path"]) / "model.spthy").read_bytes().decode("utf-8")
            repair = (FAMILIES / family_id / str(diagnostic["repair_path"]) / "model.spthy").read_bytes().decode("utf-8")
            patch = build_patch(
                mutant,
                repair,
                typed_path=list(diagnostic["mutation_typed_path"]),
            )
            target = OUTPUT / family_id / f"{diagnostic['diagnostic_id']}.json"
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_text(json.dumps(patch, ensure_ascii=False, indent=2, sort_keys=True) + "\n", encoding="utf-8", newline="\n")
            count += 1
    print(json.dumps({"materialized_repair_patches": count}, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

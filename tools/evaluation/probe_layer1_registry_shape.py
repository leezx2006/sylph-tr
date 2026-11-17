"""Probe bounded single-field JSON damage in the Layer 1 object proposal."""

from copy import deepcopy
import json
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[2]
sys.path[:0] = [str(ROOT / "tests"), str(ROOT / "src")]

from integration.test_layer1_registry_runtime import valid_case
from sylph_tr.requirements.object_registry import (
    build_registry_repair_context, inspect_registry_proposal,
)


def paths(value, prefix=()):
    if isinstance(value, dict):
        for key, child in value.items():
            path = (*prefix, key)
            yield path
            yield from paths(child, path)
    elif isinstance(value, list):
        for index, child in enumerate(value):
            path = (*prefix, index)
            yield path
            yield from paths(child, path)


def damaged(proposal, path, replacement):
    result = deepcopy(proposal)
    parent = result
    for component in path[:-1]:
        parent = parent[component]
    if replacement is _DELETE:
        if isinstance(parent, list):
            parent.pop(path[-1])
        else:
            parent.pop(path[-1])
    else:
        parent[path[-1]] = replacement
    return result


_DELETE = object()


def main():
    request, candidate = valid_case()
    proposal = {"objects": deepcopy(candidate["structure"]["objects"])}
    source = request["natural_language"]
    mutations = [("null", None), ("array", []), ("string", "invalid"),
                 ("number", 7), ("delete", _DELETE)]
    unexpected = []
    total = 0
    repairable = 0
    for path in paths(proposal):
        for label, replacement in mutations:
            total += 1
            trial = damaged(proposal, path, replacement)
            try:
                inspection = inspect_registry_proposal(trial, source)
                if inspection["allowed_paths"]:
                    build_registry_repair_context(trial, source, round_index=1)
                    repairable += 1
            except Exception as exc:
                unexpected.append({"path": list(path), "mutation": label,
                                   "exception": type(exc).__name__, "message": str(exc)})
    report = {"schema_version": "sylph-tr.layer1-registry-shape-probe/1.0",
              "baseline_object_count": len(proposal["objects"]), "mutations": total,
              "repair_contexts": repairable, "unexpected": unexpected}
    output = ROOT / "artifacts/layer1-backend-audit-20260925/phase190-registry-shape-sweep.json"
    output.parent.mkdir(parents=True, exist_ok=True)
    output.write_text(json.dumps(report, ensure_ascii=False, indent=2), encoding="utf-8")
    print(json.dumps({"mutations": total, "repair_contexts": repairable,
                      "unexpected": len(unexpected), "output": str(output)}))


if __name__ == "__main__":
    main()

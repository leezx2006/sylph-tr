"""Read-only prerequisites for explicit archival test replay; never downloads."""
from __future__ import annotations

import argparse
import hashlib
import importlib.util
import json
from pathlib import Path


ROOT = Path(__file__).resolve().parents[2]
CONTRACT = Path(__file__).with_name("historical-resources.json")


def verify_resources(root: Path = ROOT, *, contract: dict | None = None) -> dict:
    contract = contract if contract is not None else json.loads(CONTRACT.read_text(encoding="utf-8"))
    if (not isinstance(contract, dict) or contract.get("schema_version") != "sylph-tr.historical-test-resources/1.0"
            or contract.get("group") != "historical-resources" or not isinstance(contract.get("entries"), list)
            or not contract["entries"]):
        raise ValueError("unsupported or empty historical resource contract")
    root = root.resolve()
    rows = []
    modules = []
    for entry in contract["entries"]:
        if (not isinstance(entry, dict) or not all(isinstance(entry.get(key), str) and entry[key].strip()
                for key in ("id", "version", "basis")) or not isinstance(entry.get("modules"), list)
                or not entry["modules"] or not isinstance(entry.get("resources"), list) or not entry["resources"]):
            raise ValueError("incomplete historical resource entry")
        modules.extend(entry["modules"])
        for resource in entry["resources"]:
            if (not isinstance(resource, dict) or not isinstance(resource.get("path"), str)
                    or resource.get("kind") not in {"file", "directory", "crypform_snapshot"}
                    or resource.get("visibility") not in {"public", "private", "evaluation_only"}):
                raise ValueError("invalid historical resource descriptor")
            if resource["kind"] == "crypform_snapshot" and resource["visibility"] != "public":
                raise ValueError("snapshot hash verification requires public visibility; private bytes must remain isolated")
            relative = Path(resource["path"])
            path = (root / relative).resolve()
            if relative.is_absolute() or not path.is_relative_to(root) or ".." in relative.parts:
                raise ValueError("historical resource path escapes the repository")
            row = {"id": entry["id"], "version": entry["version"], "path": resource["path"],
                   "visibility": resource["visibility"], "ready": False, "reason": "missing",
                   "verification_scope": "existence_metadata_only", "integrity_verified": False}
            if (root / relative).is_symlink():
                row["reason"] = "symlink_is_not_original_release_material"
            elif resource["kind"] == "file" and path.is_file():
                row.update(ready=True, reason="present")
                # Private/evaluation bytes are not opened by this preflight.
                # Their exact bindings remain the isolated archival test's gate.
                if resource["visibility"] != "public":
                    row["hash_check"] = "deferred_to_isolated_evaluation; no_private_bytes_read"
                    row["verification_scope"] = "file_existence_metadata_only"
                else:
                    size = path.stat().st_size
                    row.update(size_bytes=size, verification_scope="public_file_size_metadata_only",
                               hash_check="not_pinned; content_and_origin_not_authenticated")
                    if size == 0:
                        row.update(ready=False, reason="empty_public_file", hash_check="not_performed_empty_public_file")
                    elif "sha256" in resource:
                        raw = path.read_bytes()
                        if resource.get("hash_policy") == "utf8_lf":
                            raw = raw.decode("utf-8").replace("\r\n", "\n").replace("\r", "\n").encode("utf-8")
                        digest = hashlib.sha256(raw).hexdigest()
                        matched = digest == resource["sha256"]
                        row.update(ready=matched, actual_sha256=digest, integrity_verified=matched,
                                   verification_scope="pinned_public_file_sha256", hash_check="matched" if matched else "mismatched",
                                   expected_sha256=resource["sha256"], reason="hash_match" if matched else "hash_mismatch")
            elif resource["kind"] != "file" and path.is_dir():
                minimum = resource.get("min_files")
                if type(minimum) is not int or minimum < 1:
                    raise ValueError("resource directories require a positive min_files")
                count = sum(item.is_file() for item in path.rglob("*"))
                row.update(ready=count >= minimum, reason="present" if count >= minimum else "incomplete_directory",
                           file_count=count, required_min_files=minimum,
                           verification_scope="directory_file_count_metadata_only")
                if row["ready"] and resource["kind"] == "crypform_snapshot":
                    metadata = root / "benchmark/PROVENANCE.json"
                    hashes = root / "benchmark/SNAPSHOT.sha256"
                    if not metadata.is_file() or not hashes.is_file():
                        row.update(ready=False, reason="missing_snapshot_metadata")
                    else:
                        script = ROOT / "tools/crypformbench/fetch_snapshot.py"
                        spec = importlib.util.spec_from_file_location("historical_snapshot_verify", script)
                        module = importlib.util.module_from_spec(spec)
                        spec.loader.exec_module(module)
                        module.ROOT, module.SNAPSHOT_HASHES = root, hashes
                        report = module.verify_snapshot(path, json.loads(metadata.read_text(encoding="utf-8")))
                        row.update(ready=report["ok"], reason="snapshot_hashes_match" if report["ok"] else "snapshot_hashes_mismatch",
                                   errors=report["errors"], integrity_verified=report["ok"],
                                   verification_scope="pinned_public_crypform_snapshot_sha256")
            rows.append(row)
    if len(modules) != len(set(modules)):
        raise ValueError("historical modules must be assigned once")
    return {"schema_version": "sylph-tr.historical-test-preflight/1.0", "group": "historical-resources",
            "ready": all(row["ready"] for row in rows), "modules": modules,
            "resources": rows, "blocking": [row for row in rows if not row["ready"]],
            "downloads": 0, "private_bytes_read": False, "model_calls": 0, "proof_calls": 0,
            "boundary": "Existence/count metadata, nonempty public files and explicitly pinned public hashes only; no unpinned/private content or origin authentication, retired runtime activation, or current strict success claim"}


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", type=Path, default=ROOT)
    parser.add_argument("--output", type=Path)
    args = parser.parse_args()
    report = verify_resources(args.root)
    if args.output is not None:
        args.output.parent.mkdir(parents=True, exist_ok=True)
        args.output.write_text(json.dumps(report, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    print(json.dumps(report, ensure_ascii=False, indent=2))
    return 0 if report["ready"] else 2


if __name__ == "__main__":
    raise SystemExit(main())

"""Pack already verified source receipts into one immutable deployment artifact."""
import argparse
import json
from pathlib import Path
import sqlite3
import sys

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "src"))
from sylph_tr.rag.recovered_sources import RecoveredSources
from sylph_tr.rag.neural_vector import _sha256_file


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--manifest", type=Path, required=True)
    parser.add_argument("--additional-manifest", type=Path, action="append", default=[])
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    output = args.output.resolve()
    store = output.with_suffix(".sqlite3")
    if not output.is_relative_to(ROOT) or output.exists() or store.exists():
        raise ValueError("choose a new repository-local packed artifact")
    input_manifest = args.manifest
    if args.additional_manifest:
        base = json.loads(args.manifest.read_text(encoding="utf-8"))
        rows = {row["document_id"]: row for row in base["sources"]}
        parents = [args.manifest, *args.additional_manifest]
        for extra in args.additional_manifest:
            for row in json.loads(extra.read_text(encoding="utf-8"))["sources"]:
                original = rows.get(row["document_id"])
                if original is None or any(original[key] != row[key] for key in ("source_path", "source_revision", "content_sha256")):
                    raise ValueError("retry source identity differs from original selection")
                if row["status"] == "restored":
                    rows[row["document_id"]] = row
        base.update(sources=list(rows.values()), restored=sum(row["status"] == "restored" for row in rows.values()),
                    parent_receipts=[{"path": str(path.resolve().relative_to(ROOT)).replace("\\", "/"), "sha256": _sha256_file(path)} for path in parents])
        input_manifest = output.with_suffix(".inputs.json")
        input_manifest.write_text(json.dumps(base, ensure_ascii=False, indent=2), encoding="utf-8")
    sources = RecoveredSources(ROOT, input_manifest)
    with sqlite3.connect(store) as connection:
        connection.execute("CREATE TABLE sources(source_path TEXT,source_sha256 TEXT,text TEXT,PRIMARY KEY(source_path,source_sha256)) WITHOUT ROWID")
        for path, digest in sources.rows:
            row = sources.read(path, digest)
            connection.execute("INSERT INTO sources VALUES(?,?,?)", (path, digest, row["text"]))
    manifest = {**sources.manifest, "source_store": str(store.relative_to(ROOT)).replace("\\", "/"),
                "source_store_sha256": _sha256_file(store), "storage": "sqlite-exact-source-text/1.0"}
    output.write_text(json.dumps(manifest, ensure_ascii=False, indent=2), encoding="utf-8")
    print(json.dumps({"sources": len(sources.rows), "store_bytes": store.stat().st_size, "manifest": str(output)}))


if __name__ == "__main__":
    main()

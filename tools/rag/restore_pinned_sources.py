"""Restore explicit source identities at host-pinned revisions; no trust promotion."""
import argparse
from concurrent.futures import ThreadPoolExecutor
import hashlib
import json
from pathlib import Path
import re
import sqlite3
import sys
import threading
from urllib.request import urlopen

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "src"))
from sylph_tr.rag.governance import KnowledgeGovernanceIndex
_WRITE_LOCK = threading.Lock()


def restore(document, output):
    result = {key: document[key] for key in ("document_id", "source_path", "source_revision", "content_sha256")}
    local = (ROOT / document["source_path"]).resolve()
    if local.is_relative_to(ROOT) and local.is_file() and local.stat().st_size <= 4_000_000:
        raw = local.read_bytes()
        text = raw.decode("utf-8", errors="replace").replace("\r\n", "\n").replace("\r", "\n")
        if hashlib.sha256(text.encode()).hexdigest() == document["content_sha256"]:
            path = output / (document["content_sha256"] + ".spthy")
            with _WRITE_LOCK:
                path.write_bytes(text.encode())
            return {**result, "status": "restored", "acquisition": "existing_workspace_bytes; revision label retained without a Git claim",
                "raw_sha256": hashlib.sha256(raw).hexdigest(), "observed_source_sha256": document["content_sha256"],
                "path": str(path.resolve().relative_to(ROOT)).replace("\\", "/")}
    distributed = ROOT / "knowledge_base/active/tamarin_rag.sqlite3"
    if distributed.is_file():
        with sqlite3.connect(distributed.resolve().as_uri() + "?mode=ro", uri=True) as connection:
            parents = connection.execute("SELECT metadata_json FROM chunks WHERE source_path=? AND source_sha256=? AND kind='complete_model'",
                (document["source_path"], document["content_sha256"])).fetchall()
        for raw_parent, in parents:
            parent = json.loads(raw_parent)
            # A bounded, digest-checked terminal-newline recovery restores
            # exact existing text identity; it never guesses missing rules.
            for ending in ("", "\n"):
                text = parent["text"] + ending
                if hashlib.sha256(text.encode()).hexdigest() != document["content_sha256"]:
                    continue
                path = output / (document["content_sha256"] + ".spthy")
                with _WRITE_LOCK:
                    path.write_bytes(text.encode())
                return {**result, "status": "restored", "acquisition": "digest-exact distributed text recovery; no upstream Git/raw-byte claim",
                    "witness_chunk_id": parent["chunk_id"], "terminal_newline_restored": bool(ending),
                    "observed_source_sha256": document["content_sha256"],
                    "path": str(path.resolve().relative_to(ROOT)).replace("\\", "/")}
    repo, revision = document.get("source_repository", ""), document.get("source_revision", "")
    match = re.fullmatch(r"https://github.com/([\w.-]+/[\w.-]+)", repo)
    parts = document["source_path"].split("/sources/", 1)
    if not match or not re.fullmatch(r"[0-9a-f]{40}", revision) or len(parts) != 2:
        return {**result, "status": "blocked", "reason": "unsupported_pinned_source_identity"}
    relative = parts[1].split("/", 1)[1]
    url = "https://raw.githubusercontent.com/" + match[1] + "/" + revision + "/" + relative
    result["url"] = url
    try:
        with urlopen(url, timeout=20) as response:
            data = response.read(4_000_001)
        if len(data) > 4_000_000:
            raise ValueError("source exceeds bounded acquisition limit")
        # Match the existing source catalog's UTF-8 read/universal-newline
        # projection; preserve both raw and projected digests in the receipt.
        text = data.decode("utf-8", errors="replace").replace("\r\n", "\n").replace("\r", "\n")
        digest = hashlib.sha256(text.encode()).hexdigest()
        result.update(raw_sha256=hashlib.sha256(data).hexdigest(), observed_source_sha256=digest)
        if digest != document["content_sha256"]:
            return {**result, "status": "blocked", "reason": "pinned_source_digest_mismatch"}
        path = output / (digest + ".spthy")
        with _WRITE_LOCK:
            if path.exists() and path.read_bytes() != text.encode():
                raise ValueError("immutable recovered source differs")
            path.write_bytes(text.encode())
        return {**result, "status": "restored", "path": str(path.resolve().relative_to(ROOT)).replace("\\", "/")}
    except Exception as exc:
        return {**result, "status": "blocked", "reason": type(exc).__name__, "detail": str(exc)[:300]}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    selection = parser.add_mutually_exclusive_group(required=True)
    selection.add_argument("--evaluation", type=Path)
    selection.add_argument("--all-authorized", action="store_true")
    selection.add_argument("--retry-manifest", type=Path)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    output = args.output.resolve()
    if not output.is_relative_to(ROOT) or output.exists():
        raise ValueError("choose a new repository-local recovery directory")
    output.mkdir(parents=True)
    paths = None
    retry_ids = None
    if args.retry_manifest:
        retry_ids = {row["document_id"] for row in json.loads(args.retry_manifest.read_text(encoding="utf-8"))["sources"] if row["status"] != "restored"}
    if args.evaluation:
        report = json.loads(args.evaluation.read_text(encoding="utf-8"))
        ids = {p["root"] for row in report["conditions"]["hybrid_no_graph"]["rows"]
               for p in row["packages"] if p["unresolved_symbols"] or p.get("fragment_or_mixed_units", 0)}
        with sqlite3.connect(ROOT / "knowledge_base/active/tamarin_rag.sqlite3") as connection:
            paths = {json.loads(connection.execute("SELECT metadata_json FROM chunks WHERE chunk_id=?", (i,)).fetchone()[0])["source_path"] for i in ids}
    governance = KnowledgeGovernanceIndex(ROOT / "knowledge_base/governance")
    documents = [d for d in governance.by_id.values() if (paths is None or d.get("source_path") in paths)
                 and (retry_ids is None or d["document_id"] in retry_ids)
                 and "generation" in d.get("allowed_capabilities", []) and d.get("license_verified")
                 and d.get("document_type") == "tamarin_model" and not d.get("benchmark_or_oracle") and not d.get("deprecated")]
    with ThreadPoolExecutor(max_workers=3) as pool:
        rows = []
        for i, row in enumerate(pool.map(lambda d: restore(d, output), documents), 1):
            rows.append(row)
            if i % 100 == 0:
                print(json.dumps({"processed": i, "selected": len(documents), "restored": sum(r["status"] == "restored" for r in rows)}), flush=True)
    result = {"schema_version": "sylph-tr.recovered-sources/1.0", "sources": rows,
              "restored": sum(r["status"] == "restored" for r in rows),
              "authority": "exact existing host identity; no new source qualification"}
    (output / "manifest.json").write_text(json.dumps(result, ensure_ascii=False, indent=2), encoding="utf-8")
    print(json.dumps({k: v for k, v in result.items() if k != "sources"}))


if __name__ == "__main__":
    main()

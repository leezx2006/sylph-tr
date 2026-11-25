"""Immutable, provenance-bound paper artifacts for explanatory retrieval.

This collection is separate from the host-authorized canonical catalogue. A
repository or license is never an applicability, adoption or proof credential.
Whole source files are the retrieval unit; dependent files remain explicit.
"""
from __future__ import annotations

from collections import Counter
from datetime import datetime, timezone
import hashlib
import json
from pathlib import Path, PurePosixPath
import re
import sqlite3
from typing import Any

SCHEMA = "sylph-tr.paper-code-collection/1"
CODE_SUFFIXES = {".spthy", ".inc", ".sapic", ".splib", ".m4", ".m4i", ".fst", ".fsti", ".java", ".thrift", ".go", ".gobra", ".thy", ".pv", ".pvl", ".cv", ".lib", ".dps", ".sp", ".sml", ".hml", ".rs", ".c", ".h", ".py"}


def digest(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def json_bytes(value: Any) -> bytes:
    return (json.dumps(value, ensure_ascii=False, sort_keys=True, indent=2) + "\n").encode("utf-8")


def relative_path(root: Path, name: str) -> Path:
    """Reject traversal, Windows aliases and links, including on Linux builds."""
    parts = PurePosixPath(name).parts
    if not parts or "\\" in name or name.startswith("/") or any(
        p in {"", ".", ".."} or ":" in p or p.endswith((".", " ")) or
        re.fullmatch(r"(?i)(?:con|prn|aux|nul|com[1-9]|lpt[1-9])(?:\..*)?", p)
        for p in parts
    ):
        raise ValueError(f"unsafe source path: {name}")
    target = root.joinpath(*parts)
    if root.resolve() not in target.resolve().parents:
        raise ValueError(f"source escapes collection: {name}")
    current = target
    while current != root:
        if current.is_symlink():
            raise ValueError(f"source symlink: {name}")
        current = current.parent
    return target


def _verified_file(root: Path, row: dict[str, Any]) -> bytes:
    data = relative_path(root, row["local_path"]).read_bytes()
    if digest(data) != row["sha256"] or len(data) != row["bytes"]:
        raise ValueError(f"source digest/length mismatch: {row['local_path']}")
    return data


def _documents(source_manifest: dict[str, Any], root: Path) -> list[dict[str, Any]]:
    papers = {p["paper_id"]: p for p in source_manifest["papers"]}
    if len(papers) != len(source_manifest["papers"]):
        raise ValueError("duplicate paper identity")
    docs: dict[str, dict[str, Any]] = {}
    for source in source_manifest["sources"]:
        if not set(source["paper_ids"]) <= papers.keys():
            raise ValueError("unbound paper source")
        # An explicit, byte-bound license is required for CODE indexing. Missing
        # licenses retain paper/repository metadata without copying code to FTS.
        if source["status"] != "licensed_reference":
            continue
        revision_pattern = r"[0-9a-f]{64}" if source.get("revision_kind") == "archive_sha256" else r"[0-9a-f]{40}"
        if not re.fullmatch(revision_pattern, source["revision"]) or not source.get("license_id"):
            raise ValueError("unpinned or unlicensed source")
        if not source.get("license_evidence"):
            raise ValueError("missing license evidence")
        for evidence in source["license_evidence"]:
            _verified_file(root, evidence)
        for row in source["files"]:
            data = _verified_file(root, row)
            if Path(row["path"]).suffix.lower() not in CODE_SUFFIXES:
                continue
            text = data.decode("utf-8", errors="strict")
            if "\x00" in text:
                raise ValueError("binary source cannot be indexed as text")
            identity = digest(data)
            origin = {
                "source_id": source["source_id"], "repository": source["repository"],
                "revision": source["revision"], "path": row["path"], "local_path": row["local_path"],
                "url": row["url"], "license": source["license_id"],
                "use_restrictions": source.get("use_restrictions", []),
                "paper_ids": source["paper_ids"], "version_relation": source["version_relation"],
            }
            if identity in docs:
                docs[identity]["origins"].append(origin)
                continue
            suffix = Path(row["path"]).suffix.lower()
            docs[identity] = {
                "document_id": "paper-code:" + identity, "sha256": identity,
                "kind": "tamarin_source" if suffix in {".spthy", ".inc", ".sapic", ".splib", ".m4", ".m4i"} else "implementation_or_other_verifier",
                "title": row["path"], "text": text, "origins": [origin],
                "evidence_level": "unverified_source_reference", "purpose": "unreviewed_may_include_attacks_or_negative_examples",
                "allowed_capabilities": ["interpretation"], "adoption_allowed": False,
                "local_verification": "not_run", "dependencies": "same pinned source files; complete closure not established",
            }
    return list(docs.values())


def build_collection(root: Path, source_manifest_path: Path, output: Path) -> dict[str, Any]:
    """Validate all admitted bytes before creating a new, never-overwritten index."""
    root = root.resolve()
    source_bytes = source_manifest_path.read_bytes()
    source_manifest = json.loads(source_bytes)
    docs = _documents(source_manifest, root)
    if not docs:
        raise ValueError("no licensed code to index")
    output.mkdir(parents=True, exist_ok=False)
    (output/"sources.json").write_bytes(source_bytes)
    connection = sqlite3.connect(output/"papers.sqlite3")
    try:
        connection.execute("CREATE TABLE documents (id TEXT PRIMARY KEY, body TEXT NOT NULL)")
        connection.execute("CREATE VIRTUAL TABLE documents_fts USING fts5(id UNINDEXED, title, paper, text)")
        for doc in docs:
            paper_ids = sorted({p for o in doc["origins"] for p in o["paper_ids"]})
            titles = "\n".join(p["title"] for p in source_manifest["papers"] if p["paper_id"] in paper_ids)
            # Repository names often never occur inside formal models. Index
            # their declared identities without modifying any source bytes or
            # treating that identity as an applicability/adoption credential.
            identities = sorted({o["source_id"] for o in doc["origins"]} | {
                o["repository"].rstrip("/").split("/")[-1] for o in doc["origins"]
            })
            search_title = doc["title"] + "\n" + " ".join(identities)
            connection.execute("INSERT INTO documents VALUES (?,?)", (doc["document_id"], json_bytes(doc).decode()))
            connection.execute("INSERT INTO documents_fts VALUES (?,?,?,?)", (doc["document_id"], search_title, titles, doc["text"]))
        connection.commit()
        if connection.execute("PRAGMA integrity_check").fetchone()[0] != "ok":
            raise ValueError("SQLite integrity failed")
    finally:
        connection.close()
    manifest = {
        "schema_version": SCHEMA, "built_at": datetime.now(timezone.utc).isoformat(),
        "scope": "explicit explanatory paper-code retrieval; no canonical adoption authority",
        "counts": {"papers": len(source_manifest["papers"]), "sources": len(source_manifest["sources"]), "unique_code_files": len(docs), "source_status": dict(Counter(s["status"] for s in source_manifest["sources"])), "kinds":dict(Counter(d["kind"] for d in docs))},
        "retrieval": "FTS5 BM25; complete files; exact-byte dedup with all origin aliases; no tuned-optimal claim",
        "retrieval_projection": {
            "version": "paper-source-identity/v2",
            "title_field": "original path plus unique source_id and repository slug for every exact-content origin",
            "original_code_field": "unchanged complete source text",
            "builder_sha256": digest(Path(__file__).read_bytes()),
            "sqlite_version": sqlite3.sqlite_version,
            "ranking_weights": "unchanged; no optimality claim",
        },
        "neural_index": "not_built", "generation_adoption": "not_authorized_by_this_collection",
        "source_manifest_sha256": digest(source_bytes),
        "artifacts": {name: digest((output/name).read_bytes()) for name in ["sources.json", "papers.sqlite3"]},
    }
    # Completion marker is written last. A partial directory never validates.
    (output/"manifest.json").write_bytes(json_bytes(manifest))
    return manifest


def validate_collection(root: Path, collection: Path) -> dict[str, Any]:
    manifest = json.loads((collection/"manifest.json").read_bytes())
    if manifest.get("schema_version") != SCHEMA:
        raise ValueError("unsupported paper collection contract")
    if set(manifest["artifacts"]) != {"sources.json", "papers.sqlite3"}:
        raise ValueError("incomplete collection")
    for name, sha in manifest["artifacts"].items():
        if digest((collection/name).read_bytes()) != sha:
            raise ValueError(f"collection artifact mismatch: {name}")
    source_bytes = (collection/"sources.json").read_bytes()
    if digest(source_bytes) != manifest["source_manifest_sha256"]:
        raise ValueError("source manifest mismatch")
    docs = _documents(json.loads(source_bytes), root.resolve())
    if len(docs) != manifest["counts"]["unique_code_files"]:
        raise ValueError("document count mismatch")
    return manifest


def query_collection(root: Path, collection: Path, query: str, *, top_k: int = 5, max_chars: int = 12_000, capability: str = "interpretation") -> dict[str, Any]:
    if capability != "interpretation":
        raise ValueError("paper sources have explanatory authority only; canonical host admission required")
    if not isinstance(query, str) or not query.strip() or len(query) > 16_384:
        raise ValueError("query must contain 1..16384 characters")
    if not 1 <= top_k <= 20 or not 0 <= max_chars <= 1_000_000:
        raise ValueError("invalid result/budget limit")
    manifest = validate_collection(root, collection)
    terms = list(dict.fromkeys(re.findall(r"[A-Za-z0-9_\u4e00-\u9fff]{2,}", query)))[:40]
    if not terms:
        raise ValueError("query has no searchable terms")
    connection = sqlite3.connect((collection/"papers.sqlite3").resolve().as_uri()+"?mode=ro", uri=True)
    try:
        rows = connection.execute(
            "SELECT d.body, bm25(documents_fts,0,1.0,0.5,1.0) score FROM documents_fts JOIN documents d ON d.id=documents_fts.id WHERE documents_fts MATCH ? ORDER BY score,d.id LIMIT ?",
            (" OR ".join('"'+term+'"' for term in terms), top_k),
        ).fetchall()
    finally:
        connection.close()
    hits = []
    remaining = max_chars
    for raw, score in rows:
        doc = json.loads(raw)
        text = doc.pop("text")
        doc["score"] = -score
        doc["cost"] = {"characters": len(text), "token_count": None, "tokenizer": "unavailable; characters are not token counts"}
        if len(text) <= remaining:
            doc["text"] = text
            doc["included_complete_file"] = True
            remaining -= len(text)
        else:
            doc["included_complete_file"] = False
            doc["omission"] = "whole_file_exceeds_remaining_character_budget; no partial mechanism emitted"
        hits.append(doc)
    # Unavailable sources are searchable as citations/status, never as code.
    sources = json.loads((collection/"sources.json").read_bytes())
    matching_papers = [p for p in sources["papers"] if any(t.casefold() in (p["title"]+" "+p.get("keywords", "")).casefold() for t in terms)]
    return {"query":query, "collection_sha256":digest((collection/"manifest.json").read_bytes()), "scope":manifest["scope"], "hits":hits, "paper_references":matching_papers, "character_budget":max_chars, "characters_used":max_chars-remaining, "wire_delivery":"not_attempted", "model_adoption":"not_measured", "proof":"not_run"}

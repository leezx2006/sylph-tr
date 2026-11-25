"""Fetch byte-verified, pinned source files and build a separate paper RAG index.

Acquisition specs are curated DATA, not executable build recipes. This tool
never executes downloaded scripts, follows moving refs, or changes deployment.
Unlicensed code is kept in the explicit local candidate directory, outside FTS.
"""
from __future__ import annotations

import argparse
from concurrent.futures import ThreadPoolExecutor
import hashlib
import json
from pathlib import Path
import sys
from urllib.parse import quote
import urllib.request
import zipfile

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT/"src"))
from sylph_tr.rag.paper_collection import build_collection, digest, json_bytes, relative_path

MAX_FILE_BYTES = 1_500_000
MAX_TOTAL_BYTES = 32*1024*1024


def fetch_blob(repository: str, revision: str, row: dict, destination: Path, *, network: bool, archive: zipfile.ZipFile | None = None, archive_prefix: str = "", archive_url: str = "", revision_kind: str = "git_commit") -> dict:
    import re
    if revision_kind == "archive_sha256":
        if archive is None or not re.fullmatch(r"[a-f0-9]{64}", revision) or not archive_url.startswith("https://zenodo.org/"):
            raise ValueError("missing frozen archive identity")
    elif not re.fullmatch(r"https://github.com/[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+", repository) or not re.fullmatch(r"[a-f0-9]{40}", revision):
        raise ValueError("only explicit GitHub repository/full commit identities supported")
    path = relative_path(destination, row["path"])
    size = row["bytes"]
    if not isinstance(size, int) or not 0 <= size <= MAX_FILE_BYTES:
        raise ValueError("source file exceeds bounded acquisition limit")
    url = archive_url+"#"+quote(archive_prefix+row["path"], safe="/") if revision_kind == "archive_sha256" else repository.replace("github.com/", "raw.githubusercontent.com/")+"/"+revision+"/"+quote(row["path"], safe="/")
    if path.exists():
        data = path.read_bytes()
    elif archive is not None:
        entry = archive.getinfo(archive_prefix+row["path"])
        if entry.file_size != size or (entry.external_attr >> 16) & 0o170000 == 0o120000:
            raise ValueError("invalid archive member size/type")
        data = archive.read(entry)
    elif network:
        request = urllib.request.Request(url, headers={"User-Agent":"sylph-tr-pinned-paper-ingestion/1.0"})
        with urllib.request.urlopen(request, timeout=25) as response:
            if response.url != url:
                raise ValueError("unexpected source redirect")
            data = response.read(size+1)
    else:
        raise ValueError(f"source absent; use --fetch for bounded HTTPS acquisition: {path}")
    blob = hashlib.sha1(b"blob "+str(len(data)).encode()+b"\0"+data).hexdigest()
    if len(data) != size or blob != row["git_blob_sha1"]:
        raise ValueError(f"pinned Git blob/length mismatch: {url}")
    if not path.exists():
        path.parent.mkdir(parents=True, exist_ok=True)
        with path.open("xb") as handle:
            handle.write(data)
    return {**row, "sha256":digest(data), "url":url, "local_path":path.relative_to(ROOT).as_posix()}


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--spec", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--candidate-root", type=Path, required=True)
    parser.add_argument("--report", type=Path, required=True)
    parser.add_argument("--fetch", action="store_true", help="Allow bounded public HTTPS source reads; no remote execution")
    args = parser.parse_args()
    spec_bytes = args.spec.read_bytes()
    spec = json.loads(spec_bytes)
    if sum(r["bytes"] for s in spec["sources"] for r in s.get("selected_files", [])) > MAX_TOTAL_BYTES:
        raise ValueError("source cohort exceeds total acquisition limit")
    if args.output.exists():
        raise ValueError("index output already exists; use a new immutable directory")
    data_root = args.spec.resolve().parent
    candidate_root = args.candidate_root.resolve()
    for path in [data_root, candidate_root, args.output.resolve()]:
        if ROOT not in path.parents:
            raise ValueError("all acquisition paths must remain in this workspace")
    sources = []
    results = []
    for source in spec["sources"]:
        admitted = source["status"] == "licensed_reference"
        base = data_root/"sources" if admitted else candidate_root
        destination = relative_path(base, source["source_id"])
        records = []
        failures = []
        archive = None
        archive_spec = source.get("archive", {})
        if archive_spec:
            archive_path = relative_path(ROOT, archive_spec["local_path"])
            if digest(archive_path.read_bytes()) != archive_spec["sha256"]:
                raise ValueError("archive SHA-256 mismatch")
            archive = zipfile.ZipFile(archive_path)
        def download(row):
            try:
                return fetch_blob(source["repository"], source["revision"], row, destination, network=args.fetch,
                    archive=archive, archive_prefix=archive_spec.get("prefix", ""), archive_url=archive_spec.get("url", ""), revision_kind=source.get("revision_kind", "git_commit")), None
            except Exception as exc:
                return None, {"path":row["path"], "error":f"{type(exc).__name__}: {exc}"}
        with ThreadPoolExecutor(max_workers=4) as pool:
            for record, error in pool.map(download, source.get("selected_files", [])):
                if error:
                    failures.append(error)
                else:
                    records.append(record)
        if archive is not None:
            archive.close()
        license_paths = set(source.get("license_evidence_paths", []))
        evidence = [r for r in records if r["path"] in license_paths]
        evidence.extend(source.get("license_evidence_local", []))
        result = {k:v for k,v in source.items() if k not in {"selected_files", "license_evidence_paths", "license_evidence_local"}}
        result.update({"files":records, "license_evidence":evidence, "fetch_errors":failures})
        sources.append(result)
        results.append({"source_id":source["source_id"], "admitted_to_index":admitted, "files":len(records), "errors":failures})
        print(json.dumps(results[-1], ensure_ascii=False), flush=True)
    report = {"spec_sha256":digest(spec_bytes), "results":results, "index_built":False}
    # Preserve network failures and candidate downloads; never fabricate a
    # completed index for an incomplete admitted source cohort.
    fatal = any(r["admitted_to_index"] and r["errors"] for r in results)
    if not fatal:
        manifest = {"schema_version":"sylph-tr.paper-code-sources/1", "input_archives":spec["input_archives"], "papers":spec["papers"], "sources":sources, "acquisition_spec_sha256":digest(spec_bytes)}
        manifest_path = data_root/"source_manifest.json"
        if manifest_path.exists():
            raise ValueError("source manifest already exists; do not overwrite an earlier cohort")
        manifest_path.write_bytes(json_bytes(manifest))
        report["index"] = build_collection(ROOT, manifest_path, args.output)
        report["index_built"] = True
    args.report.parent.mkdir(parents=True, exist_ok=True)
    with args.report.open("xb") as handle:
        handle.write(json_bytes(report))
    return 1 if fatal else 0


if __name__ == "__main__":
    raise SystemExit(main())

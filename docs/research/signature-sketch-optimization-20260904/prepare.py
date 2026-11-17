"""Fetch unmodified public research documents and generate an integrity inventory.

This is a literature packaging utility, not a protocol generator or proof runner.
Existing downloads are reused, never replaced. No upstream code is executed.
"""
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
import hashlib
import json
from pathlib import Path
import subprocess
import urllib.request
from pypdf import PdfReader

BASE = Path(__file__).resolve().parent
ROOT = BASE.parents[2]
sources = json.loads((BASE / "sources.json").read_text(encoding="utf-8"))["sources"]
prior_path = BASE / "DOWNLOAD-MANIFEST.json"
prior = {r["id"]:r for r in json.loads(prior_path.read_text(encoding="utf-8"))["documents"]} if prior_path.exists() else {}

def fetch(row):
    path = BASE / row["filename"]
    path.parent.mkdir(parents=True, exist_ok=True)
    result = {"id": row["id"], "filename": row["filename"], "requested_url": row["url"]}
    try:
        if path.exists():
            data = path.read_bytes()
            previous = prior.get(row["id"], {})
            for field in ("retrieved_at", "final_url", "http_status", "content_type"):
                if field in previous:
                    result[field] = previous[field]
            result.update(download="existing_local_copy")
        else:
            request = urllib.request.Request(row["url"], headers={"User-Agent":"Mozilla/5.0 (local research bibliography)"})
            with urllib.request.urlopen(request, timeout=45) as response:
                data = response.read()
                result.update(final_url=response.url, http_status=response.status,
                              content_type=response.headers.get("Content-Type"))
            if row["kind"] == "pdf" and not data.startswith(b"%PDF-"):
                raise ValueError("Expected PDF, refusing to save non-PDF response")
            # Save original downloaded bytes, not an edited or re-exported paper.
            with path.open("xb") as handle:
                handle.write(data)
            result.update(download="downloaded", retrieved_at=datetime.now(timezone.utc).isoformat())
        result.update(bytes=len(data), sha256=hashlib.sha256(data).hexdigest())
        if row["kind"] == "pdf":
            reader = PdfReader(path)
            result["pages"] = len(reader.pages)
            result["first_page_text_excerpt"] = reader.pages[0].extract_text()[:450]
            result["all_pages_nonempty_extracted_text"] = all(bool(p.extract_text().strip()) for p in reader.pages)
            result["text_quality_boundary"] = "Nonempty extraction is not a semantic readability guarantee; see visual QA."
            if row["id"] == "davis2001":
                result["extraction_warning"] = "Legacy font encoding produces glyph names in extracted body text; use publisher HTML companion for searching."
        result["status"] = "validated"
    except Exception as exc:
        result.update(status="failed", error=f"{type(exc).__name__}: {exc}")
    return result

with ThreadPoolExecutor(max_workers=4) as pool:
    rows = list(pool.map(fetch, sources))
manifest = {"created_at":datetime.now(timezone.utc).isoformat(), "documents":rows,
            "downloaded_pdfs":sum(r.get("status")=="validated" and r.get("pages",0)>0 for r in rows),
            "failures":sum(r["status"]=="failed" for r in rows)}
# Machine-produced provenance and hashes are outputs of this packaging operation.
with (BASE / "DOWNLOAD-MANIFEST.json").open("w",encoding="utf-8") as handle:
    json.dump(manifest,handle,ensure_ascii=False,indent=2)
snapshot = BASE / "CODE-SNAPSHOT.json"
if not snapshot.exists():
    paths = list((ROOT / "src/sylph_tr").rglob("*.py")) + list((ROOT / "formal").rglob("*.lean"))
    data = {"git_head":subprocess.check_output(["git","rev-parse","HEAD"],cwd=ROOT,text=True).strip(),
            "files":{str(p.relative_to(ROOT)):hashlib.sha256(p.read_bytes()).hexdigest() for p in sorted(paths)}}
    with snapshot.open("x",encoding="utf-8") as handle:
        json.dump(data,handle,indent=2)
print(json.dumps({"pdfs":manifest["downloaded_pdfs"],"failures":manifest["failures"],
                  "rows":[{k:v for k,v in r.items() if k in ("id","status","pages","error")} for r in rows]},ensure_ascii=True))

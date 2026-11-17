"""Validate local literature artifacts and create a personal-use ZIP once."""
from datetime import datetime, timezone
import hashlib
import json
from pathlib import Path
import re
import zipfile
from pypdf import PdfReader

B = Path(__file__).resolve().parent
ROOT = B.parents[2]
sources = json.loads((B / "sources.json").read_text(encoding="utf-8"))["sources"]
manifest = json.loads((B / "DOWNLOAD-MANIFEST.json").read_text(encoding="utf-8"))
records = {r["id"]:r for r in manifest["documents"]}
assert len(sources) == len(records) == 8
page_count = 0
for source in sources:
    row = records[source["id"]]
    p = B / source["filename"]
    assert row["status"] == "validated"
    assert hashlib.sha256(p.read_bytes()).hexdigest() == row["sha256"]
    if source["kind"] == "pdf":
        reader = PdfReader(p)
        assert len(reader.pages) == row["pages"]
        page_count += len(reader.pages)
assert page_count == 125
assert "surreptitious" in (B / "sources/davis-2001-full-text.html").read_text(encoding="utf-8",errors="replace").lower()
snapshot = json.loads((B / "CODE-SNAPSHOT.json").read_text(encoding="utf-8"))
changes = [p for p,h in snapshot["files"].items() if hashlib.sha256((ROOT/p).read_bytes()).hexdigest()!=h]
assert not changes, changes
links = []
for md in B.glob("*.md"):
    body = md.read_text(encoding="utf-8")
    for target in re.findall(r"\]\(([^)]+)\)",body):
        if target.startswith(("https://","http://","#")):
            continue
        resolved = md.parent / target.split("#")[0]
        assert resolved.exists(), (md.name,target)
        links.append((md.name,target))
assert (B/"references.bib").read_text(encoding="utf-8").count("@") == 6
assert (B/"qa/first-pages.png").is_file() and (B/"qa/selected-content-pages.png").is_file()
audit = {"checked_at":datetime.now(timezone.utc).isoformat(),"passed":True,
    "pdf_count":6,"pdf_pages_including_covers":page_count,"html_snapshots":2,
    "unchanged_source_files":len(snapshot["files"]),"local_links_checked":len(links),
    "new_llm_calls":0,"new_tamarin_runs":0,"new_lean_runs":0,"production_changes":False,
    "visual_qa":"First pages and selected content pages rendered and inspected by assistant; not every page proof-read",
    "known_pdf_limitation":"Davis body text uses legacy glyph encoding; publisher HTML provided. Some legacy PDFs raise duplicate dictionary key warnings.",
    "semantic_boundary":"Document preparation and design; no new protocol certification, no complete proof audit, no RAG ingestion",
    "files":{str(p.relative_to(B)):hashlib.sha256(p.read_bytes()).hexdigest()
        for p in sorted(B.rglob("*")) if p.is_file() and p.name!="AUDIT.json"}}
with (B/"AUDIT.json").open("w",encoding="utf-8") as handle:
    json.dump(audit,handle,ensure_ascii=False,indent=2)
archive = ROOT / "artifacts/signature-sketch-optimization-materials-20260904.zip"
if archive.exists():
    raise SystemExit("Archive exists; audit completed, refusing to overwrite archive")
with zipfile.ZipFile(archive,"x",compression=zipfile.ZIP_DEFLATED) as z:
    for p in sorted(B.rglob("*")):
        if p.is_file():
            z.write(p,arcname=str(Path(B.name)/p.relative_to(B)))
with zipfile.ZipFile(archive) as z:
    assert z.testzip() is None
    entries = z.namelist()
    for p in B.rglob("*"):
        if p.is_file():
            assert z.read(str(Path(B.name)/p.relative_to(B)).replace("\\","/")) == p.read_bytes()
print(json.dumps({"audit_passed":True,"pdfs":6,"pages":125,"html":2,
    "source_files_unchanged":len(snapshot["files"]),"links_checked":len(links),
    "archive":str(archive),"archive_entries":len(entries),"archive_bytes":archive.stat().st_size,
    "archive_sha256":hashlib.sha256(archive.read_bytes()).hexdigest()},ensure_ascii=True))

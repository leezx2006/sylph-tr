"""Expand the Tamarin knowledge base with categorized open sources.

The expansion policy intentionally separates a small active index from a large
cold archive.  Large PDFs and repository archives are kept for provenance and
future parsing, while compact metadata entries are indexed immediately.
"""

from __future__ import annotations

import argparse
from concurrent.futures import ThreadPoolExecutor, as_completed
import hashlib
from html import unescape
import json
from pathlib import Path
import re
import time
from urllib.parse import quote_plus, urlparse
import urllib.request


REPOSITORY_ROOT = Path(__file__).resolve().parents[2]
KB_ROOT = REPOSITORY_ROOT / "knowledge_base"
SOURCES = KB_ROOT / "sources"
COLD_ARCHIVE = KB_ROOT / "cold_archive"
BULK_MANIFEST = KB_ROOT / "bulk_manifest.json"
USER_AGENT = "sylph-tr-knowledge-base-expander/1.0"

ARXIV_QUERIES = [
    'all:"Tamarin prover"',
    'all:"security protocol verification"',
    'all:"formal analysis" AND all:"security protocol"',
    'all:"cryptographic protocol" AND all:"formal verification"',
    'all:"large language model" AND all:"formal verification"',
    'all:"large language model" AND all:"security protocol"',
]

ARXIV_CATEGORY_TAGS = {
    "security protocol": ["protocol", "case_study", "security_protocol"],
    "formal verification": ["proof", "formal_verification"],
    "tamarin": ["tamarin", "syntax", "proof"],
    "cryptographic protocol": ["protocol", "equational_theory"],
    "large language model": ["llm", "protocol_modeling", "knowledge_injection"],
}

PROOF_PILE_TREE_API = (
    "https://huggingface.co/api/datasets/hoskinson-center/proof-pile/tree/main/train"
)
PROOF_PILE_RESOLVE = "https://huggingface.co/datasets/hoskinson-center/proof-pile/resolve/main"


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def file_sha256(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()


def read_url(url: str, *, timeout: int = 35) -> bytes:
    request = urllib.request.Request(url, headers={"User-Agent": USER_AGENT})
    with urllib.request.urlopen(request, timeout=timeout) as response:
        return response.read()


def safe_name(value: str, *, suffix: str = "") -> str:
    name = re.sub(r"[^A-Za-z0-9._-]+", "-", value).strip("-._")
    return (name[:160] or "source") + suffix


def current_size_bytes() -> int:
    if not KB_ROOT.exists():
        return 0
    return sum(path.stat().st_size for path in KB_ROOT.rglob("*") if path.is_file())


def load_existing_sources() -> list[dict]:
    sources: list[dict] = []
    for manifest in [KB_ROOT / "manifest.json", BULK_MANIFEST]:
        if not manifest.is_file():
            continue
        try:
            data = json.loads(manifest.read_text(encoding="utf-8"))
        except (json.JSONDecodeError, OSError):
            continue
        items = data.get("sources")
        if isinstance(items, list):
            sources.extend(item for item in items if isinstance(item, dict))
    return sources


def write_bulk_manifest(sources: list[dict]) -> None:
    KB_ROOT.mkdir(parents=True, exist_ok=True)
    unique: dict[tuple[str, str], dict] = {}
    for source in sources:
        key = (str(source.get("url", "")), str(source.get("local_path", "")))
        unique[key] = source
    payload = {
        "schema_version": "1.0",
        "builder": "tools/rag/expand_tamarin_knowledge_base.py",
        "policy": {
            "active_index": "metadata and text/code sources only",
            "cold_archive": "large PDFs and archives kept for provenance; not indexed unless sidecar text is added",
        },
        "sources": list(unique.values()),
    }
    BULK_MANIFEST.write_text(
        json.dumps(payload, ensure_ascii=False, indent=2),
        encoding="utf-8",
    )


def download_to(url: str, target: Path, *, timeout: int = 45) -> tuple[bool, str, int]:
    target.parent.mkdir(parents=True, exist_ok=True)
    if target.exists() and target.stat().st_size > 0:
        return False, file_sha256(target), target.stat().st_size
    data = read_url(url, timeout=timeout)
    target.write_bytes(data)
    return True, sha256_bytes(data), len(data)


def publication_pdf_urls() -> list[str]:
    html = read_url("https://tamarin-prover.com/publications.html", timeout=60).decode(
        "utf-8",
        errors="replace",
    )
    urls = []
    for match in re.finditer(r'href=["\']([^"\']+\.pdf)["\']', html, flags=re.I):
        url = unescape(match.group(1))
        if url.startswith("/"):
            url = "https://tamarin-prover.com" + url
        urls.append(url)
    return list(dict.fromkeys(urls))


def progress(message: str) -> None:
    print(message, flush=True)


def add_tamarin_publications(
    sources: list[dict],
    *,
    target_bytes: int,
    max_publications: int,
) -> None:
    if max_publications <= 0:
        return
    try:
        urls = publication_pdf_urls()
    except Exception as exc:
        sources.append(
            {
                "type": "download_error",
                "title": "Tamarin publications page",
                "url": "https://tamarin-prover.com/publications.html",
                "error": str(exc)[:500],
                "tier": "research_paper",
                "family": "tamarin_publications",
                "tags": ["tamarin", "formal_verification"],
                "index_policy": "error_record",
            }
        )
        progress(f"publication index failed: {exc}")
        return
    for index, url in enumerate(urls):
        if index >= max_publications:
            return
        if current_size_bytes() >= target_bytes:
            return
        name = safe_name(Path(urlparse(url).path).name or "paper.pdf")
        target = SOURCES / "papers" / "tamarin-publications" / name
        try:
            downloaded, digest, size = download_to(url, target, timeout=35)
        except Exception as exc:
            sources.append(
                {
                    "type": "download_error",
                    "title": f"Tamarin publication {name}",
                    "url": url,
                    "error": str(exc)[:500],
                    "tier": "research_paper",
                    "family": "tamarin_publications",
                    "tags": ["tamarin", "formal_verification"],
                    "index_policy": "error_record",
                }
            )
            continue
        sources.append(
            {
                "type": "paper",
                "title": f"Tamarin publication {name}",
                "local_path": target.relative_to(REPOSITORY_ROOT).as_posix(),
                "url": url,
                "tier": "research_paper",
                "family": "tamarin_publications",
                "tags": ["tamarin", "formal_verification", "protocol"],
                "sha256": digest,
                "bytes": size,
                "downloaded": downloaded,
                "why_useful": "Linked from the official Tamarin publications page.",
            }
        )
        progress(
            f"publication {index + 1}: {target.name} "
            f"{round(current_size_bytes() / (1024 * 1024 * 1024), 3)}GB"
        )


def arxiv_entries(query: str, *, start: int, max_results: int) -> list[dict]:
    url = (
        "https://export.arxiv.org/api/query?"
        f"search_query={quote_plus(query)}&start={start}&max_results={max_results}"
        "&sortBy=relevance&sortOrder=descending"
    )
    xml = read_url(url, timeout=90).decode("utf-8", errors="replace")
    entries = []
    for raw in re.findall(r"(?s)<entry>(.*?)</entry>", xml):
        title = re.sub(r"\s+", " ", unescape(re.search(r"(?s)<title>(.*?)</title>", raw).group(1))).strip()
        summary_match = re.search(r"(?s)<summary>(.*?)</summary>", raw)
        summary = (
            re.sub(r"\s+", " ", unescape(summary_match.group(1))).strip()
            if summary_match
            else ""
        )
        id_match = re.search(r"(?s)<id>(.*?)</id>", raw)
        arxiv_id = id_match.group(1).rstrip("/").split("/")[-1] if id_match else safe_name(title)
        pdf_url = ""
        for link in re.finditer(r"<link ([^>]+)>", raw):
            attrs = link.group(1)
            if 'title="pdf"' in attrs or 'type="application/pdf"' in attrs:
                href = re.search(r'href="([^"]+)"', attrs)
                if href:
                    pdf_url = href.group(1)
                    break
        if not pdf_url:
            pdf_url = f"https://arxiv.org/pdf/{arxiv_id}.pdf"
        tags = ["research_paper"]
        lowered = f"{query} {title} {summary}".lower()
        for needle, extra_tags in ARXIV_CATEGORY_TAGS.items():
            if needle in lowered:
                tags.extend(extra_tags)
        entries.append(
            {
                "arxiv_id": arxiv_id,
                "title": title,
                "summary": summary,
                "pdf_url": pdf_url,
                "tags": sorted(set(tags)),
            }
        )
    return entries


def add_arxiv_bulk(
    sources: list[dict],
    *,
    target_bytes: int,
    max_results_per_query: int,
    batch_size: int,
    sleep_seconds: float,
    workers: int,
) -> None:
    seen_urls = {str(item.get("url")) for item in sources}

    def fetch_one(query: str, entry: dict) -> dict:
        url = entry["pdf_url"]
        target = (
            COLD_ARCHIVE
            / "arxiv-papers"
            / safe_name(query)
            / safe_name(entry["arxiv_id"], suffix=".pdf")
        )
        downloaded, digest, size = download_to(url, target, timeout=75)
        return {
            "type": "paper",
            "title": entry["title"],
            "abstract": entry["summary"],
            "local_path": target.relative_to(REPOSITORY_ROOT).as_posix(),
            "url": url,
            "tier": "research_paper",
            "family": "arxiv_bulk",
            "tags": entry["tags"],
            "sha256": digest,
            "bytes": size,
            "downloaded": downloaded,
            "index_policy": "metadata_only",
            "why_useful": f"arXiv result for query: {query}",
        }

    for query in ARXIV_QUERIES:
        for start in range(0, max_results_per_query, batch_size):
            if current_size_bytes() >= target_bytes:
                return
            try:
                entries = arxiv_entries(query, start=start, max_results=batch_size)
            except Exception as exc:
                sources.append(
                    {
                        "type": "download_error",
                        "title": f"arXiv query {query}",
                        "url": f"arxiv-query:{query}:{start}",
                        "error": str(exc)[:500],
                        "tier": "research_paper",
                        "family": "arxiv_bulk",
                        "tags": ["formal_verification"],
                        "index_policy": "error_record",
                    }
                )
                continue
            if not entries:
                break
            pending = []
            for entry in entries:
                url = entry["pdf_url"]
                if url not in seen_urls:
                    seen_urls.add(url)
                    pending.append(entry)
            with ThreadPoolExecutor(max_workers=max(1, workers)) as executor:
                futures = {
                    executor.submit(fetch_one, query, entry): entry for entry in pending
                }
                for future in as_completed(futures):
                    if current_size_bytes() >= target_bytes:
                        return
                    entry = futures[future]
                    url = entry["pdf_url"]
                    try:
                        source = future.result()
                    except Exception as exc:
                        sources.append(
                            {
                                "type": "download_error",
                                "title": entry["title"],
                                "url": url,
                                "error": str(exc)[:500],
                                "tier": "research_paper",
                                "family": "arxiv_bulk",
                                "tags": entry["tags"],
                                "index_policy": "error_record",
                            }
                        )
                    else:
                        sources.append(source)
                    if len(sources) % 25 == 0:
                        write_bulk_manifest(sources)
                        progress(
                            f"arxiv sources={len(sources)} "
                            f"size={round(current_size_bytes() / (1024 * 1024 * 1024), 3)}GB"
                        )
                    time.sleep(sleep_seconds)


def add_proof_pile_bulk(sources: list[dict], *, target_bytes: int) -> None:
    if current_size_bytes() >= target_bytes:
        return
    dataset_dir = SOURCES / "datasets" / "proof-pile"
    dataset_dir.mkdir(parents=True, exist_ok=True)
    readme = dataset_dir / "README.md"
    readme.write_text(
        "\n".join(
            [
                "# Proof-Pile cold archive metadata",
                "",
                "Source: https://huggingface.co/datasets/hoskinson-center/proof-pile",
                "",
                "Role in Sylph-TR: large formal-reasoning bulk corpus kept as cold archive.",
                "It is not used as a primary Tamarin syntax authority. Tamarin code generation",
                "continues to prefer official manual pages and .spthy examples.",
                "",
                "Categories: formal_reasoning_bulk, restrictions_sources",
                "Tags: formal_reasoning, theorem_proving, proof",
            ]
        ),
        encoding="utf-8",
    )
    sources.append(
        {
            "type": "dataset_metadata",
            "title": "Proof-Pile formal reasoning corpus",
            "local_path": readme.relative_to(REPOSITORY_ROOT).as_posix(),
            "url": "https://huggingface.co/datasets/hoskinson-center/proof-pile",
            "tier": "formal_reasoning_bulk",
            "family": "proof_pile",
            "tags": ["formal_reasoning", "theorem_proving", "proof"],
            "sha256": file_sha256(readme),
            "why_useful": "Large proof-style corpus for future formal-reasoning retrieval and reranking experiments.",
        }
    )
    try:
        items = json.loads(read_url(PROOF_PILE_TREE_API, timeout=45).decode("utf-8"))
    except Exception as exc:
        sources.append(
            {
                "type": "download_error",
                "title": "Proof-Pile train file list",
                "url": PROOF_PILE_TREE_API,
                "error": str(exc)[:500],
                "tier": "formal_reasoning_bulk",
                "family": "proof_pile",
                "tags": ["formal_reasoning", "theorem_proving", "proof"],
                "index_policy": "error_record",
            }
        )
        return
    shards = [
        item
        for item in items
        if isinstance(item, dict)
        and item.get("type") == "file"
        and str(item.get("path", "")).endswith(".jsonl.gz")
    ]
    shards.sort(key=lambda item: str(item["path"]))
    seen = {str(item.get("url")) for item in sources}
    for item in shards:
        if current_size_bytes() >= target_bytes:
            return
        path = str(item["path"])
        url = f"{PROOF_PILE_RESOLVE}/{path}?download=true"
        if url in seen:
            continue
        seen.add(url)
        target = COLD_ARCHIVE / "proof-pile" / path
        try:
            downloaded, digest, size = download_to(url, target, timeout=600)
        except Exception as exc:
            sources.append(
                {
                    "type": "download_error",
                    "title": f"Proof-Pile {path}",
                    "url": url,
                    "error": str(exc)[:500],
                    "tier": "formal_reasoning_bulk",
                    "family": "proof_pile",
                    "tags": ["formal_reasoning", "theorem_proving", "proof"],
                    "index_policy": "error_record",
                }
            )
            continue
        sources.append(
            {
                "type": "dataset_shard",
                "title": f"Proof-Pile {path}",
                "local_path": target.relative_to(REPOSITORY_ROOT).as_posix(),
                "url": url,
                "tier": "formal_reasoning_bulk",
                "family": "proof_pile",
                "tags": ["formal_reasoning", "theorem_proving", "proof"],
                "sha256": digest,
                "bytes": size,
                "downloaded": downloaded,
                "index_policy": "cold_archive",
                "why_useful": "Bulk formal proof corpus shard; kept out of the active Tamarin syntax index.",
            }
        )
        write_bulk_manifest(sources)
        progress(
            f"proof-pile {Path(path).name} "
            f"size={round(current_size_bytes() / (1024 * 1024 * 1024), 3)}GB"
        )


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--target-gb", type=float, default=10.0)
    parser.add_argument("--max-arxiv-results-per-query", type=int, default=1200)
    parser.add_argument("--batch-size", type=int, default=100)
    parser.add_argument("--sleep-seconds", type=float, default=0.25)
    parser.add_argument("--max-publications", type=int, default=120)
    parser.add_argument("--workers", type=int, default=6)
    parser.add_argument("--skip-proof-pile", action="store_true")
    parser.add_argument("--skip-arxiv", action="store_true")
    args = parser.parse_args()

    target_bytes = int(args.target_gb * 1024 * 1024 * 1024)
    KB_ROOT.mkdir(parents=True, exist_ok=True)
    SOURCES.mkdir(parents=True, exist_ok=True)
    COLD_ARCHIVE.mkdir(parents=True, exist_ok=True)
    sources = load_existing_sources()

    add_tamarin_publications(
        sources,
        target_bytes=target_bytes,
        max_publications=args.max_publications,
    )
    if not args.skip_arxiv and current_size_bytes() < target_bytes:
        add_arxiv_bulk(
            sources,
            target_bytes=target_bytes,
            max_results_per_query=args.max_arxiv_results_per_query,
            batch_size=args.batch_size,
            sleep_seconds=args.sleep_seconds,
            workers=args.workers,
        )
    if not args.skip_proof_pile and current_size_bytes() < target_bytes:
        add_proof_pile_bulk(sources, target_bytes=target_bytes)
    write_bulk_manifest(sources)
    result = {
        "target_gb": args.target_gb,
        "current_gb": round(current_size_bytes() / (1024 * 1024 * 1024), 3),
        "sources_recorded": len(sources),
        "bulk_manifest": str(BULK_MANIFEST),
    }
    print(json.dumps(result, ensure_ascii=False, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

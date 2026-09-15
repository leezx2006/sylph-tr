"""Build the local Tamarin knowledge base used by obligation-aware RAG."""

from __future__ import annotations

from dataclasses import dataclass, asdict
from datetime import datetime, timezone
import json
from pathlib import Path
import shutil
import urllib.request
import zipfile


REPOSITORY_ROOT = Path(__file__).resolve().parents[2]
KB_ROOT = REPOSITORY_ROOT / "knowledge_base"
SOURCES = KB_ROOT / "sources"
USER_AGENT = "sylph-tr-knowledge-base-builder/1.0"
TAMARIN_REPOSITORY_REVISION = "ef3f0468f6f12b81f43289aa64f5d1b9e53eaf59"

MANUAL_PAGES = [
    "000_prelims.html",
    "001_introduction.html",
    "002_installation.html",
    "003_example.html",
    "004_cryptographic-messages.html",
    "005_protocol-specification-rules.html",
    "006_protocol-specification-processes.html",
    "007_property-specification.html",
    "008_accountability.html",
    "009_precomputation.html",
    "010_modeling-issues.html",
    "011_advanced-features.html",
    "012_case-studies.html",
    "013_toolchains.html",
    "014_limitations.html",
    "015_contact-and-further-reading.html",
    "016_syntax_description.html",
]

PAPERS = [
    {
        "title": "Tamarin: Verification of Large-Scale, Real-World, Cryptographic Protocols",
        "authors": "Meier, Schmidt, Cremers, Basin",
        "year": "2017",
        "venue": "ACM SIGLOG News",
        "url": "https://ethz.ch/content/dam/ethz/special-interest/infk/inst-infsec/information-security-group-dam/research/publications/pub2017/siglog-tamarin.pdf",
        "filename": "siglog-tamarin.pdf",
        "tags": ["tamarin", "tool_principles", "multiset_rewriting", "proof"],
        "why_useful": "Core methodology paper for Tamarin's symbolic model, traces, rules, and lemmas.",
    },
    {
        "title": "Automated Analysis of Diffie-Hellman Protocols and Advanced Security Properties",
        "authors": "Cremers, Horvat, Scott, van der Merwe",
        "year": "2016",
        "venue": "CSF",
        "url": "http://www.infsec.ethz.ch/content/dam/ethz/special-interest/infk/inst-infsec/information-security-group-dam/research/software/dh_tamarin_csf.pdf",
        "filename": "dh_tamarin_csf.pdf",
        "tags": ["diffie_hellman", "equational_theory", "authentication", "secrecy"],
        "why_useful": "Useful for generation templates that involve DH builtins and advanced trace properties.",
    },
    {
        "title": "Automated Unbounded Verification of Stateful Cryptographic Protocols with Exclusive OR",
        "authors": "Dreier, Hirschi, Radomirovic, Sasse, Stettler",
        "year": "2022",
        "venue": "IACR ePrint",
        "url": "https://eprint.iacr.org/2022/1314.pdf",
        "filename": "eprint-2022-1314.pdf",
        "tags": ["stateful_protocols", "equational_theory", "xor", "proof"],
        "why_useful": "Helps separate syntax templates from theory-specific constraints.",
    },
    {
        "title": "Automated Verification for Secure Messaging Protocols and Their Implementations",
        "authors": "Cohn-Gordon, Cremers, Dowling, Garratt, Stebila",
        "year": "2017",
        "venue": "IEEE EuroS&P",
        "url": "https://hal.inria.fr/hal-01396282/file/fairexchange-long.pdf",
        "filename": "fairexchange-long.pdf",
        "tags": ["case_study", "authentication", "secrecy", "messaging"],
        "why_useful": "Protocol-scale case study patterns for authentication and secrecy modeling.",
    },
    {
        "title": "SAPIC: Protocol Verifiers of the World, Unite!",
        "authors": "Kremer, Kunnemann, Steel",
        "year": "2014",
        "venue": "SPiM",
        "url": "http://hal.inria.fr/docs/00/95/58/69/PDF/sapic.pdf",
        "filename": "sapic.pdf",
        "tags": ["sapic", "process", "translation", "tamarin"],
        "why_useful": "Useful when natural-language protocols are first represented as process-like IR.",
    },
    {
        "title": "Automated Analysis of Security Protocols with Global State",
        "authors": "Basin, Cremers, Meier",
        "year": "2013",
        "venue": "IEEE S&P",
        "url": "http://www.infsec.ethz.ch/content/dam/ethz/special-interest/infk/inst-infsec/information-security-group-dam/research/software/tamarin_group_sp.pdf",
        "filename": "tamarin_group_sp.pdf",
        "tags": ["state", "multiset_rewriting", "restriction", "protocol"],
        "why_useful": "Grounds state and restriction modeling obligations for generated .spthy code.",
    },
    {
        "title": "LLM-Aided Automatic Modeling for Security Protocol Verification",
        "authors": "Mao et al.",
        "year": "2025",
        "venue": "ICSE",
        "url": "local:references/papers/Mao 等 - 2025 - LLM-Aided Automatic Modeling for Security Protocol Verification.pdf",
        "filename": "Mao-2025-LLM-Aided-Automatic-Modeling.pdf",
        "tags": ["llm", "protocol_modeling", "knowledge_injection", "tamarin"],
        "why_useful": "Directly relevant to NL-to-formal-model generation and repair methodology.",
    },
]


@dataclass
class FetchResult:
    type: str
    title: str
    local_path: str
    url: str
    tier: str
    family: str
    tags: list[str]
    sha256: str
    authors: str = ""
    year: str = ""
    venue: str = ""
    why_useful: str = ""


def read_bytes(url: str, *, timeout: int = 60) -> bytes:
    request = urllib.request.Request(url, headers={"User-Agent": USER_AGENT})
    with urllib.request.urlopen(request, timeout=timeout) as response:
        return response.read()


def sha256_bytes(data: bytes) -> str:
    import hashlib

    return hashlib.sha256(data).hexdigest()


def write_download(url: str, target: Path) -> str:
    target.parent.mkdir(parents=True, exist_ok=True)
    data = read_bytes(url)
    target.write_bytes(data)
    return sha256_bytes(data)


def copy_file(source: Path, target: Path) -> str:
    target.parent.mkdir(parents=True, exist_ok=True)
    shutil.copy2(source, target)
    return sha256_bytes(target.read_bytes())


def fetch_manual() -> list[FetchResult]:
    results: list[FetchResult] = []
    base = "https://tamarin-prover.com/manual/master/book"
    for page in MANUAL_PAGES:
        url = f"{base}/{page}"
        target = SOURCES / "tamarin-manual" / "html" / page
        digest = write_download(url, target)
        results.append(
            FetchResult(
                type="manual_page",
                title=f"Tamarin manual {page}",
                local_path=target.relative_to(REPOSITORY_ROOT).as_posix(),
                url=url,
                tier="official_manual",
                family="tamarin_manual",
                tags=["syntax", "proof", "rules", "lemmas"],
                sha256=digest,
            )
        )
    return results


def fetch_official_github_snapshot() -> list[FetchResult]:
    target_root = SOURCES / "tamarin-prover-official"
    archive = SOURCES / "_downloads" / f"tamarin-prover-{TAMARIN_REPOSITORY_REVISION}.zip"
    url = (
        "https://codeload.github.com/tamarin-prover/tamarin-prover/zip/"
        f"{TAMARIN_REPOSITORY_REVISION}"
    )
    digest = write_download(url, archive)
    extract_root = SOURCES / "_downloads" / f"tamarin-prover-{TAMARIN_REPOSITORY_REVISION}-expanded"
    if extract_root.exists():
        shutil.rmtree(extract_root)
    extract_root.mkdir(parents=True, exist_ok=True)
    with zipfile.ZipFile(archive) as zf:
        zf.extractall(extract_root)
    source_root = next(path for path in extract_root.iterdir() if path.is_dir())
    selected_dirs = ["examples", "case-studies-regression", "manual", "tree-sitter"]
    if target_root.exists():
        shutil.rmtree(target_root)
    target_root.mkdir(parents=True, exist_ok=True)
    copied = 0
    for dirname in selected_dirs:
        source_dir = source_root / dirname
        if not source_dir.exists():
            continue
        for source in source_dir.rglob("*"):
            if not source.is_file():
                continue
            if source.suffix.lower() not in {".spthy", ".inc", ".oracle", ".md", ".txt", ".json"}:
                continue
            relative = source.relative_to(source_root)
            destination = target_root / relative
            destination.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(source, destination)
            copied += 1
    return [
        FetchResult(
            type="github_snapshot",
            title=f"tamarin-prover/tamarin-prover snapshot {TAMARIN_REPOSITORY_REVISION}",
            local_path=target_root.relative_to(REPOSITORY_ROOT).as_posix(),
            url=url,
            tier="official_example",
            family="tamarin_prover_github",
            tags=["syntax", "examples", "case_studies", "tree_sitter"],
            sha256=digest,
            why_useful=f"Copied {copied} selected source files from official examples/manual/tree-sitter paths.",
        )
    ]


def fetch_papers() -> list[FetchResult]:
    results: list[FetchResult] = []
    for paper in PAPERS:
        target = SOURCES / "papers" / paper["filename"]
        url = paper["url"]
        if url.startswith("local:"):
            source = REPOSITORY_ROOT / url.removeprefix("local:")
            if not source.exists():
                continue
            digest = copy_file(source, target)
        else:
            try:
                digest = write_download(url, target)
            except Exception:
                continue
        results.append(
            FetchResult(
                type="paper",
                title=paper["title"],
                local_path=target.relative_to(REPOSITORY_ROOT).as_posix(),
                url=url,
                tier="research_paper",
                family="formal_protocol_modeling",
                tags=list(paper["tags"]),
                sha256=digest,
                authors=paper.get("authors", ""),
                year=paper.get("year", ""),
                venue=paper.get("venue", ""),
                why_useful=paper.get("why_useful", ""),
            )
        )
    return results


def main() -> int:
    KB_ROOT.mkdir(parents=True, exist_ok=True)
    SOURCES.mkdir(parents=True, exist_ok=True)
    sources: list[FetchResult] = []
    sources.extend(fetch_manual())
    sources.extend(fetch_official_github_snapshot())
    sources.extend(fetch_papers())
    manifest = {
        "schema_version": "1.0",
        "built_at": datetime.now(timezone.utc).isoformat(),
        "builder": "tools/rag/build_tamarin_knowledge_base.py",
        "sources": [asdict(source) for source in sources],
    }
    (KB_ROOT / "manifest.json").write_text(
        json.dumps(manifest, ensure_ascii=False, indent=2),
        encoding="utf-8",
    )
    print(
        json.dumps(
            {
                "sources": len(sources),
                "manual_pages": sum(1 for item in sources if item.type == "manual_page"),
                "papers": sum(1 for item in sources if item.type == "paper"),
                "manifest": str(KB_ROOT / "manifest.json"),
            },
            ensure_ascii=False,
            indent=2,
        )
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

"""Auditable obligation-aware sparse retrieval for Tamarin generation."""

from __future__ import annotations

from collections import Counter
from dataclasses import dataclass
from html import unescape
import hashlib
import json
import math
from pathlib import Path
import re
from typing import Any, Iterable, Mapping, Sequence


OBLIGATION_TERMS: dict[str, tuple[str, ...]] = {
    "O_anchor": ("protocol", "specification", "goal", "role", "message"),
    "O_sim": ("rule", "state", "message", "in", "out", "action", "role"),
    "O_cov": ("action", "complete", "honest", "trace", "coverage", "event"),
    "O_live_theta": (
        "exists-trace",
        "reachability",
        "executable",
        "witness",
        "complete",
    ),
    "O_pres_snd": (
        "lemma",
        "authentication",
        "secrecy",
        "correspondence",
        "agreement",
        "commit",
        "running",
        "identity",
        "binding",
    ),
    "O_proof": ("theory", "begin", "rule", "lemma", "all", "ex", "timepoint"),
    "Tamarin_check": ("tamarin", "syntax", "rule", "lemma", "proof", "error"),
}

OBLIGATION_PROFILES: dict[str, dict[str, tuple[str, ...]]] = {
    "O_anchor": {
        "preferred_kinds": ("spec", "contract", "manual", "paper"),
        "preferred_tags": ("protocol", "roles", "goals", "messages"),
        "preferred_categories": ("protocol_case_studies", "llm_generation_methodology"),
    },
    "O_sim": {
        "preferred_kinds": ("rule", "theory", "example", "manual"),
        "preferred_tags": ("rule", "in_out", "state", "action_fact"),
        "preferred_categories": ("rule_templates", "protocol_case_studies"),
    },
    "O_cov": {
        "preferred_kinds": ("rule", "lemma", "example"),
        "preferred_tags": ("action_fact", "honest_trace", "coverage"),
        "preferred_categories": ("trace_witness_templates", "rule_templates"),
    },
    "O_live_theta": {
        "preferred_kinds": ("lemma", "example", "manual"),
        "preferred_tags": ("exists_trace", "reachability", "executable"),
        "preferred_categories": ("trace_witness_templates",),
    },
    "O_pres_snd": {
        "preferred_kinds": ("lemma", "manual", "example"),
        "preferred_tags": (
            "authentication",
            "secrecy",
            "agreement",
            "injective",
            "timepoint",
        ),
        "preferred_categories": ("property_templates", "restrictions_sources"),
    },
    "O_proof": {
        "preferred_kinds": ("manual", "lemma", "rule", "theory", "example"),
        "preferred_tags": ("syntax", "grammar", "proof", "guardedness"),
        "preferred_categories": ("syntax_grammar", "property_templates", "rule_templates"),
    },
    "Tamarin_check": {
        "preferred_kinds": ("manual", "example", "lemma", "rule"),
        "preferred_tags": ("syntax", "grammar", "error", "guardedness"),
        "preferred_categories": (
            "syntax_grammar",
            "equational_theories",
            "restrictions_sources",
        ),
    },
}

CATEGORY_TAGS: dict[str, tuple[str, ...]] = {
    "syntax_grammar": ("syntax", "grammar", "guardedness", "error"),
    "rule_templates": ("rule", "in_out", "state", "action_fact", "messages"),
    "trace_witness_templates": (
        "exists_trace",
        "reachability",
        "executable",
        "honest_trace",
    ),
    "property_templates": (
        "authentication",
        "secrecy",
        "agreement",
        "timepoint",
        "injective",
    ),
    "equational_theories": ("builtins", "equational_theory"),
    "restrictions_sources": ("restriction", "injective", "proof"),
    "protocol_case_studies": ("protocol", "roles", "messages", "goals"),
    "llm_generation_methodology": (
        "llm",
        "knowledge_injection",
        "protocol_modeling",
    ),
    "formal_reasoning_bulk": ("formal_reasoning", "theorem_proving"),
}

ALLOWED_BENCHMARK_NAMES = {
    "reference.spthy",
    "hidden_reachability.spthy.inc",
    "hidden_properties.spthy.inc",
    "spec.md",
    "protocol_plan.yaml",
    "action_interface.yaml",
    "semantic_contract.yaml",
}

TEXT_SUFFIXES = {
    ".html",
    ".htm",
    ".json",
    ".md",
    ".oracle",
    ".spthy",
    ".inc",
    ".txt",
    ".url",
    ".yaml",
    ".yml",
}
MAX_TEXT_BYTES = 1_000_000


def _sha256_text(value: str) -> str:
    return hashlib.sha256(value.encode("utf-8")).hexdigest()


def _canonical_hash(value: Any) -> str:
    return _sha256_text(
        json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":"))
    )


def _tokens(text: str) -> list[str]:
    lowered = text.lower()
    words = re.findall(r"[a-z0-9_~#@-]+", lowered)
    cjk_runs = re.findall(r"[\u3400-\u9fff]+", lowered)
    cjk = []
    for run in cjk_runs:
        cjk.extend(run if len(run) == 1 else (run[i : i + 2] for i in range(len(run) - 1)))
    return words + cjk


def _strip_html(source: str) -> str:
    text = re.sub(r"(?is)<(script|style).*?</\1>", " ", source)
    text = re.sub(r"(?is)<br\s*/?>", "\n", text)
    text = re.sub(r"(?is)</(p|div|li|h[1-6]|pre|tr)>", "\n", text)
    text = re.sub(r"(?is)<[^>]+>", " ", text)
    text = unescape(text)
    return re.sub(r"[ \t\r\f\v]+", " ", text).strip()


def _source_kind(path: str) -> str:
    lower = path.lower()
    if lower.endswith((".html", ".htm")):
        return "manual"
    if lower.endswith(".url"):
        return "paper"
    if lower.endswith((".yaml", ".yml", ".json")):
        return "contract"
    if lower.endswith(".md"):
        return "spec" if "/benchmarks/sylph_tr_legacy/cases/" in f"/{lower}" else "manual"
    if lower.endswith(".oracle"):
        return "example"
    return "document"


def _infer_tags(path: str, kind: str, title: str, text: str) -> tuple[str, ...]:
    metadata = f"{path}\n{kind}\n{title}".lower()
    body = text.lower()
    checks = {
        "action_fact": r"--\s*\[|action fact|action facts",
        "agreement": r"\bagreement\b|commit|running|authentication",
        "authentication": r"authenticat|commit|running|agreement",
        "builtins": r"\bbuiltins?\b|diffie-hellman|signing|hashing|symmetric-encryption",
        "coverage": r"coverage|complete|honest_trace_actions",
        "equational_theory": r"equational|equations|destructor|constructor",
        "error": r"error|wellformed|well-formed|guardedness|diagnostic",
        "executable": r"executable|executability",
        "exists_trace": r"exists-trace",
        "goals": r"security_goals|goal|property",
        "grammar": r"grammar|syntax description|bnf",
        "guardedness": r"guardedness|guarded",
        "formal_reasoning": r"formal reasoning|formal mathematics|mathematical proof",
        "honest_trace": r"honest|complete trace|exists-trace",
        "in_out": r"\bin\s*\(|\bout\s*\(|\bin\b|\bout\b",
        "injective": r"injective|unique|uniqueness|source",
        "knowledge_injection": r"knowledge injection|retrieval|rag|in-context",
        "llm": r"\bllm\b|large language model|language model",
        "messages": r"message|messages|send|receive",
        "proof": r"proof|lemma|verified|falsified",
        "protocol": r"protocol|protocols",
        "protocol_modeling": r"protocol modeling|formal modeling|model generation",
        "reachability": r"reachability|exists-trace|trace exists",
        "restriction": r"restriction|predicate",
        "roles": r"alice|bob|role|roles|initiator|responder",
        "rule": r"\brule\b|multiset rewriting",
        "secrecy": r"secret|secrecy|confidential",
        "state": r"\bst_|\bstate\b|persistent|linear fact",
        "syntax": r"\btheory\b|\bbegin\b|\bend\b|\blemma\b|\brule\b|syntax",
        "theorem_proving": r"theorem proving|proof assistant|lean|coq|isabelle",
        "timepoint": r"@\s*#?[a-z]|\btimepoint\b|#i|#j",
    }
    return tuple(
        sorted(
            tag
            for tag, pattern in checks.items()
            if re.search(pattern, metadata) or re.search(pattern, body)
        )
    )


def _infer_categories(tags: Sequence[str]) -> tuple[str, ...]:
    tag_set = set(tags)
    return tuple(
        sorted(
            category
            for category, category_tags in CATEGORY_TAGS.items()
            if tag_set.intersection(category_tags)
        )
    )


@dataclass(frozen=True)
class RagChunk:
    chunk_id: str
    source_path: str
    source_sha256: str
    kind: str
    title: str
    text: str
    token_frequencies: Mapping[str, int]
    source_tier: str = "benchmark_reference"
    source_family: str = "benchmark"
    source_url: str | None = None
    tags: tuple[str, ...] = ()
    categories: tuple[str, ...] = ()

    def public_dict(
        self,
        *,
        score: float,
        matched_terms: Sequence[str],
        obligation_id: str,
        routing_evidence: Mapping[str, Any] | None = None,
    ) -> dict[str, Any]:
        return {
            "chunk_id": self.chunk_id,
            "source_path": self.source_path,
            "source_sha256": self.source_sha256,
            "source_tier": self.source_tier,
            "source_family": self.source_family,
            "source_url": self.source_url,
            "kind": self.kind,
            "title": self.title,
            "tags": list(self.tags),
            "categories": list(self.categories),
            "routing_evidence": dict(routing_evidence or {}),
            "score": round(score, 6),
            "matched_terms": list(matched_terms),
            "obligation_id": obligation_id,
            "text": self.text[:3_000],
        }


def _spthy_chunks(path: str, source: str) -> Iterable[tuple[str, str, str]]:
    boundary = re.compile(r"(?im)^\s*(rule|lemma)\s+([A-Za-z][A-Za-z0-9_]*)\s*:")
    matches = list(boundary.finditer(source))
    if matches:
        prefix = source[: matches[0].start()].strip()
        if prefix:
            yield "theory", Path(path).stem, prefix
    for index, match in enumerate(matches):
        end = matches[index + 1].start() if index + 1 < len(matches) else len(source)
        text = source[match.start() : end].strip()
        text = re.sub(r"(?im)^\s*end\s*$", "", text).strip()
        if text:
            yield match.group(1).lower(), match.group(2), text
    if not matches and source.strip():
        kind = "lemma" if re.search(r"(?im)^\s*lemma\s+", source) else "example"
        yield kind, Path(path).stem, source.strip()


def _section_chunks(path: str, source: str, *, kind: str) -> Iterable[tuple[str, str, str]]:
    text = _strip_html(source) if path.lower().endswith((".html", ".htm")) else source.strip()
    if not text:
        return
    if len(text) <= 8_000:
        yield kind, Path(path).stem, text
        return
    parts = re.split(r"(?m)^(#{1,3}\s+.+|[0-9]{3}_[^\n]+)$", text)
    if len(parts) <= 1:
        for offset in range(0, len(text), 6_000):
            yield kind, f"{Path(path).stem}:{offset // 6_000 + 1}", text[offset : offset + 8_000]
        return
    prefix = parts[0].strip()
    if prefix:
        yield kind, Path(path).stem, prefix[:8_000]
    for index in range(1, len(parts), 2):
        title = parts[index].strip("# \n")[:120] or Path(path).stem
        body = (parts[index + 1] if index + 1 < len(parts) else "").strip()
        if body:
            yield kind, title, body[:8_000]


def _document_chunks(path: str, source: str, *, default_kind: str | None = None) -> Iterable[tuple[str, str, str]]:
    if path.endswith((".spthy", ".spthy.inc")):
        yield from _spthy_chunks(path, source)
        return
    kind = default_kind or _source_kind(path)
    yield from _section_chunks(path, source, kind=kind)


def _read_text_file(path: Path) -> str | None:
    try:
        if path.stat().st_size > MAX_TEXT_BYTES:
            return None
        return path.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return None


def _paper_text_from_manifest(entry: Mapping[str, Any]) -> str:
    fields = [
        entry.get("title"),
        entry.get("authors"),
        entry.get("year"),
        entry.get("venue"),
        entry.get("url"),
        entry.get("abstract"),
        entry.get("why_useful"),
        " ".join(entry.get("tags", [])) if isinstance(entry.get("tags"), list) else "",
    ]
    return "\n".join(str(item) for item in fields if item)


def _manifest_entries(kb_root: Path) -> Iterable[Mapping[str, Any]]:
    paths = [kb_root / "manifest.json", kb_root / "bulk_manifest.json"]
    manifest_dir = kb_root / "manifests"
    if manifest_dir.is_dir():
        paths.extend(sorted(manifest_dir.glob("*.json")))
    for manifest in paths:
        if not manifest.is_file():
            continue
        try:
            data = json.loads(manifest.read_text(encoding="utf-8"))
        except (json.JSONDecodeError, OSError):
            continue
        entries = data.get("sources")
        if isinstance(entries, list):
            for entry in entries:
                if isinstance(entry, Mapping):
                    yield entry


class ObligationAwareRetriever:
    """Deterministic BM25-style retriever with structural obligation routing."""

    def __init__(
        self,
        chunks: Sequence[RagChunk],
        *,
        metadata: Mapping[str, Any] | None = None,
    ) -> None:
        deduplicated_chunks = {chunk.chunk_id: chunk for chunk in chunks}
        self.chunks = tuple(deduplicated_chunks.values())
        self.metadata = dict(metadata or {})
        document_frequency: Counter[str] = Counter()
        for chunk in self.chunks:
            document_frequency.update(chunk.token_frequencies)
        self.document_frequency = document_frequency
        self.average_length = (
            sum(sum(chunk.token_frequencies.values()) for chunk in self.chunks)
            / len(self.chunks)
            if self.chunks
            else 1.0
        )
        self.corpus_hash = _canonical_hash(
            [
                {
                    "chunk_id": chunk.chunk_id,
                    "source_sha256": chunk.source_sha256,
                    "kind": chunk.kind,
                    "source_tier": chunk.source_tier,
                    "tags": chunk.tags,
                    "categories": chunk.categories,
                }
                for chunk in self.chunks
            ]
        )

    @classmethod
    def from_repository(cls, repository_root: Path, *, capability: str = "generation", data_root: Path | None = None) -> "ObligationAwareRetriever":
        if capability not in {"generation", "interpretation", "completion"}:
            raise ValueError("unsupported obligation retrieval capability")
        root = repository_root.resolve()
        chunks: list[RagChunk] = []
        manifest_declared_bytes = 0

        def add_source(
            path: Path,
            *,
            source_tier: str,
            source_family: str,
            source_url: str | None = None,
            default_kind: str | None = None,
            forced_text: str | None = None,
            extra_tags: Sequence[str] = (),
        ) -> None:
            resolved = path.resolve()
            if root not in (resolved, *resolved.parents):
                return
            relative = resolved.relative_to(root).as_posix()
            # An acquisition checkout cannot grant book content capabilities.
            # Only the release-bound governed projection below is admitted.
            if relative.startswith("third_party/tamarin-book/"):
                return
            source = forced_text if forced_text is not None else _read_text_file(resolved)
            if not source:
                return
            source_sha256 = _sha256_text(source)
            for ordinal, (kind, title, text) in enumerate(
                _document_chunks(relative, source, default_kind=default_kind)
            ):
                tags = tuple(
                    sorted(
                        {
                            *_infer_tags(relative, kind, title, text),
                            *(tag for tag in extra_tags if isinstance(tag, str)),
                        }
                    )
                )
                chunk_id = _sha256_text(
                    f"{relative}\0{source_tier}\0{kind}\0{title}\0{ordinal}\0{text}"
                )[:24]
                token_text = (
                    f"{relative} {source_tier} {source_family} {kind} {title} "
                    f"{' '.join(tags)} {text}"
                )
                chunks.append(
                    RagChunk(
                        chunk_id=chunk_id,
                        source_path=relative,
                        source_sha256=source_sha256,
                        kind=kind,
                        title=title,
                        text=text,
                        token_frequencies=Counter(_tokens(token_text)),
                        source_tier=source_tier,
                        source_family=source_family,
                        source_url=source_url,
                        tags=tags,
                        categories=_infer_categories(tags),
                    )
                )

        cases = (root / "benchmark" / "cases").resolve()
        if cases.is_dir() and cases.parent == root / "benchmark":
            for path in sorted(cases.rglob("*")):
                if path.is_file() and path.name in ALLOWED_BENCHMARK_NAMES:
                    add_source(
                        path,
                        source_tier="benchmark_reference",
                        source_family="benchmark",
                    )

        book = root / "third_party" / "tamarin-book"
        distributed_book_count = 0
        # The released projection remains authoritative even if an acquisition
        # checkout is present or modified. It does not configure canonical RAG.
        data = (data_root or root).resolve()
        source = data / "knowledge_base/active/chunks.jsonl"
        release = data / "knowledge_base/distribution-manifest.json"
        governance_root = data / "knowledge_base/governance"
        if source.is_file() and release.is_file() and (governance_root / "manifest.json").is_file():
            from .governance import KnowledgeGovernanceIndex, sha256_file
            manifest = json.loads(release.read_text(encoding="utf-8"))
            expected = next((row["sha256"] for row in manifest["git_lfs"]["artifacts"]
                             if row["path"] == "knowledge_base/active/chunks.jsonl"), None)
            if not expected or sha256_file(source) != expected:
                raise ValueError("distributed obligation corpus hash does not match release")
            governance = KnowledgeGovernanceIndex(governance_root)
            with source.open(encoding="utf-8") as stream:
                for line in stream:
                    item = json.loads(line)
                    relative = str(item.get("source_path", ""))
                    if (item.get("source_family") != "tamarin_book" or capability not in item.get("capabilities", [])
                            or "buggy_" in relative or not relative.startswith("third_party/tamarin-book/")):
                        continue
                    document = governance.document_for_hit(item)
                    if (document is None or capability not in document.get("allowed_capabilities", [])
                            or document.get("content_sha256") != item.get("source_sha256")):
                        continue
                    kind, title, text = item["kind"], item["title"], item["text"]
                    tags = tuple(sorted({*item.get("tags", []), *_infer_tags(relative, kind, title, text)}))
                    token_text = f"{relative} teaching_example tamarin_book {kind} {title} {' '.join(tags)} {text}"
                    chunks.append(RagChunk(chunk_id=item["chunk_id"], source_path=relative,
                        source_sha256=item["source_sha256"], kind=kind, title=title, text=text,
                        token_frequencies=Counter(_tokens(token_text)), source_tier="teaching_example",
                        source_family="tamarin_book", source_url=document.get("source_url"),
                        tags=tags, categories=_infer_categories(tags)))
                    distributed_book_count += 1

        kb = root / "knowledge_base"
        official = kb / "sources" / "tamarin-prover-official"
        if official.is_dir():
            for path in sorted(official.rglob("*")):
                suffix = path.suffix.lower()
                if path.is_file() and (suffix in TEXT_SUFFIXES or path.name.endswith(".spthy.inc")):
                    add_source(
                        path,
                        source_tier="official_example",
                        source_family="tamarin_prover_github",
                    )
        manual = kb / "sources" / "tamarin-manual" / "html"
        if manual.is_dir():
            for path in sorted(manual.glob("*.html")):
                page = path.name
                add_source(
                    path,
                    source_tier="official_manual",
                    source_family="tamarin_manual",
                    source_url=f"https://tamarin-prover.com/manual/master/book/{page}",
                    default_kind="manual",
                )

        for entry in _manifest_entries(kb):
            raw_bytes = entry.get("bytes")
            if isinstance(raw_bytes, int) and raw_bytes > 0:
                manifest_declared_bytes += raw_bytes
            if entry.get("index_policy") == "cold_archive":
                continue
            if entry.get("type") == "paper":
                pseudo = kb / "manifest.json"
                add_source(
                    pseudo,
                    source_tier=str(entry.get("tier") or "research_paper"),
                    source_family=str(entry.get("family") or "research"),
                    source_url=str(entry.get("url") or "") or None,
                    default_kind="paper",
                    forced_text=_paper_text_from_manifest(entry),
                    extra_tags=[
                        item for item in entry.get("tags", []) if isinstance(item, str)
                    ],
                )
            elif isinstance(entry.get("local_path"), str):
                local = (root / str(entry["local_path"])).resolve()
                add_source(
                    local,
                    source_tier=str(entry.get("tier") or "knowledge_base"),
                    source_family=str(entry.get("family") or "knowledge_base"),
                    source_url=str(entry.get("url") or "") or None,
                    extra_tags=[
                        item for item in entry.get("tags", []) if isinstance(item, str)
                    ],
                )
        def directory_size(path: Path) -> int:
            if not path.is_dir():
                return 0
            total = 0
            for item in path.rglob("*"):
                try:
                    if item.is_file():
                        total += item.stat().st_size
                except OSError:
                    continue
            return total

        return cls(
            chunks,
            metadata={
                "source_contract": "local_sources_and_release_bound_book_projection_v1",
                "requested_capability": capability,
                "distributed_book_chunks": distributed_book_count,
                "missing_raw_source_roots": [relative for relative in ("third_party/tamarin-book", "knowledge_base/sources/tamarin-prover-official")
                                             if not (root / relative).is_dir()],
                "knowledge_base_disk_bytes": directory_size(kb),
                "cold_archive_disk_bytes": directory_size(kb / "cold_archive"),
                "manifest_declared_bytes": manifest_declared_bytes,
            },
        )

    def stats(self) -> dict[str, Any]:
        kinds = Counter(chunk.kind for chunk in self.chunks)
        sources = {chunk.source_path for chunk in self.chunks}
        tiers = Counter(chunk.source_tier for chunk in self.chunks)
        families = Counter(chunk.source_family for chunk in self.chunks)
        tags = Counter(tag for chunk in self.chunks for tag in chunk.tags)
        categories = Counter(
            category for chunk in self.chunks for category in chunk.categories
        )
        return {
            "schema_version": "2.0",
            "retriever": "obligation-aware-bm25",
            "corpus_hash": self.corpus_hash,
            "source_contract": self.metadata.get("source_contract", "explicit_chunks"),
            "requested_capability": self.metadata.get("requested_capability", "generation"),
            "distributed_book_chunks": self.metadata.get("distributed_book_chunks", 0),
            "missing_raw_source_roots": self.metadata.get("missing_raw_source_roots", []),
            "chunk_count": len(self.chunks),
            "source_count": len(sources),
            "kinds": dict(sorted(kinds.items())),
            "source_tiers": dict(sorted(tiers.items())),
            "source_families": dict(sorted(families.items())),
            "categories": dict(sorted(categories.items())),
            "top_tags": dict(tags.most_common(24)),
            "storage": {
                key: self.metadata.get(key, 0)
                for key in (
                    "knowledge_base_disk_bytes",
                    "cold_archive_disk_bytes",
                    "manifest_declared_bytes",
                )
            },
            "excluded_patterns": ["buggy_*.spthy", "variants.yaml"],
            "direct_retrieve_endpoint": "/api/rag/retrieve",
        }

    def _score(self, chunk: RagChunk, query_tokens: Sequence[str]) -> float:
        if not query_tokens or not chunk.token_frequencies:
            return 0.0
        frequencies = chunk.token_frequencies
        length_ratio = sum(frequencies.values()) / max(self.average_length, 1.0)
        score = 0.0
        total = len(self.chunks)
        for token in set(query_tokens):
            frequency = frequencies[token]
            if not frequency:
                continue
            inverse_frequency = math.log(
                1.0 + (total - self.document_frequency[token] + 0.5)
                / (self.document_frequency[token] + 0.5)
            )
            score += inverse_frequency * (
                frequency * 2.2 / (frequency + 1.2 * (0.25 + 0.75 * length_ratio))
            )
        return score

    def _routing_bonus(self, chunk: RagChunk, obligation_id: str) -> float:
        profile = OBLIGATION_PROFILES.get(obligation_id, {})
        preferred_kinds = set(profile.get("preferred_kinds", ()))
        preferred_tags = set(profile.get("preferred_tags", ()))
        preferred_categories = set(profile.get("preferred_categories", ()))
        tags = set(chunk.tags)
        categories = set(chunk.categories)
        bonus = 0.0
        if chunk.kind in preferred_kinds:
            bonus += 3.0
        bonus += 1.4 * len(tags & preferred_tags)
        bonus += 6.0 * len(categories & preferred_categories)
        if chunk.source_tier == "official_manual" and obligation_id in {
            "O_proof",
            "Tamarin_check",
            "O_pres_snd",
        }:
            bonus += 3.5
        if chunk.source_tier in {"official_example", "teaching_example"} and obligation_id in {
            "O_sim",
            "O_cov",
            "O_live_theta",
            "O_pres_snd",
        }:
            bonus += 2.5
        if chunk.source_tier == "research_paper" and obligation_id in {
            "O_sim",
            "O_pres_snd",
        }:
            bonus += 0.8
        if obligation_id == "O_live_theta" and "exists_trace" in tags:
            bonus += 24.0 if chunk.kind == "lemma" else 4.0
        if obligation_id == "O_live_theta" and chunk.kind == "manual":
            bonus -= 6.0
        if obligation_id == "O_sim" and chunk.kind == "rule":
            bonus += 16.0
        if obligation_id == "O_sim" and chunk.kind == "manual":
            bonus -= 6.0
        if obligation_id == "O_cov" and chunk.kind in {"rule", "lemma"}:
            bonus += 10.0
        if obligation_id == "O_pres_snd" and chunk.kind == "lemma" and (
            tags & {"authentication", "secrecy", "agreement"}
        ):
            bonus += 18.0
        if obligation_id == "Tamarin_check" and tags & {"syntax", "grammar", "guardedness"}:
            bonus += 8.0
        return bonus

    def _routing_evidence(
        self,
        chunk: RagChunk,
        obligation_id: str,
        matched_terms: Sequence[str],
    ) -> dict[str, Any]:
        profile = OBLIGATION_PROFILES.get(obligation_id, {})
        preferred_kinds = set(profile.get("preferred_kinds", ()))
        preferred_tags = set(profile.get("preferred_tags", ()))
        preferred_categories = set(profile.get("preferred_categories", ()))
        category_matches = sorted(set(chunk.categories) & preferred_categories)
        tag_matches = sorted(set(chunk.tags) & preferred_tags)
        reasons = []
        if chunk.kind in preferred_kinds:
            reasons.append(f"kind:{chunk.kind}")
        reasons.extend(f"category:{item}" for item in category_matches)
        reasons.extend(f"tag:{item}" for item in tag_matches[:6])
        if chunk.source_tier.startswith("official"):
            reasons.append(f"tier:{chunk.source_tier}")
        return {
            "preferred_categories": sorted(preferred_categories),
            "category_matches": category_matches,
            "tag_matches": tag_matches,
            "term_matches": list(matched_terms),
            "reasons": reasons,
        }

    def retrieve(
        self,
        *,
        query: str,
        obligation_ids: Sequence[str],
        categories: Sequence[str] | None = None,
        top_k_per_obligation: int = 2,
        max_total_hits: int = 8,
    ) -> dict[str, Any]:
        top_k = max(1, min(int(top_k_per_obligation), 8))
        max_hits = max(1, min(int(max_total_hits), 30))
        category_filter = set(categories or ())
        routed: list[dict[str, Any]] = []
        deduplicated: dict[str, dict[str, Any]] = {}
        for obligation_id in dict.fromkeys(obligation_ids):
            obligation_terms = OBLIGATION_TERMS.get(obligation_id, ())
            routed_query = " ".join((query, obligation_id, *obligation_terms))
            query_tokens = _tokens(routed_query)
            scored = []
            for chunk in self.chunks:
                if category_filter and not category_filter.intersection(chunk.categories):
                    continue
                score = self._score(chunk, query_tokens) + self._routing_bonus(
                    chunk,
                    obligation_id,
                )
                if score > 0:
                    matched = sorted(set(query_tokens) & set(chunk.token_frequencies))[:16]
                    scored.append((score, chunk, matched))
            scored.sort(
                key=lambda item: (
                    -item[0],
                    item[1].source_tier,
                    item[1].kind,
                    item[1].chunk_id,
                )
            )
            hits = [
                chunk.public_dict(
                    score=score,
                    matched_terms=matched,
                    obligation_id=obligation_id,
                    routing_evidence=self._routing_evidence(
                        chunk,
                        obligation_id,
                        matched,
                    ),
                )
                for score, chunk, matched in scored[:top_k]
            ]
            routed.append(
                {
                    "obligation_id": obligation_id,
                    "routing_profile": OBLIGATION_PROFILES.get(obligation_id, {}),
                    "query": routed_query,
                    "hits": hits,
                }
            )
            for hit in hits:
                existing = deduplicated.get(hit["chunk_id"])
                if existing is None or hit["score"] > existing["score"]:
                    deduplicated[hit["chunk_id"]] = hit
        hits = sorted(
            deduplicated.values(),
            key=lambda item: (-item["score"], item["source_tier"], item["chunk_id"]),
        )[:max_hits]
        return {
            "schema_version": "2.0",
            "retriever": "obligation-aware-bm25",
            "corpus_hash": self.corpus_hash,
            "query_sha256": _sha256_text(query),
            "obligation_ids": list(dict.fromkeys(obligation_ids)),
            "category_filter": sorted(category_filter),
            "routed": routed,
            "hits": hits,
        }


def retrieval_query_from_workflow(payload: Mapping[str, Any]) -> tuple[str, list[str]]:
    input_packet = payload.get("input_packet")
    packet = input_packet if isinstance(input_packet, Mapping) else {}
    parts = [
        str(packet.get("natural_language", "")),
        str(packet.get("threat_model", "")),
        " ".join(
            item
            for item in packet.get("security_goals", [])
            if isinstance(item, str)
        )
        if isinstance(packet.get("security_goals"), list)
        else "",
        str(packet.get("modeling_notes", "")),
    ]
    feedback = payload.get("feedback")
    failed_obligations: list[str] = []
    if isinstance(feedback, list):
        for item in feedback:
            if not isinstance(item, Mapping):
                continue
            obligation_id = item.get("obligation_id")
            if isinstance(obligation_id, str):
                failed_obligations.append(obligation_id)
            parts.append(json.dumps(item.get("facts", {}), ensure_ascii=False))
    proof_state = payload.get("proof_state")
    if isinstance(proof_state, Mapping):
        # State-conditioned retrieval is deliberately compact: phase, exact
        # machine failure codes, and open obligations are more discriminative
        # than replaying an ever-growing natural-language conversation.
        parts.extend(
            [
                f"vost_phase {proof_state.get('phase', '')}",
                " ".join(
                    str(item)
                    for item in proof_state.get("failure_codes", [])
                    if isinstance(item, str)
                ),
                " ".join(
                    str(item)
                    for item in proof_state.get("open_obligations", [])
                    if isinstance(item, str)
                ),
            ]
        )
        for item in proof_state.get("open_obligations", []):
            if isinstance(item, str):
                failed_obligations.append(item)
    if not failed_obligations:
        required = payload.get("required_obligations")
        if isinstance(required, list):
            failed_obligations = [
                item["id"]
                for item in required
                if isinstance(item, Mapping) and isinstance(item.get("id"), str)
            ]
    generation_relevant = {
        "O_anchor",
        "O_sim",
        "O_cov",
        "O_live_theta",
        "O_pres_snd",
        "O_proof",
        "Tamarin_check",
    }
    obligation_ids = [
        item for item in dict.fromkeys(failed_obligations) if item in generation_relevant
    ]
    return "\n".join(part for part in parts if part), obligation_ids or ["O_proof"]


__all__ = [
    "ObligationAwareRetriever",
    "RagChunk",
    "retrieval_query_from_workflow",
]

"""Persistent, paper-aligned retrieval index for Tamarin model generation.

The index follows CrypFormBench's useful data axes: capability, property family,
attacker model, verifier language, and verifier outcome.  Tamarin files are
chunked on language structure rather than arbitrary character windows.
"""

from __future__ import annotations

from collections import Counter, defaultdict
from dataclasses import asdict, dataclass
from datetime import datetime, timezone
import hashlib
import json
from pathlib import Path
import re
import sqlite3
from typing import Any, Iterable, Iterator, Mapping, Sequence


SCHEMA_VERSION = "1.0"
DEFAULT_MAX_FILE_BYTES = 1_048_576
DEFAULT_MAX_CHARS = 12_000
DEFAULT_SHOTS = 3

PROPERTY_FAMILIES: dict[str, dict[str, Any]] = {
    "A": {
        "name": "symbolic_security_goals",
        "description": "Secrecy, authentication, agreement, integrity, and liveness.",
        "labels": [
            "secrecy", "authentication", "integrity", "niagree", "nisynch",
            "injective agreement", "weakagree", "weak authentication", "alive",
            "aliveness", "recent aliveness", "liveness", "acknowledgment", "commit",
        ],
    },
    "B": {
        "name": "freshness_binding_key_lifecycle",
        "description": "Freshness, binding, sessions, key setup, reveal, and compromise handling.",
        "labels": [
            "freshness", "uniqueness", "injectivity", "session key setup",
            "session key establishment", "key leakage", "key update", "key reveal",
            "compromised attester", "exclusive",
        ],
    },
    "C": {
        "name": "forward_secrecy_compromise_resilience",
        "description": "Forward secrecy and security under compromise over time.",
        "labels": [
            "perfect forward secrecy", "weak perfect forward secrecy",
            "forward secrecy", "resistance to corruption", "kci", "akc", "eck", "ck",
        ],
    },
    "D": {
        "name": "reachability_executability_sanity",
        "description": "Executable traces, reachability, restrictions, and model sanity.",
        "labels": [
            "reachable", "reachability", "executable", "exists trace", "honesttrace",
            "honest trace", "restriction", "sanity check", "single instance",
        ],
    },
    "E": {
        "name": "privacy_anonymity_accountability",
        "description": "Privacy, anonymity, unlinkability, deniability, and repudiation.",
        "labels": [
            "privacy", "anonymity", "unlinkability", "untraceability", "deniability",
            "revocability", "non repudiation", "accountability", "observational equivalence",
        ],
    },
    "F": {
        "name": "computational_security_notions",
        "description": "Game-based notions and primitive-level properties.",
        "labels": [
            "ind cpa", "ind cca", "indistinguishability", "int ctxt", "one way",
            "collision resistance", "unforgeability", "suf cma", "zero knowledge",
            "non malleability", "pseudorandomness",
        ],
    },
    "G": {
        "name": "proof_game_meta_properties",
        "description": "Correctness, soundness, completeness, equivalence, and proof machinery.",
        "labels": [
            "correctness", "equivalence", "soundness", "completeness", "losslessness",
            "sufficiency", "consistency", "robustness", "well foundedness",
        ],
    },
    "H": {
        "name": "algebra_rewriting_logic",
        "description": "Equations, rewriting, algebraic structure, and unification.",
        "labels": [
            "commutative", "associative", "distributive", "algebraic", "unification",
            "confluence", "termination", "idempotent", "closure",
        ],
    },
    "I": {
        "name": "engineering_reliability",
        "description": "Efficiency, availability, reliability, and other engineering qualities.",
        "labels": [
            "efficiency", "availability", "fault tolerance", "no deadlocks",
            "no exceptions", "compliance", "usability", "functional",
        ],
    },
    "J": {
        "name": "tool_workflow_markers",
        "description": "Helper lemmas, source lemmas, tactics, and proof-search plumbing.",
        "labels": [
            "source lemma", "helper", "typing", "type assertion", "oracle", "tactic",
            "heuristic", "loop success", "public part public",
        ],
    },
    "K": {
        "name": "specification_query_patterns",
        "description": "Tool-level query shapes and event correspondence patterns.",
        "labels": [
            "event correspondence", "correspondence", "bidirectional check",
            "secure event notification", "all traces", "exists trace",
        ],
    },
}

CAPABILITIES = ("generation", "completion", "correction", "transformation", "interpretation")

ATTACKER_TERMS: dict[str, tuple[str, ...]] = {
    "dolev_yao": ("dolev-yao", "dolev yao", "network adversary", "in(", "out("),
    "ck": ("ck adversary", "canetti-krawczyk", " ck "),
    "eck": ("eck", "extended canetti"),
    "kci": ("kci", "key compromise impersonation"),
    "key_reveal": ("reveal", "compromise", "corrupt", "ltk reveal", "ephk reveal"),
    "passive": ("passive adversary", "passive attacker"),
    "active": ("active adversary", "active attacker", "man-in-the-middle", "mitm"),
}

CRYPTO_TERMS: dict[str, tuple[str, ...]] = {
    "hashing": ("hashing", " h("),
    "symmetric_encryption": ("symmetric-encryption", "senc(", "sdec("),
    "asymmetric_encryption": ("asymmetric-encryption", "aenc(", "adec("),
    "signatures": ("signing", "sign(", "verify(", "checksign("),
    "diffie_hellman": ("diffie-hellman", "diffie hellman", "^"),
    "xor": ("builtins: xor", " xor(", "exclusive or"),
    "bilinear_pairing": ("bilinear-pairing", "bilinear pairing", "pmult("),
    "natural_numbers": ("natural-numbers", "natural numbers"),
    "multiset": ("multiset",),
}

TOP_LEVEL = re.compile(
    r"(?im)^(?P<indent>[ \t]*)(?P<kind>"
    r"theory|builtins|functions|equations|macros|options|heuristic|tactic|rule|diffRule|"
    r"lemma|restriction|predicate|test|accountability\s+lemma|process|#include|#define"
    r")(?P<rest>\b|\s*:|\s+).*$"
)

TOKEN_RE = re.compile(r"[A-Za-z][A-Za-z0-9_.-]{1,}|[~$#]?[A-Za-z][A-Za-z0-9_]*")


@dataclass(frozen=True)
class SourceSpec:
    path: Path
    source_tier: str
    source_family: str
    source_url: str
    license_id: str
    quality: str


@dataclass
class Chunk:
    chunk_id: str
    source_path: str
    source_url: str
    source_tier: str
    source_family: str
    license_id: str
    source_sha256: str
    normalized_sha256: str
    title: str
    kind: str
    language: str
    text: str
    capabilities: list[str]
    property_families: list[str]
    property_labels: list[str]
    attacker_models: list[str]
    crypto_primitives: list[str]
    protocol_family: str
    quality: str
    verdict: str
    tags: list[str]
    aliases: list[str]


def _sha(value: str | bytes) -> str:
    data = value if isinstance(value, bytes) else value.encode("utf-8", errors="replace")
    return hashlib.sha256(data).hexdigest()


def _read_text(path: Path) -> str:
    return path.read_text(encoding="utf-8", errors="replace").replace("\r\n", "\n")


def _normalize(value: str) -> str:
    lines = [re.sub(r"[ \t]+", " ", line).strip() for line in value.replace("\r", "").splitlines()]
    return "\n".join(line for line in lines if line).strip()


def _slug(value: str) -> str:
    value = re.sub(r"(?i)\.(spthy|inc|json|md|txt)$", "", value)
    value = re.sub(r"(?i)(_analy[sz]ed|-analy[sz]ed|\.partial|\.fixed)$", "", value)
    return re.sub(r"[^a-z0-9]+", "_", value.lower()).strip("_") or "unknown"


def _tokens(value: str) -> list[str]:
    return [item.lower().replace("_", " ") for item in TOKEN_RE.findall(value)]


def _infer_property_families(text: str) -> tuple[list[str], list[str]]:
    haystack = " " + re.sub(r"[_-]+", " ", text.lower()) + " "
    families: list[str] = []
    labels: list[str] = []
    for family, details in PROPERTY_FAMILIES.items():
        matched = [
            label
            for label in details["labels"]
            if re.search(r"(?<![a-z0-9])" + re.escape(label) + r"(?![a-z0-9])", haystack)
        ]
        if matched:
            families.append(family)
            labels.extend(matched)
    return families, sorted(set(labels))


def _infer_named_terms(text: str, mapping: Mapping[str, Sequence[str]]) -> list[str]:
    lowered = text.lower()
    return sorted(name for name, terms in mapping.items() if any(term in lowered for term in terms))


def _infer_verdict(text: str) -> str:
    lowered = text.lower()
    if "timeout" in lowered:
        return "timeout"
    if "parse error" in lowered or "type error" in lowered or "compilation error" in lowered:
        return "error"
    if "falsified" in lowered or "found trace" in lowered or "unsafe" in lowered:
        return "unsafe"
    if "verified" in lowered or "analyzed:" in lowered or "safe" in lowered:
        return "safe"
    return "unknown"


def _chunk_windows(text: str, max_chars: int = DEFAULT_MAX_CHARS, overlap: int = 600) -> Iterator[str]:
    text = text.strip()
    if not text:
        return
    if len(text) <= max_chars:
        yield text
        return
    start = 0
    while start < len(text):
        end = min(len(text), start + max_chars)
        if end < len(text):
            split = text.rfind("\n", start + max_chars // 2, end)
            if split > start:
                end = split
        yield text[start:end].strip()
        if end >= len(text):
            break
        start = max(start + 1, end - overlap)


def _section_kind(raw: str) -> str:
    value = re.sub(r"\s+", "_", raw.lower())
    return {
        "diffrule": "rule",
        "accountability_lemma": "lemma",
        "theory": "header",
        "builtins": "signature",
        "functions": "signature",
        "equations": "equational_theory",
        "macros": "macro",
        "#include": "include",
        "#define": "preprocessor",
    }.get(value, value)


def chunk_spthy(text: str) -> list[tuple[str, str, str]]:
    """Return (kind, title, text) chunks with complete Tamarin blocks."""
    matches = [match for match in TOP_LEVEL.finditer(text) if not match.group("indent")]
    if not matches:
        return [("complete_model", "complete model", item) for item in _chunk_windows(text)]
    chunks: list[tuple[str, str, str]] = []
    for index, match in enumerate(matches):
        start = match.start()
        end = matches[index + 1].start() if index + 1 < len(matches) else len(text)
        block = text[start:end].strip()
        if not block:
            continue
        kind = _section_kind(match.group("kind"))
        first = block.splitlines()[0].strip()
        title = re.sub(r"\s+", " ", first)[:180]
        for ordinal, window in enumerate(_chunk_windows(block)):
            suffix = f" [{ordinal + 1}]" if len(block) > DEFAULT_MAX_CHARS else ""
            chunks.append((kind, title + suffix, window))
    if len(text) <= 18_000:
        chunks.append(("complete_model", "complete model", text.strip()))
    return chunks


def _default_sources(root: Path) -> list[SourceSpec]:
    return [
        SourceSpec(
            root / "knowledge_base/protocol_census/sources/tamarin-prover-official",
            "official_verified", "tamarin_prover", "https://github.com/tamarin-prover/tamarin-prover",
            "GPL-3.0", "verified_reference",
        ),
        SourceSpec(
            root / "third_party/tamarin-book", "teaching", "tamarin_book",
            "https://tamarin-prover.com/book/", "source-specific", "teaching_reference",
        ),
        SourceSpec(
            root / "knowledge_base/protocol_census/sources/bluetooth-pairing-formal-verification",
            "community_verified", "bluetooth_pairing",
            "https://github.com/OSUSecLab/bluetooth-pairing-formal-verification", "MIT",
            "community_reference",
        ),
        SourceSpec(
            root / "knowledge_base/protocol_census/sources/soundverification-wireguard",
            "community_verified", "wireguard_verified",
            "https://github.com/SoundVerification/wireguard", "MPL-2.0",
            "community_reference",
        ),
        SourceSpec(
            root / "knowledge_base/protocol_census/sources/puf-model",
            "peer_reviewed_artifact", "puf_protocols",
            "https://github.com/secgroup/PUF-model", "MIT",
            "research_artifact_reference",
        ),
        SourceSpec(
            root / "knowledge_base/protocol_census/sources/diodon-artifact",
            "peer_reviewed_artifact", "diodon_refinement",
            "https://github.com/viperproject/diodon-artifact", "Apache-2.0",
            "research_artifact_reference",
        ),
        SourceSpec(
            root / "knowledge_base/protocol_census/sources/anssi-tamarin-parser",
            "peer_reviewed_artifact", "nonce_misuse_models",
            "https://github.com/ANSSI-FR/tamarin-parser", "GPL-3.0",
            "research_artifact_reference",
        ),
        SourceSpec(
            root / "knowledge_base/protocol_census/sources/tamarin-ikev2",
            "research_artifact", "ikev2",
            "https://github.com/mnm-team/tamarin-ikev2", "ISC",
            "community_reference",
        ),
        SourceSpec(
            root / "knowledge_base/protocol_census/sources/v2x-self-revocation",
            "peer_reviewed_artifact", "v2x_self_revocation_github",
            "https://github.com/EricssonResearch/v2x-self-revocation", "MIT",
            "research_artifact_reference",
        ),
        SourceSpec(
            root / "knowledge_base/protocol_census/sources/cryptographic-dv-tamarin-model",
            "peer_reviewed_artifact", "cryptographic_domain_validation",
            "https://github.com/inspire-group/cryptographic-dv-tamarin-model", "GPL-3.0",
            "research_artifact_reference",
        ),
        SourceSpec(
            root / "knowledge_base/sources/curated-zenodo/executable-security-property-taxonomy-models",
            "peer_reviewed_artifact", "security_property_taxonomy",
            "https://doi.org/10.5281/zenodo.19352740", "CC-BY-4.0",
            "research_pattern_reference",
        ),
        SourceSpec(
            root / "knowledge_base/sources/curated-zenodo/securedrop-protocol",
            "research_artifact", "securedrop_protocol",
            "https://doi.org/10.5281/zenodo.21848641", "MIT",
            "research_artifact_reference",
        ),
        SourceSpec(
            root / "knowledge_base/sources/curated-zenodo/olvid-messenger",
            "peer_reviewed_artifact", "olvid_messenger",
            "https://doi.org/10.5281/zenodo.21811565", "CC-BY-4.0",
            "research_artifact_reference",
        ),
        SourceSpec(
            root / "knowledge_base/sources/curated-zenodo/imessage-pq3",
            "peer_reviewed_artifact", "imessage_pq3",
            "https://doi.org/10.5281/zenodo.15042937", "MIT",
            "research_artifact_reference",
        ),
        SourceSpec(
            root / "knowledge_base/sources/curated-zenodo/akma-plus",
            "research_artifact", "akma_plus",
            "https://doi.org/10.5281/zenodo.14649847", "CC-BY-4.0",
            "research_artifact_reference",
        ),
        SourceSpec(
            root / "knowledge_base/sources/curated-zenodo/v2x-self-revocation",
            "peer_reviewed_artifact", "v2x_self_revocation",
            "https://doi.org/10.5281/zenodo.10210425", "CC-BY-4.0",
            "research_artifact_reference",
        ),
        SourceSpec(
            root / "knowledge_base/sources/curated-zenodo/bpmn-trust-no-pool",
            "peer_reviewed_artifact", "bpmn_trust_no_pool",
            "https://doi.org/10.5281/zenodo.20273972", "MIT",
            "research_artifact_reference",
        ),
        SourceSpec(
            root / "knowledge_base/protocol_census/sources/openid4vci-holder-binding",
            "research_artifact", "openid4vci_holder_binding",
            "https://github.com/congenial-max/OpenID4VCI_v1-1_IAE_cross-session-holder-binding-confusion_FormalSecurityAnalysis",
            "MIT", "paired_attack_fix_reference",
        ),
        SourceSpec(
            root / "knowledge_base/protocol_census/sources/tamrl",
            "peer_reviewed_artifact", "tamrl_case_studies",
            "https://github.com/MatCos/TamRL", "GPL-3.0",
            "proof_search_variant_reference",
        ),
        SourceSpec(
            root / "knowledge_base/sources/curated-github/tamgram",
            "research_tool_generated", "tamgram_generated",
            "https://github.com/tamgram/tamgram", "MIT",
            "experimental_generated_reference",
        ),
        SourceSpec(
            root / "knowledge_base/sources/sylph-tr-phase2-models",
            "research_artifact", "sylph_tr_phase2_models",
            "workspace://sylph-tr/knowledge_base/sources/sylph-tr-phase2-models",
            "MIT", "project_authored_research_pattern",
        ),
    ]


def _candidate_files(specs: Sequence[SourceSpec]) -> Iterator[tuple[Path, SourceSpec]]:
    for spec in specs:
        if not spec.path.is_dir():
            continue
        for path in sorted(spec.path.rglob("*")):
            name = path.name.lower()
            if path.is_file() and (name.endswith(".spthy") or name.endswith(".spthy.inc") or name.endswith(".inc")):
                yield path, spec


def _quality_for_path(path: Path, base_quality: str) -> str:
    lowered = path.as_posix().lower()
    if any(marker in lowered for marker in ("code_errorexamples", "parse_error", "wellformed_error", "buggy_")):
        return "negative_syntax_example"
    if "regression-tests" in lowered and "issue" in lowered:
        return "regression_example"
    return base_quality


def _capabilities_for(kind: str, quality: str) -> list[str]:
    if quality == "negative_syntax_example":
        return ["correction"]
    result = ["generation", "interpretation"]
    if kind in {"rule", "lemma", "restriction", "signature", "equational_theory", "macro"}:
        result.append("completion")
    return result


def _make_chunk(
    *, source_path: str, source_url: str, source_tier: str, source_family: str,
    license_id: str, source_sha256: str, title: str, kind: str, text: str,
    protocol_family: str, quality: str, capabilities: Sequence[str] | None = None,
    verdict: str = "unknown", tags: Sequence[str] = (), aliases: Sequence[str] = (),
) -> Chunk:
    families, labels = _infer_property_families(f"{title}\n{text}")
    normalized = _normalize(text)
    chunk_key = f"{kind}\0{normalized}"
    attacker_models = _infer_named_terms(text, ATTACKER_TERMS)
    if not attacker_models and "spthy" in source_path.lower():
        attacker_models = ["dolev_yao"]
    primitive_tags = _infer_named_terms(text, CRYPTO_TERMS)
    return Chunk(
        chunk_id=_sha(chunk_key)[:24], source_path=source_path, source_url=source_url,
        source_tier=source_tier, source_family=source_family, license_id=license_id,
        source_sha256=source_sha256, normalized_sha256=_sha(normalized), title=title,
        kind=kind, language="spthy", text=text.strip(),
        capabilities=sorted(set(capabilities or _capabilities_for(kind, quality))),
        property_families=families, property_labels=labels,
        attacker_models=attacker_models, crypto_primitives=primitive_tags,
        protocol_family=protocol_family, quality=quality, verdict=verdict,
        tags=sorted(set(tags)), aliases=sorted(set(aliases)),
    )


def _result_text(record: Mapping[str, Any]) -> str:
    result = record.get("results") or record.get("resultsfrom") or ""
    return json.dumps(result, ensure_ascii=False) if not isinstance(result, str) else result


def _crypformbench_chunks(root: Path) -> list[Chunk]:
    dataset = root / "knowledge_base/sources/crypformbench/datasets"
    if not dataset.is_dir():
        return []
    chunks: list[Chunk] = []
    completion_references: dict[str, str] = {}
    completion_path = dataset / "completion/spthy_com_datasets_data_eng_100.json"
    if completion_path.is_file():
        try:
            for item in json.loads(_read_text(completion_path)):
                if isinstance(item, Mapping) and isinstance(item.get("file"), str) and isinstance(item.get("complete:"), str):
                    completion_references[str(item["file"])] = str(item["complete:"])
        except (json.JSONDecodeError, OSError):
            pass
    source_url = "https://github.com/Secbrain/CrypFormBench/tree/main/datasets"
    for path in sorted(dataset.rglob("*.json")):
        try:
            payload = json.loads(_read_text(path))
        except (json.JSONDecodeError, OSError):
            continue
        if not isinstance(payload, list):
            continue
        capability = next((item for item in CAPABILITIES if item in path.as_posix().lower()), "generation")
        for index, record in enumerate(payload):
            if not isinstance(record, Mapping):
                continue
            filename = str(record.get("file") or record.get("fileto") or record.get("filefrom") or f"record-{index}")
            if path.name == "trans_datasets_data_eng_100.json":
                endpoints = f"{record.get('filefrom', '')} {record.get('fileto', '')}".lower()
                if ".spthy" not in endpoints:
                    continue
                joined = "\n\n".join(
                    f"[{key}]\n{value}" for key, value in record.items()
                    if key in {"logicfrom", "codefrom:", "filefrom", "fileto"} and isinstance(value, str)
                )
                chunks.append(_make_chunk(
                    source_path=f"{path.relative_to(root).as_posix()}#{index}", source_url=source_url,
                    source_tier="paper_benchmark", source_family="crypformbench",
                    license_id="GPL-3.0", source_sha256=_sha(path.read_bytes()),
                    protocol_family=_slug(Path(filename).name), verdict=_infer_verdict(_result_text(record)),
                    tags=["crypformbench", "transformation", "paper_aligned"], aliases=[filename],
                    title=f"{filename}: cross-language transformation", kind="transformation_pair",
                    text=joined, quality="paper_verified_pair", capabilities=["transformation"],
                ))
                continue
            protocol_family = _slug(Path(filename).name)
            result_text = _result_text(record)
            verdict = _infer_verdict(result_text)
            common = dict(
                source_path=f"{path.relative_to(root).as_posix()}#{index}", source_url=source_url,
                source_tier="paper_benchmark", source_family="crypformbench",
                license_id="GPL-3.0", source_sha256=_sha(path.read_bytes()),
                protocol_family=protocol_family, verdict=verdict,
                tags=["crypformbench", capability, "paper_aligned"], aliases=[filename],
            )
            logic = record.get("logic") or record.get("logicfrom")
            code = record.get("code") or record.get("complete:") or record.get("codefrom:")
            if not isinstance(code, str):
                code = completion_references.get(filename)
            if isinstance(logic, str) and logic.strip():
                chunks.append(_make_chunk(
                    **common, title=f"{filename}: logic description", kind="logic_description",
                    text=logic, quality="human_checked_description", capabilities=[capability, "generation"],
                ))
            if isinstance(code, str) and code.strip():
                code_kind = "complete_model" if capability != "interpretation" else "annotated_reference"
                chunks.append(_make_chunk(
                    **common, title=f"{filename}: verified reference", kind=code_kind,
                    text=code, quality="paper_verified_reference",
                    capabilities=[capability, "generation", "interpretation"],
                ))
            if capability == "generation" and isinstance(logic, str) and isinstance(code, str):
                pair = f"[NATURAL-LANGUAGE LOGIC]\n{logic}\n\n[VERIFIED REFERENCE SPTHY]\n{code}"
                chunks.append(_make_chunk(
                    **common, title=f"{filename}: generation pair", kind="generation_pair",
                    text=pair, quality="paper_verified_pair", capabilities=["generation"],
                ))
            incomplete = record.get("incomplete")
            if isinstance(incomplete, str) and incomplete.strip() and isinstance(code, str):
                pair = f"[INCOMPLETE SPTHY]\n{incomplete}\n\n[REFERENCE COMPLETION]\n{code}"
                chunks.append(_make_chunk(
                    **common, title=f"{filename}: completion pair", kind="completion_pair",
                    text=pair, quality="paper_verified_pair", capabilities=["completion"],
                ))
            error_code = record.get("errorcode") or record.get("falsecode")
            error_info = record.get("errorinfo") or record.get("falseinfo")
            if isinstance(error_code, str) and isinstance(code, str):
                pair = (
                    f"[DIAGNOSTIC]\n{error_info or ''}\n\n[FAULTY SPTHY]\n{error_code}"
                    f"\n\n[REFERENCE REPAIR]\n{code}"
                )
                chunks.append(_make_chunk(
                    **common, title=f"{filename}: correction pair", kind="correction_pair",
                    text=pair, quality="paper_verified_pair", capabilities=["correction"],
                ))
            note = record.get("codenote")
            if isinstance(note, str) and note.strip():
                chunks.append(_make_chunk(
                    **common, title=f"{filename}: annotated code", kind="annotated_reference",
                    text=note, quality="paper_human_checked", capabilities=["interpretation"],
                ))
    return chunks


def _merge_duplicates(chunks: Iterable[Chunk]) -> list[Chunk]:
    merged: dict[str, Chunk] = {}
    for chunk in chunks:
        existing = merged.get(chunk.chunk_id)
        if existing is None:
            merged[chunk.chunk_id] = chunk
            continue
        existing.aliases = sorted(set(existing.aliases + chunk.aliases + [chunk.source_path]))
        existing.capabilities = sorted(set(existing.capabilities + chunk.capabilities))
        existing.tags = sorted(set(existing.tags + chunk.tags))
        if chunk.quality.startswith("paper_") and not existing.quality.startswith("paper_"):
            preserved_aliases = existing.aliases
            merged[chunk.chunk_id] = chunk
            chunk.aliases = sorted(set(chunk.aliases + preserved_aliases))
    return sorted(merged.values(), key=lambda item: (item.source_tier, item.source_path, item.kind, item.chunk_id))


def _write_sqlite(path: Path, chunks: Sequence[Chunk]) -> None:
    if path.exists():
        path.unlink()
    connection = sqlite3.connect(path)
    try:
        connection.executescript(
            """
            PRAGMA journal_mode=DELETE;
            CREATE TABLE chunks (
              chunk_id TEXT PRIMARY KEY, source_path TEXT NOT NULL, source_url TEXT,
              source_tier TEXT, source_family TEXT, license_id TEXT, source_sha256 TEXT,
              normalized_sha256 TEXT, title TEXT, kind TEXT, language TEXT, text TEXT,
              capabilities TEXT, property_families TEXT, property_labels TEXT,
              attacker_models TEXT, crypto_primitives TEXT, protocol_family TEXT,
              quality TEXT, verdict TEXT, tags TEXT, metadata_json TEXT
            );
            CREATE VIRTUAL TABLE chunks_fts USING fts5(
              chunk_id UNINDEXED, title, text, tags, property_labels, protocol_family,
              tokenize='unicode61 remove_diacritics 2'
            );
            CREATE INDEX chunks_capabilities ON chunks(capabilities);
            CREATE INDEX chunks_property_families ON chunks(property_families);
            CREATE INDEX chunks_protocol_family ON chunks(protocol_family);
            """
        )
        for chunk in chunks:
            data = asdict(chunk)
            values = {
                key: json.dumps(value, ensure_ascii=False) if isinstance(value, list) else value
                for key, value in data.items()
            }
            connection.execute(
                """INSERT INTO chunks VALUES (
                :chunk_id,:source_path,:source_url,:source_tier,:source_family,:license_id,
                :source_sha256,:normalized_sha256,:title,:kind,:language,:text,:capabilities,
                :property_families,:property_labels,:attacker_models,:crypto_primitives,
                :protocol_family,:quality,:verdict,:tags,:metadata_json)""",
                {**values, "metadata_json": json.dumps(data, ensure_ascii=False)},
            )
            connection.execute(
                "INSERT INTO chunks_fts VALUES (?,?,?,?,?,?)",
                (
                    chunk.chunk_id, chunk.title, chunk.text, " ".join(chunk.tags),
                    " ".join(chunk.property_labels), chunk.protocol_family,
                ),
            )
        connection.commit()
    finally:
        connection.close()


def build_index(
    root: Path,
    output_dir: Path | None = None,
    *,
    source_specs: Sequence[SourceSpec] | None = None,
    max_file_bytes: int = DEFAULT_MAX_FILE_BYTES,
    include_crypformbench: bool = False,
) -> dict[str, Any]:
    root = root.resolve()
    output = (output_dir or root / "knowledge_base/active").resolve()
    output.mkdir(parents=True, exist_ok=True)
    specs = list(source_specs or _default_sources(root))
    chunks: list[Chunk] = []
    seen_files: dict[str, str] = {}
    skipped = Counter()
    source_counter = Counter()
    for path, spec in _candidate_files(specs):
        try:
            size = path.stat().st_size
        except OSError:
            skipped["stat_error"] += 1
            continue
        if size > max_file_bytes:
            skipped["over_size_limit"] += 1
            continue
        text = _read_text(path)
        normalized_file = _sha(_normalize(text))
        relative = path.resolve().relative_to(root).as_posix()
        if normalized_file in seen_files:
            skipped["duplicate_file"] += 1
            continue
        seen_files[normalized_file] = relative
        source_counter[spec.source_family] += 1
        quality = _quality_for_path(path, spec.quality)
        source_digest = _sha(text)
        protocol_family = _slug(path.name)
        verdict = _infer_verdict(text)
        for kind, title, block in chunk_spthy(text):
            chunks.append(_make_chunk(
                source_path=relative, source_url=spec.source_url, source_tier=spec.source_tier,
                source_family=spec.source_family, license_id=spec.license_id,
                source_sha256=source_digest, title=title, kind=kind, text=block,
                protocol_family=protocol_family, quality=quality, verdict=verdict,
                tags=[kind, spec.source_family], aliases=[],
            ))
    if include_crypformbench:
        chunks.extend(_crypformbench_chunks(root))
    chunks = _merge_duplicates(chunks)
    jsonl = output / "chunks.jsonl"
    jsonl.write_text(
        "".join(json.dumps(asdict(chunk), ensure_ascii=False) + "\n" for chunk in chunks),
        encoding="utf-8",
    )
    _write_sqlite(output / "tamarin_rag.sqlite3", chunks)
    kind_counts = Counter(chunk.kind for chunk in chunks)
    family_counts = Counter(family for chunk in chunks for family in chunk.property_families)
    quality_counts = Counter(chunk.quality for chunk in chunks)
    manifest = {
        "schema_version": SCHEMA_VERSION,
        "built_at": datetime.now(timezone.utc).isoformat(),
        "method": "CrypFormBench-aligned structural RAG",
        "paper": {
            "title": "CrypFormBench: Benchmarking Formal Analysis Capability of Large Language Models for Cryptographic Schemes",
            "arxiv": "2606.25561v1",
            "source_reference": "arxiv:2606.25561v1",
            "applied_principles": [
                "project-level collection and normalized deduplication",
                "verifier/analyzability evidence retained as metadata",
                "five capability axes",
                "A-K property-family taxonomy",
                "attacker-model classification",
                "three-shot diverse retrieval by default",
            ],
        },
        "retrieval": {
            "engine": "SQLite FTS5 BM25 plus metadata reranking and diversity",
            "default_shots": DEFAULT_SHOTS,
            "chunking": "SPTHY top-level declarations; completion/correction pairs remain atomic",
            "dense_embeddings": "optional future layer; not required for the local index",
            "evaluation_isolation": {
                "crypformbench_included": include_crypformbench,
                "excluded_holdouts": [
                    "benchmark/upstream",
                    "benchmarks/sylph_tr_legacy",
                    "knowledge_base/sources/crypformbench",
                ],
            },
        },
        "limits": {"max_source_file_bytes": max_file_bytes, "max_chunk_chars": DEFAULT_MAX_CHARS},
        "counts": {
            "source_files": len(seen_files), "chunks": len(chunks),
            "source_families": dict(sorted(source_counter.items())),
            "kinds": dict(sorted(kind_counts.items())),
            "property_families": dict(sorted(family_counts.items())),
            "quality": dict(sorted(quality_counts.items())),
            "skipped": dict(sorted(skipped.items())),
        },
        "artifacts": {"jsonl": "chunks.jsonl", "sqlite": "tamarin_rag.sqlite3", "taxonomy": "taxonomy.json"},
    }
    (output / "manifest.json").write_text(json.dumps(manifest, ensure_ascii=False, indent=2), encoding="utf-8")
    taxonomy = {
        "schema_version": SCHEMA_VERSION,
        "capabilities": list(CAPABILITIES),
        "property_families": PROPERTY_FAMILIES,
        "attacker_models": {key: list(value) for key, value in ATTACKER_TERMS.items()},
        "crypto_primitives": {key: list(value) for key, value in CRYPTO_TERMS.items()},
        "spthy_chunk_kinds": sorted(kind_counts),
        "source_of_full_160_label_taxonomy": "knowledge_base/sources/crypformbench/datasets/README.md",
    }
    (output / "taxonomy.json").write_text(json.dumps(taxonomy, ensure_ascii=False, indent=2), encoding="utf-8")
    return manifest


def _fts_query(query: str) -> str:
    terms = []
    for token in TOKEN_RE.findall(query.lower()):
        cleaned = re.sub(r"[^a-z0-9_.-]", "", token)
        if len(cleaned) >= 2:
            terms.append(f'"{cleaned}"')
    return " OR ".join(dict.fromkeys(terms[:40]))


def retrieve(
    index_path: Path,
    query: str,
    *,
    capability: str | None = "generation",
    property_families: Sequence[str] = (),
    attacker_models: Sequence[str] = (),
    crypto_primitives: Sequence[str] = (),
    top_k: int = DEFAULT_SHOTS,
) -> list[dict[str, Any]]:
    top_k = max(1, min(int(top_k), 12))
    connection = sqlite3.connect(index_path)
    connection.row_factory = sqlite3.Row
    try:
        match = _fts_query(query)
        if match:
            rows = list(connection.execute(
                """SELECT c.*, bm25(chunks_fts, 0.0, 1.2, 1.0, 0.8, 0.8, 0.5) AS lexical
                   FROM chunks_fts JOIN chunks c USING(chunk_id)
                   WHERE chunks_fts MATCH ? ORDER BY lexical LIMIT 250""",
                (match,),
            ).fetchall())
        else:
            rows = list(connection.execute("SELECT c.*, 0.0 AS lexical FROM chunks c LIMIT 250").fetchall())
        preferred_kind = {
            "generation": "generation_pair",
            "completion": "completion_pair",
            "correction": "correction_pair",
            "transformation": "transformation_pair",
            "interpretation": "annotated_reference",
        }.get(capability or "")
        if preferred_kind:
            preferred: list[sqlite3.Row] = []
            if match:
                preferred.extend(connection.execute(
                    """SELECT c.*, bm25(chunks_fts, 0.0, 1.2, 1.0, 0.8, 0.8, 0.5) AS lexical
                       FROM chunks_fts JOIN chunks c USING(chunk_id)
                       WHERE chunks_fts MATCH ? AND c.kind = ? ORDER BY lexical LIMIT 120""",
                    (match, preferred_kind),
                ).fetchall())
            preferred.extend(connection.execute(
                "SELECT c.*, 0.0 AS lexical FROM chunks c WHERE kind = ? LIMIT 120",
                (preferred_kind,),
            ).fetchall())
            by_id = {row["chunk_id"]: row for row in rows}
            for row in preferred:
                by_id.setdefault(row["chunk_id"], row)
            rows = list(by_id.values())
    finally:
        connection.close()
    wanted_families = {item.upper() for item in property_families}
    wanted_attackers = set(attacker_models)
    wanted_crypto = set(crypto_primitives)
    scored: list[tuple[float, dict[str, Any]]] = []
    for row in rows:
        item = json.loads(row["metadata_json"])
        score = -float(row["lexical"] or 0.0)
        if capability:
            if capability not in item["capabilities"]:
                continue
            score += 4.0
        score += 3.0 * len(wanted_families.intersection(item["property_families"]))
        score += 2.0 * len(wanted_attackers.intersection(item["attacker_models"]))
        score += 2.0 * len(wanted_crypto.intersection(item["crypto_primitives"]))
        if item["quality"] in {"paper_verified_reference", "paper_verified_pair", "verified_reference"}:
            score += 2.5
        if capability == "correction" and item["kind"] == "correction_pair":
            score += 30.0
        if capability == "completion" and item["kind"] == "completion_pair":
            score += 20.0
        if capability == "transformation" and item["kind"] == "transformation_pair":
            score += 20.0
        if capability == "interpretation" and item["kind"] == "annotated_reference":
            score += 35.0
        if capability == "generation" and item["kind"] == "generation_pair":
            score += 10.0
        elif capability == "generation" and item["kind"] == "complete_model":
            score += 4.0
        elif capability == "generation" and item["kind"] == "logic_description":
            score += 2.0
        item["score"] = round(score, 6)
        scored.append((score, item))
    scored.sort(key=lambda pair: (-pair[0], pair[1]["chunk_id"]))
    selected: list[dict[str, Any]] = []
    seen_sources: set[str] = set()
    seen_protocols: set[str] = set()
    for _, item in scored:
        if item["source_path"] in seen_sources:
            continue
        if item["protocol_family"] in seen_protocols and len(scored) > top_k:
            continue
        selected.append(item)
        seen_sources.add(item["source_path"])
        seen_protocols.add(item["protocol_family"])
        if len(selected) >= top_k:
            break
    return selected


__all__ = [
    "Chunk", "SourceSpec", "PROPERTY_FAMILIES", "build_index", "chunk_spthy", "retrieve",
]

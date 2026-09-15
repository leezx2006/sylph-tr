"""Model-level taxonomy and retrieval catalog for Tamarin/SPTHY corpora.

This module complements the structural chunk index.  It deliberately keeps
static classification, upstream evidence, and locally executed Tamarin results
as separate fields: a filename or repository reputation is never promoted to a
local verifier result.
"""

from __future__ import annotations

from collections import Counter, defaultdict
from concurrent.futures import ProcessPoolExecutor
from dataclasses import asdict, dataclass
from datetime import datetime, timezone
import hashlib
import json
from pathlib import Path
import re
import sqlite3
import time
from typing import Any, Iterable, Iterator, Mapping, Sequence

from .paper_aligned import (
    ATTACKER_TERMS,
    CRYPTO_TERMS,
    DEFAULT_MAX_FILE_BYTES,
    PROPERTY_FAMILIES,
    SourceSpec,
    _candidate_files,
    _default_sources,
    _normalize,
    _quality_for_path,
    _read_text,
    _sha,
)


SCHEMA_VERSION = "2.0"
SYSTEM_FACTS = {
    "Fr", "In", "Out", "K", "KU", "KD", "Eq", "Neq", "Less", "Last",
    "ProtoNonce", "Fresh", "MID_Sender", "MID_Receiver",
}

ARCHETYPE_TERMS: tuple[tuple[str, tuple[str, ...]], ...] = (
    ("secure_messaging", ("imessage", "olvid", "messenger", "securedrop", "double ratchet", "ratchet")),
    ("post_quantum_key_exchange", ("post-quantum", "post quantum", "pq3", "kem", "ml-kem")),
    ("vehicular_credential_management", ("v2x", "vehicle", "vehicular", "credential revocation")),
    ("business_process_collaboration", ("bpmn", "business process", "collaboration", "message pool")),
    ("wireless_pairing", ("bluetooth", "pairing", "numeric comparison", "passkey")),
    ("vpn_secure_channel", ("wireguard", "vpn", "secure channel", "tunnel")),
    ("payment_transaction", ("payment", "emv", "card", "terminal", "pin", "cvm")),
    ("telecom_authentication", ("5g", "lte", "aka", "subscriber", "telecom", "sim")),
    ("web_authentication", ("oauth", "openid", "webauthn", "browser", "web")),
    ("voting_privacy", ("voting", "ballot", "voter", "election")),
    ("group_key_protocol", ("group key", "group messaging", "mls", "sender key")),
    ("three_party_key_distribution", ("yahalom", "otway", "wide mouthed", "kdc", "key distribution")),
    ("public_key_authentication", ("needham schroeder", "nsl", "public key authentication")),
    ("authenticated_key_exchange", ("ake", "key exchange", "diffie", "naxos", "station-to-station")),
    ("challenge_response", ("challenge", "nonce response", "one time")),
    ("stateful_access_control", ("access control", "authorization", "stateful", "revoke", "token")),
    ("hardware_security", ("tpm", "hsm", "smartcard", "hardware", "attestation")),
)

ROLE_HINTS = {
    "a": "A", "alice": "Alice", "initiator": "Initiator", "init": "Initiator",
    "i": "Initiator", "client": "Client", "c": "Client", "user": "User",
    "b": "B", "bob": "Bob", "responder": "Responder", "resp": "Responder",
    "r": "Responder", "server": "Server", "s": "Server", "kdc": "KDC",
    "ca": "CA", "issuer": "Issuer", "terminal": "Terminal", "card": "Card",
    "device": "Device", "verifier": "Verifier", "prover": "Prover",
    "pa": "ProcurementAuthority", "ra": "RegulatoryAuthority",
    "sa": "SupplierA", "sb": "SupplierB", "supplier": "Supplier",
}

PROPERTY_PATTERNS = {
    family: re.compile(
        r"(?<![a-z0-9])(?:"
        + "|".join(re.escape(label) for label in sorted(details["labels"], key=len, reverse=True))
        + r")(?![a-z0-9])",
        re.IGNORECASE,
    )
    for family, details in PROPERTY_FAMILIES.items()
}

MODEL_TOP_LEVEL = re.compile(
    r"(?im)^(?P<indent>[ \t]*)(?P<kind>"
    r"theory|builtins|functions|equations|macros|options|heuristic|tactic|rule|diffRule|"
    r"lemma|restriction|predicate|test|accountability\s+lemma|process|#include|#define"
    r")(?=\s*:|\s|$).*$"
)


@dataclass(frozen=True)
class SourceModel:
    path: Path
    relative_path: str
    spec: SourceSpec
    text: str
    source_sha256: str
    aliases: tuple[str, ...]


def _json(value: Any) -> str:
    return json.dumps(value, ensure_ascii=False, sort_keys=True)


def _slug(value: str) -> str:
    return re.sub(r"[^a-z0-9]+", "_", value.lower()).strip("_") or "unknown"


def _without_comments(text: str) -> str:
    text = re.sub(r"/\*.*?\*/", " ", text, flags=re.DOTALL)
    return re.sub(r"(?m)//.*$", " ", text)


def _contains_term(haystack: str, term: str) -> bool:
    needle = term.strip().lower()
    if not needle:
        return False
    left = r"(?<![a-z0-9])" if needle[0].isalnum() else ""
    right = r"(?![a-z0-9])" if needle[-1].isalnum() else ""
    return re.search(left + re.escape(needle) + right, haystack) is not None


def _infer_named_terms_bounded(text: str, mapping: Mapping[str, Sequence[str]]) -> list[str]:
    haystack = text.lower()
    return sorted(
        name for name, terms in mapping.items()
        if any(_contains_term(haystack, term) for term in terms)
    )


def _infer_properties(text: str) -> tuple[list[str], list[str]]:
    """Match all labels with one compiled expression per A-K family."""
    haystack = re.sub(r"[_-]+", " ", text.lower())
    families: list[str] = []
    labels: set[str] = set()
    for family, pattern in PROPERTY_PATTERNS.items():
        matches = {match.group(0).lower() for match in pattern.finditer(haystack)}
        if matches:
            families.append(family)
            labels.update(matches)
    return families, sorted(labels)


def _top_level_blocks(text: str) -> list[tuple[str, str]]:
    matches = [match for match in MODEL_TOP_LEVEL.finditer(text) if not match.group("indent")]
    result: list[tuple[str, str]] = []
    for index, match in enumerate(matches):
        end = matches[index + 1].start() if index + 1 < len(matches) else len(text)
        kind = re.sub(r"\s+", "_", match.group("kind").lower())
        if kind == "diffrule":
            kind = "rule"
        elif kind == "accountability_lemma":
            kind = "lemma"
        result.append((kind, text[match.start():end].strip()))
    return result


def _split_top_level(value: str) -> list[str]:
    result: list[str] = []
    start = 0
    depth = 0
    quote: str | None = None
    for index, char in enumerate(value):
        if quote:
            if char == quote and (index == 0 or value[index - 1] != "\\"):
                quote = None
            continue
        if char in "'\"":
            quote = char
        elif char in "(<[{":
            depth += 1
        elif char in ")>]}":
            depth = max(0, depth - 1)
        elif char == "," and depth == 0:
            result.append(value[start:index].strip())
            start = index + 1
    tail = value[start:].strip()
    if tail:
        result.append(tail)
    return result


def _fact_calls(text: str) -> list[tuple[str, int]]:
    calls: list[tuple[str, int]] = []
    pattern = re.compile(r"(?<![A-Za-z0-9_])!?([A-Z][A-Za-z0-9_]*)\s*\(")
    for match in pattern.finditer(text):
        depth = 1
        index = match.end()
        quote: str | None = None
        while index < len(text) and depth:
            char = text[index]
            if quote:
                if char == quote and text[index - 1] != "\\":
                    quote = None
            elif char in "'\"":
                quote = char
            elif char == "(":
                depth += 1
            elif char == ")":
                depth -= 1
            index += 1
        if depth:
            continue
        arguments = text[match.end():index - 1].strip()
        arity = 0 if not arguments else len(_split_top_level(arguments))
        calls.append((match.group(1), arity))
    return calls


def _rule_segments(block: str) -> tuple[str, str, str] | None:
    # Locate the arrow first and slice around it.  A single lazy expression
    # spanning a large generated rule can backtrack quadratically when the rule
    # is malformed; this form remains linear in the block size.
    cleaned = _without_comments(block)
    arrow = re.search(
        r"\]\s*--\s*(?:\[(?P<actions>[^\]]*)\]\s*-)?\s*>\s*\[",
        cleaned,
        flags=re.DOTALL,
    )
    if not arrow:
        return None
    premise_start = cleaned.find("[")
    conclusion_end = cleaned.rfind("]")
    if premise_start < 0 or conclusion_end < arrow.end():
        return None
    return (
        cleaned[premise_start + 1:arrow.start()],
        arrow.group("actions") or "",
        cleaned[arrow.end():conclusion_end],
    )


def _decl_name(block: str, kind: str) -> str:
    if kind == "rule":
        pattern = r"(?im)^\s*(?:rule|diffRule)\s+(?:\(modulo\s+[^)]+\)\s+)?([^\s:\[]+)"
    else:
        pattern = r"(?im)^\s*(?:lemma|accountability\s+lemma)\s+([^\s:\[]+)"
    match = re.search(pattern, block)
    return match.group(1).strip('"') if match else "anonymous"


def _rule_subtype(name: str, block: str) -> str:
    haystack = f" {name} {block}".lower()
    if any(term in haystack for term in ("reveal", "corrupt", "compromise", "leak", "expose")):
        return "reveal_or_corruption_rule"
    if any(term in haystack for term in ("adversary", "attacker", "intruder")):
        return "attacker_rule"
    if any(term in haystack for term in ("setup", "register", "keygen", "generate_key", "create", "initialize", " init")):
        return "setup_rule"
    if any(term in haystack for term in ("server", "issuer", "authority", "kdc", " ca_")):
        return "trusted_party_rule"
    if "in(" in haystack or "out(" in haystack:
        return "role_transition_rule"
    return "state_transition_rule"


def _lemma_shape(name: str, block: str) -> str:
    lowered = f" {name} {block}".lower().replace("_", " ")
    if "exists-trace" in lowered:
        return "existential_reachability"
    if "equivalence" in lowered or "diff(" in lowered:
        return "observational_equivalence"
    if "k(" in lowered and ("not (ex" in lowered or "not ex" in lowered):
        return "secrecy_non_knowledge"
    if any(term in lowered for term in ("commit(", "running(", "authentic", "agree", "nisynch", "niagree")):
        return "event_correspondence"
    if "[sources" in lowered or "source" in name.lower():
        return "source_or_typing_helper"
    if "all " in lowered and "==>" in lowered:
        return "universal_trace_implication"
    return "other_trace_property"


def _variant(relative_path: str) -> tuple[str, str]:
    path = Path(relative_path)
    stem = path.name.lower()
    normalized_path = "/" + path.as_posix().lower().strip("/") + "/"
    variant_type = "reference"
    markers = (
        ("failed_fix", ("fixed-nonce", "failed-fix", "failed_fix")),
        ("negative", ("buggy", "error", "invalid", "malformed", "false", "failed")),
        ("attack", ("attack", "falsified", "unsafe", "vulnerable")),
        ("fixed", ("fixed", "fix", "corrected", "patched")),
        ("analyzed", ("analyzed", "analysed", "proof")),
        ("partial", ("partial", "incomplete", ".inc")),
    )
    for label, terms in markers:
        if any(term in stem for term in terms):
            variant_type = label
            break
    if variant_type == "reference":
        if "/original/" in normalized_path:
            variant_type = "original_heuristic"
        elif "/s/" in normalized_path or "/base_s/" in normalized_path:
            variant_type = "standard_s_heuristic"
        elif "/c/" in normalized_path or "/base_c/" in normalized_path:
            variant_type = "standard_c_heuristic"
    base = re.sub(r"(?i)\.(spthy(?:\.inc)?|inc)$", "", stem)
    base = re.sub(
        r"(?i)(?:^|[-_.])(buggy|error|invalid|malformed|false|failed|attack|falsified|unsafe|vulnerable|"
        r"fixed|fix|corrected|patched|analy[sz]ed|proof|partial|incomplete|reference)(?:[-_.]|$)",
        "_",
        base,
    )
    base = re.sub(r"[_\-.]+", "_", base).strip("_")
    if path.stem.lower() in {"reference", "main", "model"} or path.stem.lower().startswith("buggy_"):
        base = path.parent.name.lower()
    group = _slug(f"{path.parent.as_posix()}/{base or path.parent.name}")
    return group, variant_type


def _infer_archetype(relative_path: str, theory_name: str, text: str) -> str:
    haystack = f" {relative_path} {theory_name} {text[:12000]}".lower().replace("_", " ")
    identity = f" {relative_path} {theory_name} ".lower().replace("_", " ")
    # More specific protocol families must win over generic message words
    # such as "challenge" that commonly occur inside attestation models.
    if any(_contains_term(identity, term) for term in ("post-quantum", "post quantum", "kem", "ml-kem")):
        return "post_quantum_key_exchange"
    if any(_contains_term(identity, term) for term in ("tee", "rats", "attestation", "enclave")):
        return "hardware_security"
    if any(_contains_term(identity, term) for term in ("tls", "tls13", "tls 1.3")):
        return "authenticated_key_exchange"
    for archetype, terms in ARCHETYPE_TERMS:
        if any(_contains_term(haystack, term) for term in terms):
            return archetype
    if "diffie-hellman" in haystack or "^" in haystack:
        return "authenticated_key_exchange"
    if "symmetric-encryption" in haystack or "senc(" in haystack:
        return "symmetric_key_protocol"
    if "asymmetric-encryption" in haystack or "aenc(" in haystack:
        return "public_key_protocol"
    return "generic_symbolic_protocol"


def _roles(rule_names: Sequence[str], text: str) -> list[str]:
    found: set[str] = set()
    for raw in re.findall(r"\$([A-Za-z][A-Za-z0-9_]*)", text):
        key = raw.lower()
        if key in ROLE_HINTS:
            found.add(ROLE_HINTS[key])
    for name in rule_names:
        for raw in re.split(r"[^A-Za-z0-9]+", name):
            key = raw.lower()
            if key in ROLE_HINTS:
                found.add(ROLE_HINTS[key])
    # Avoid double-counting aliases for the same conventional endpoint.
    for aliases in (("A", "Alice", "Initiator"), ("B", "Bob", "Responder"), ("S", "Server")):
        present = [item for item in aliases if item in found]
        if len(present) > 1:
            keep = present[-1]
            found.difference_update(present)
            found.add(keep)
    return sorted(found)


def _balanced_delimiters(text: str) -> tuple[bool, str | None]:
    cleaned = _without_comments(text)
    stack: list[str] = []
    pairs = {")": "(", "]": "[", "}": "{"}
    quote: str | None = None
    for char in cleaned:
        if quote:
            if char == quote:
                quote = None
            continue
        if char == '"':
            quote = char
        elif char in "([{":
            stack.append(char)
        elif char in ")]}":
            if not stack or stack.pop() != pairs[char]:
                return False, f"unexpected closing delimiter {char}"
    if quote:
        return False, "unterminated double-quoted formula"
    if stack:
        return False, f"unclosed delimiter {stack[-1]}"
    return True, None


def _runtime_evidence(path: Path, text: str) -> dict[str, Any]:
    proof_candidates = [path.with_suffix(".proof"), Path(str(path) + ".proof")]
    stem = path.stem
    log_candidates = [path.with_name(stem + "_log.txt")]
    if stem.lower().endswith("_dependencygraph"):
        log_candidates.append(path.with_name(stem[: -len("_DependencyGraph")] + "_log.txt"))
    evidence_artifact = next(
        (item for item in (*proof_candidates, *log_candidates) if item.is_file()), None
    )
    evidence_text = text
    if evidence_artifact and evidence_artifact.suffix.lower() in {".txt", ".log"}:
        evidence_text += "\n" + _read_text(evidence_artifact)
    lowered = evidence_text.lower()
    successful_wf = "all wellformedness checks were successful" in lowered
    has_summary = "summary of summaries" in lowered or "analysis completed" in lowered
    verified = bool(re.search(r"(?im)^\s*[^\n:]+\s*:\s*verified\b", evidence_text))
    falsified = bool(re.search(r"(?im)^\s*[^\n:]+\s*:\s*falsified\b", evidence_text))
    if evidence_artifact or has_summary or verified or falsified:
        level = "V4_upstream_analyzed"
    elif successful_wf:
        level = "V2_upstream_wellformed"
    else:
        level = "V0_not_run"
    if verified and falsified:
        outcome = "mixed_verified_and_falsified"
    elif falsified:
        outcome = "falsified_or_attack_found"
    elif verified:
        outcome = "verified"
    else:
        outcome = "unknown"
    return {
        "local_tamarin_level": "not_run",
        "local_tamarin_outcome": "unknown",
        "upstream_evidence_level": level,
        "upstream_outcome": outcome,
        "proof_artifact": str(evidence_artifact) if evidence_artifact else None,
        "evidence_basis": [
            item for item, present in (
                ("sibling_proof_or_log_artifact", bool(evidence_artifact)),
                ("embedded_wellformedness_summary", successful_wf),
                ("embedded_analysis_summary", has_summary),
                ("embedded_verified_result", verified),
                ("embedded_falsified_result", falsified),
            ) if present
        ],
    }


def discover_source_models(
    root: Path,
    *,
    source_specs: Sequence[SourceSpec] | None = None,
    max_file_bytes: int = DEFAULT_MAX_FILE_BYTES,
) -> tuple[list[SourceModel], dict[str, int]]:
    """Reproduce the active index's project-level normalized deduplication."""
    root = root.resolve()
    specs = list(source_specs or _default_sources(root))
    primary: dict[str, SourceModel] = {}
    aliases: dict[str, list[str]] = defaultdict(list)
    skipped = Counter()
    for path, spec in _candidate_files(specs):
        try:
            if path.stat().st_size > max_file_bytes:
                skipped["over_size_limit"] += 1
                continue
        except OSError:
            skipped["stat_error"] += 1
            continue
        text = _read_text(path)
        digest = _sha(_normalize(text))
        relative = path.resolve().relative_to(root).as_posix()
        if digest in primary:
            aliases[digest].append(relative)
            skipped["duplicate_file"] += 1
            continue
        primary[digest] = SourceModel(
            path=path.resolve(), relative_path=relative, spec=spec, text=text,
            source_sha256=_sha(text), aliases=(),
        )
    models = [
        SourceModel(
            path=item.path, relative_path=item.relative_path, spec=item.spec,
            text=item.text, source_sha256=item.source_sha256,
            aliases=tuple(sorted(aliases[digest])),
        )
        for digest, item in primary.items()
    ]
    return models, dict(skipped)


def classify_model(source: SourceModel, chunk_ids: Sequence[str] = ()) -> tuple[dict[str, Any], list[dict[str, str]]]:
    text = source.text
    uncommented = _without_comments(text)
    blocks = _top_level_blocks(text)
    theory_match = re.search(r"(?im)^\s*(?:diff)?theory\s+([^\s]+)", uncommented)
    theory_name = theory_match.group(1) if theory_match else source.path.stem
    rules: list[dict[str, Any]] = []
    lemmas: list[dict[str, Any]] = []
    fact_arities: dict[str, set[int]] = defaultdict(set)
    producers: dict[str, set[str]] = defaultdict(set)
    consumers: dict[str, set[str]] = defaultdict(set)
    action_sources: dict[str, set[str]] = defaultdict(set)
    unresolved_action_refs: set[str] = set()

    for kind, block in blocks:
        if kind == "rule":
            name = _decl_name(block, kind)
            segments = _rule_segments(block)
            premises: list[tuple[str, int]] = []
            actions: list[tuple[str, int]] = []
            conclusions: list[tuple[str, int]] = []
            if segments:
                premises = _fact_calls(segments[0])
                actions = _fact_calls(segments[1])
                conclusions = _fact_calls(segments[2])
            for fact, arity in premises + actions + conclusions:
                fact_arities[fact].add(arity)
            for fact, _ in premises:
                if fact not in SYSTEM_FACTS:
                    consumers[fact].add(name)
            for fact, _ in conclusions:
                if fact not in SYSTEM_FACTS:
                    producers[fact].add(name)
            for fact, _ in actions:
                action_sources[fact].add(name)
            rules.append({
                "name": name,
                "subtype": _rule_subtype(name, block),
                "premise_facts": sorted({fact for fact, _ in premises}),
                "action_facts": sorted({fact for fact, _ in actions}),
                "conclusion_facts": sorted({fact for fact, _ in conclusions}),
            })
        elif kind == "lemma":
            name = _decl_name(block, kind)
            families, labels = _infer_properties(f"{name} {block}")
            refs = sorted({fact for fact, _ in _fact_calls(block) if fact not in SYSTEM_FACTS})
            lemmas.append({
                "name": name,
                "trace_quantifier": "exists-trace" if "exists-trace" in block.lower() else "all-traces",
                "formula_shape": _lemma_shape(name, block),
                "property_families": families,
                "property_labels": labels,
                "action_fact_references": refs,
                "attributes": re.findall(r"\[([^\]]+)\]", block.split("\n", 2)[0]),
            })

    dependencies: list[dict[str, str]] = []
    # Use fact/action nodes rather than producer×consumer Cartesian products.
    # This is lossless for reachability and remains linear for large state
    # machines where hundreds of rules share one persistent state fact.
    for fact in sorted(set(producers).union(consumers)):
        for producer in sorted(producers[fact]):
            dependencies.append({
                "relation": "produces_fact", "from_node": f"rule:{producer}",
                "to_node": f"fact:{fact}", "symbol": fact,
            })
        for consumer in sorted(consumers[fact]):
            dependencies.append({
                "relation": "consumes_fact", "from_node": f"fact:{fact}",
                "to_node": f"rule:{consumer}", "symbol": fact,
            })
    for fact, rules_for_action in sorted(action_sources.items()):
        for rule in sorted(rules_for_action):
            dependencies.append({
                "relation": "emits_action", "from_node": f"rule:{rule}",
                "to_node": f"action:{fact}", "symbol": fact,
            })
    for lemma in lemmas:
        for fact in lemma["action_fact_references"]:
            if fact in action_sources:
                dependencies.append({
                    "relation": "supports_lemma", "from_node": f"action:{fact}",
                    "to_node": f"lemma:{lemma['name']}", "symbol": fact,
                })
            else:
                unresolved_action_refs.add(fact)

    property_families, property_labels = _infer_properties(text)
    lemma_families = {family for lemma in lemmas for family in lemma["property_families"]}
    lemma_labels = {label for lemma in lemmas for label in lemma["property_labels"]}
    property_families = sorted(set(property_families).union(lemma_families))
    property_labels = sorted(set(property_labels).union(lemma_labels))
    crypto = _infer_named_terms_bounded(text, CRYPTO_TERMS)
    attacker = _infer_named_terms_bounded(text, ATTACKER_TERMS)
    if ("In(" in text or "In (" in text) and ("Out(" in text or "Out (" in text):
        attacker = sorted(set(attacker).union({"dolev_yao", "active_network"}))
    normalized_threat_text = re.sub(r"[_-]+", " ", text.lower())
    reveal_caps = sorted({
        term for term, needles in {
            "long_term_key_reveal": ("ltk reveal", "reveal ltk", "longterm", "long term key reveal"),
            "ephemeral_key_reveal": ("ephk reveal", "reveal eph", "ephemeral"),
            "session_key_reveal": ("sessionkey reveal", "reveal session", "session key leak"),
            "state_corruption": ("corrupt", "compromise", "revealstate", "reveal state"),
        }.items() if any(needle in normalized_threat_text for needle in needles)
    })

    rule_names = [rule["name"] for rule in rules]
    roles = _roles(rule_names, text)
    trusted_roles = sorted(role for role in roles if role in {"Server", "KDC", "CA", "Issuer"})
    if trusted_roles:
        topology = "mediated_multi_party" if len(roles) >= 3 else "trusted_party_mediated"
    elif len(roles) >= 3:
        topology = "multi_party"
    elif len(roles) == 2:
        topology = "two_party"
    elif len(roles) == 1:
        topology = "single_explicit_role"
    else:
        topology = "roles_not_explicit"

    line_count = len(text.splitlines())
    functions = sorted(set(re.findall(r"(?m)\b([A-Za-z][A-Za-z0-9_]*)\s*/\s*\d+", uncommented)))
    builtins: list[str] = []
    for match in re.finditer(r"(?im)^\s*builtins\s*:\s*([^\n]+)", uncommented):
        builtins.extend(item.strip() for item in match.group(1).split(",") if item.strip())
    includes = re.findall(r"(?im)^\s*#include\s+[\"<]([^\">]+)", uncommented)
    balanced, delimiter_error = _balanced_delimiters(text)
    is_include_pointer = bool(re.fullmatch(r"\s*(?:\.\.?[/\\])+[^\r\n]+\.spthy\s*", text, re.IGNORECASE))
    fragment_directories = ("/include/", "/parts/", "/common/", "/profiles/")
    include_test_fragment = theory_match is None and any(
        marker in source.relative_path.lower() for marker in fragment_directories
    )
    is_fragment = source.path.name.lower().endswith(".inc") or is_include_pointer or include_test_fragment
    wrapper_ok = is_fragment or bool(
        theory_match and re.search(r"(?i)\bbegin\b", uncommented[theory_match.end():])
        and re.search(r"(?im)^\s*end\s*$", uncommented)
    )
    rules_with_unparsed_arrow = sum(1 for rule_kind, block in blocks if rule_kind == "rule" and not _rule_segments(block))
    arity_conflicts = {fact: sorted(values) for fact, values in fact_arities.items() if len(values) > 1}
    hard_errors: list[str] = []
    warnings: list[str] = []
    if not wrapper_ok:
        hard_errors.append("missing theory/begin/end wrapper")
    if not balanced and delimiter_error == "unterminated double-quoted formula":
        warnings.append(delimiter_error)
    elif not balanced:
        hard_errors.append(delimiter_error or "unbalanced delimiters")
    if rules_with_unparsed_arrow:
        warnings.append(f"{rules_with_unparsed_arrow} rule blocks lack a recognizable transition arrow")
    if arity_conflicts:
        warnings.append(f"{len(arity_conflicts)} fact names appear with multiple arities")
    if unresolved_action_refs:
        warnings.append(f"{len(unresolved_action_refs)} lemma facts have no local action producer")
    if includes and unresolved_action_refs:
        warnings.append("some unresolved symbols may be supplied by included fragments")
    static_status = "fail" if hard_errors else "warning" if warnings else "pass"

    quality = _quality_for_path(source.path, source.spec.quality)
    group, variant_type = _variant(source.relative_path)
    theory_group = _slug(theory_name)
    if theory_group not in {"unknown", "anonymous", "main", "model", "example", "typing"}:
        # Official repositories often mirror the same analyzed theory under
        # examples/, regression/, and fast-tests/.  Group by semantic theory
        # identity so these copies compete for one retrieval slot.
        group = _slug(f"{source.spec.source_family}/{theory_group}")
    capabilities = {"interpretation"}
    task_subtypes: set[str] = set()
    if "#ifdef" in text.lower() or "#if defined" in text.lower():
        variant_type = "multi_configuration"
        capabilities.add("transformation")
        capabilities.add("correction")
        task_subtypes.add("transformation_preprocessor_configuration")
    if quality == "negative_syntax_example" or variant_type in {"negative", "attack", "failed_fix"}:
        capabilities.add("correction")
        task_subtypes.add("correction_negative_example")
    elif variant_type == "multi_configuration":
        task_subtypes.add("configuration_aware_interpretation")
    else:
        capabilities.add("generation")
        task_subtypes.add("generation_complete_model" if not is_fragment else "completion_fragment")
        if variant_type == "fixed":
            capabilities.update({"correction", "transformation"})
            task_subtypes.add("correction_fixed_reference")
    if is_fragment:
        capabilities.add("completion")
        task_subtypes.add("completion_include_or_hidden_fragment")
    if quality == "regression_example":
        capabilities.add("correction")
        task_subtypes.add("correction_regression_case")
    if any(kind == "process" for kind, _ in blocks) or theory_name.lower().startswith("diff"):
        capabilities.add("transformation")
        task_subtypes.add("transformation_process_or_diff_model")
    if lemmas:
        capabilities.add("completion")
        task_subtypes.add("completion_lemma")
    if rules:
        task_subtypes.add("completion_rule")

    runtime = _runtime_evidence(source.path, text)
    negative = (
        quality == "negative_syntax_example"
        or variant_type in {"negative", "attack", "failed_fix"}
        or static_status == "fail"
        or runtime["upstream_outcome"] in {"falsified_or_attack_found", "mixed_verified_and_falsified"}
    )
    if negative:
        capabilities.discard("generation")
        capabilities.add("correction")
        task_subtypes.add("correction_negative_or_attack_example")
    if negative:
        retrieval_tier = "T4_negative_or_invalid"
    elif runtime["upstream_evidence_level"] == "V4_upstream_analyzed":
        retrieval_tier = "T1_analyzed_reference"
    elif source.spec.source_tier in {
        "official_verified", "community_verified", "benchmark",
        "peer_reviewed_artifact", "research_artifact",
    }:
        retrieval_tier = "T2_trusted_unreproduced"
    else:
        retrieval_tier = "T3_teaching_or_unverified"

    trusted_for_generation = (
        not negative
        and variant_type != "multi_configuration"
        and retrieval_tier in {"T1_analyzed_reference", "T2_trusted_unreproduced"}
    )
    model_id = f"tm_{source.source_sha256[:24]}"
    model = {
        "schema_version": SCHEMA_VERSION,
        "model_id": model_id,
        "theory_name": theory_name,
        "source_path": source.relative_path,
        "absolute_path": str(source.path),
        "source_sha256": source.source_sha256,
        "aliases": list(source.aliases),
        "source": {
            "tier": source.spec.source_tier,
            "family": source.spec.source_family,
            "url": source.spec.source_url,
            "license": source.spec.license_id,
            "quality_label": quality,
        },
        "retrieval": {
            "tier": retrieval_tier,
            "trusted_for_generation": trusted_for_generation,
            "capabilities": sorted(capabilities),
            "task_subtypes": sorted(task_subtypes),
            "chunk_ids": sorted(chunk_ids),
            "chunk_count": len(chunk_ids),
        },
        "structure": {
            "artifact_class": "include_pointer" if is_include_pointer else "fragment" if is_fragment else "complete_theory",
            "top_level_kinds": dict(sorted(Counter(kind for kind, _ in blocks).items())),
            "rule_count": len(rules), "lemma_count": len(lemmas),
            "restriction_count": sum(kind == "restriction" for kind, _ in blocks),
            "equation_section_count": sum(kind == "equations" for kind, _ in blocks),
            "process_count": sum(kind == "process" for kind, _ in blocks),
            "rule_subtypes": dict(sorted(Counter(rule["subtype"] for rule in rules).items())),
            "rules": rules,
            "lemmas": lemmas,
        },
        "security_properties": {
            "families": property_families, "labels": property_labels,
            "formula_shapes": sorted({lemma["formula_shape"] for lemma in lemmas}),
        },
        "threat_model": {
            "models": attacker or ["not_explicit"],
            "network_control": "active_dolev_yao" if "dolev_yao" in attacker else "not_explicit",
            "reveal_capabilities": reveal_caps,
            "reveal_timing": "model_specific_or_not_explicit",
            "corruption_scope": "state_or_key_compromise" if reveal_caps else "not_explicit",
        },
        "cryptography": {
            "primitives": crypto,
            "builtins": sorted(set(builtins)),
            "declared_functions": functions,
            "has_custom_equations": any(kind == "equations" for kind, _ in blocks),
        },
        "protocol": {
            "archetype": _infer_archetype(source.relative_path, theory_name, text),
            "topology": topology,
            "roles": roles,
            "role_count_heuristic": len(roles),
            "trusted_third_party_roles": trusted_roles,
            "message_send_count": sum("Out" in rule["conclusion_facts"] for rule in rules),
            "message_receive_count": sum("In" in rule["premise_facts"] for rule in rules),
            "stateful": any(any(fact not in SYSTEM_FACTS for fact in rule["premise_facts"] + rule["conclusion_facts"]) for rule in rules),
        },
        "dependencies": {
            "produced_facts": sorted(producers), "consumed_facts": sorted(consumers),
            "action_facts": sorted(action_sources), "include_files": includes,
            "edge_count": len(dependencies),
            "unresolved_lemma_action_facts": sorted(unresolved_action_refs),
        },
        "variant": {"group_id": group, "type": variant_type},
        "complexity": {
            "line_count": line_count, "character_count": len(text),
            "rule_count": len(rules), "lemma_count": len(lemmas),
            "restriction_count": sum(kind == "restriction" for kind, _ in blocks),
            "dependency_edge_count": len(dependencies),
            "context_band": "small" if len(text) <= 8000 else "medium" if len(text) <= 30000 else "large",
        },
        "validation": {
            "static_status": static_status,
            "static_checks_are_not_tamarin_parse_results": True,
            "hard_errors": hard_errors, "warnings": warnings,
            "theory_wrapper_ok_or_fragment": wrapper_ok,
            "balanced_delimiters": balanced,
            "unparsed_rule_blocks": rules_with_unparsed_arrow,
            "fact_arity_conflicts": arity_conflicts,
            **runtime,
        },
    }
    return model, dependencies


def _classify_job(job: tuple[SourceModel, tuple[str, ...]]) -> tuple[dict[str, Any], list[dict[str, str]]]:
    return classify_model(job[0], job[1])


def _chunk_map(index_path: Path) -> dict[str, list[str]]:
    if not index_path.is_file():
        return {}
    connection = sqlite3.connect(index_path)
    try:
        result: dict[str, list[str]] = defaultdict(list)
        for source_path, chunk_id in connection.execute("SELECT source_path, chunk_id FROM chunks"):
            result[source_path].append(chunk_id)
        return dict(result)
    finally:
        connection.close()


def _write_catalog_sqlite(path: Path, models: Sequence[Mapping[str, Any]], edges: Sequence[Mapping[str, str]]) -> None:
    if path.exists():
        path.unlink()
    connection = sqlite3.connect(path)
    try:
        connection.executescript(
            """
            CREATE TABLE models (
              model_id TEXT PRIMARY KEY, theory_name TEXT, source_path TEXT,
              source_family TEXT, source_tier TEXT, license_id TEXT, quality TEXT,
              retrieval_tier TEXT, trusted_for_generation INTEGER,
              capabilities TEXT, task_subtypes TEXT, artifact_class TEXT,
              property_families TEXT, property_labels TEXT, formula_shapes TEXT,
              attacker_models TEXT, reveal_capabilities TEXT, crypto_primitives TEXT,
              protocol_archetype TEXT, topology TEXT, roles TEXT,
              variant_group TEXT, variant_type TEXT, static_status TEXT,
              upstream_evidence_level TEXT, upstream_outcome TEXT,
              line_count INTEGER, rule_count INTEGER, lemma_count INTEGER,
              chunk_count INTEGER, metadata_json TEXT NOT NULL
            );
            CREATE VIRTUAL TABLE models_fts USING fts5(
              model_id UNINDEXED, theory_name, source_path, property_labels,
              crypto_primitives, protocol_archetype, roles,
              tokenize='unicode61 remove_diacritics 2'
            );
            CREATE TABLE dependency_edges (
              model_id TEXT, relation TEXT, from_node TEXT, to_node TEXT, symbol TEXT
            );
            CREATE INDEX models_family ON models(source_family);
            CREATE INDEX models_trusted ON models(trusted_for_generation, retrieval_tier);
            CREATE INDEX models_protocol ON models(protocol_archetype);
            CREATE INDEX models_variant ON models(variant_group);
            CREATE INDEX edges_model ON dependency_edges(model_id);
            CREATE INDEX edges_symbol ON dependency_edges(symbol);
            """
        )
        for model in models:
            source = model["source"]
            retrieval = model["retrieval"]
            structure = model["structure"]
            security = model["security_properties"]
            threat = model["threat_model"]
            crypto = model["cryptography"]
            protocol = model["protocol"]
            variant = model["variant"]
            validation = model["validation"]
            complexity = model["complexity"]
            row = (
                model["model_id"], model["theory_name"], model["source_path"],
                source["family"], source["tier"], source["license"], source["quality_label"],
                retrieval["tier"], int(retrieval["trusted_for_generation"]),
                _json(retrieval["capabilities"]), _json(retrieval["task_subtypes"]),
                structure["artifact_class"], _json(security["families"]),
                _json(security["labels"]), _json(security["formula_shapes"]),
                _json(threat["models"]), _json(threat["reveal_capabilities"]),
                _json(crypto["primitives"]), protocol["archetype"], protocol["topology"],
                _json(protocol["roles"]), variant["group_id"], variant["type"],
                validation["static_status"], validation["upstream_evidence_level"],
                validation["upstream_outcome"], complexity["line_count"],
                complexity["rule_count"], complexity["lemma_count"],
                retrieval["chunk_count"], _json(model),
            )
            connection.execute("INSERT INTO models VALUES (" + ",".join("?" for _ in row) + ")", row)
            connection.execute(
                "INSERT INTO models_fts VALUES (?,?,?,?,?,?,?)",
                (model["model_id"], model["theory_name"], model["source_path"],
                 " ".join(security["labels"]), " ".join(crypto["primitives"]),
                 protocol["archetype"], " ".join(protocol["roles"])),
            )
        connection.executemany(
            "INSERT INTO dependency_edges VALUES (:model_id,:relation,:from_node,:to_node,:symbol)",
            edges,
        )
        connection.commit()
    finally:
        connection.close()


def _count_nested(models: Sequence[Mapping[str, Any]], path: Sequence[str]) -> dict[str, int]:
    counter: Counter[str] = Counter()
    for model in models:
        value: Any = model
        for part in path:
            value = value[part]
        if isinstance(value, list):
            counter.update(value)
        else:
            counter[str(value)] += 1
    return dict(sorted(counter.items()))


def build_model_catalog(
    root: Path,
    output_dir: Path | None = None,
    *,
    source_specs: Sequence[SourceSpec] | None = None,
    max_file_bytes: int = DEFAULT_MAX_FILE_BYTES,
    jobs: int = 1,
) -> dict[str, Any]:
    started = time.perf_counter()
    root = root.resolve()
    output = (output_dir or root / "knowledge_base/active").resolve()
    output.mkdir(parents=True, exist_ok=True)
    sources, skipped = discover_source_models(root, source_specs=source_specs, max_file_bytes=max_file_bytes)
    chunks = _chunk_map(output / "tamarin_rag.sqlite3")
    models: list[dict[str, Any]] = []
    all_edges: list[dict[str, str]] = []
    work = [(source, tuple(chunks.get(source.relative_path, ()))) for source in sources]
    if jobs > 1:
        with ProcessPoolExecutor(max_workers=max(1, jobs)) as executor:
            classified = executor.map(_classify_job, work, chunksize=4)
            results = list(classified)
    else:
        results = [_classify_job(job) for job in work]
    for model, edges in results:
        models.append(model)
        all_edges.extend({"model_id": model["model_id"], **edge} for edge in edges)
    models.sort(key=lambda item: item["source_path"].lower())
    all_edges.sort(key=lambda item: (item["model_id"], item["relation"], item["from_node"], item["to_node"], item["symbol"]))

    (output / "models.jsonl").write_text(
        "".join(json.dumps(model, ensure_ascii=False) + "\n" for model in models), encoding="utf-8"
    )
    (output / "dependency_edges.jsonl").write_text(
        "".join(json.dumps(edge, ensure_ascii=False) + "\n" for edge in all_edges), encoding="utf-8"
    )
    _write_catalog_sqlite(output / "model_catalog.sqlite3", models, all_edges)

    total = len(models)
    static_counts = _count_nested(models, ("validation", "static_status"))
    coverage = {
        "linked_to_chunk_index": sum(bool(model["retrieval"]["chunk_ids"]) for model in models),
        "has_rules": sum(model["structure"]["rule_count"] > 0 for model in models),
        "has_lemmas": sum(model["structure"]["lemma_count"] > 0 for model in models),
        "has_property_label": sum(bool(model["security_properties"]["labels"]) for model in models),
        "has_crypto_primitive": sum(bool(model["cryptography"]["primitives"]) for model in models),
        "has_explicit_role": sum(bool(model["protocol"]["roles"]) for model in models),
        "has_dependency_edge": sum(model["dependencies"]["edge_count"] > 0 for model in models),
        "has_upstream_analysis_evidence": sum(
            model["validation"]["upstream_evidence_level"] == "V4_upstream_analyzed" for model in models
        ),
        "trusted_for_generation": sum(model["retrieval"]["trusted_for_generation"] for model in models),
    }
    summary = {
        "schema_version": SCHEMA_VERSION,
        "built_at": datetime.now(timezone.utc).isoformat(),
        "build_seconds": round(time.perf_counter() - started, 3),
        "build_jobs": max(1, jobs),
        "method": "model-first faceted catalog plus chunk-level structural retrieval",
        "counts": {
            "models": total, "dependency_edges": len(all_edges), "skipped": skipped,
            "source_families": _count_nested(models, ("source", "family")),
            "retrieval_tiers": _count_nested(models, ("retrieval", "tier")),
            "capabilities": _count_nested(models, ("retrieval", "capabilities")),
            "artifact_classes": _count_nested(models, ("structure", "artifact_class")),
            "property_families": _count_nested(models, ("security_properties", "families")),
            "crypto_primitives": _count_nested(models, ("cryptography", "primitives")),
            "threat_models": _count_nested(models, ("threat_model", "models")),
            "protocol_archetypes": _count_nested(models, ("protocol", "archetype")),
            "topologies": _count_nested(models, ("protocol", "topology")),
            "variant_types": _count_nested(models, ("variant", "type")),
            "static_status": static_counts,
            "upstream_evidence_levels": _count_nested(models, ("validation", "upstream_evidence_level")),
        },
        "coverage": {
            key: {"count": value, "rate": round(value / total, 6) if total else 0.0}
            for key, value in coverage.items()
        },
        "validation_semantics": {
            "static_status": "heuristic structural lint only; never a Tamarin parse/proof claim",
            "local_tamarin_level": "actual local checker result; currently not_run unless imported later",
            "upstream_evidence_level": "proof artifact or embedded upstream output; not locally reproduced",
        },
        "artifacts": {
            "models": "models.jsonl", "dependencies": "dependency_edges.jsonl",
            "sqlite": "model_catalog.sqlite3", "taxonomy": "model_taxonomy.json",
        },
    }
    taxonomy = {
        "schema_version": SCHEMA_VERSION,
        "classification_order": [
            "validation_and_retrieval_tier", "task_capability", "artifact_and_structural_kind",
            "exact_security_property", "threat_and_reveal_model", "cryptographic_theory",
            "protocol_archetype_and_topology", "fact_and_lemma_dependencies",
            "variant_group", "complexity_and_context_cost", "provenance_and_license",
        ],
        "validation_levels": {
            "V0_not_run": "No Tamarin runtime evidence.",
            "V0_static_invalid": "Static lint found a definite structural problem; still not a Tamarin result.",
            "V1_parse_ok": "Reserved for a successful Tamarin parser run.",
            "V2_wellformed": "Reserved for successful Tamarin well-formedness checks.",
            "V3_executable": "Reserved for a verified reachability/executability witness.",
            "V4_analyzed": "All requested lemmas analyzed by Tamarin.",
            "V5_reproduced": "Pinned-version result reproduced in this project.",
        },
        "retrieval_policy": {
            "default_allow": ["T1_analyzed_reference", "T2_trusted_unreproduced"],
            "explicit_opt_in": ["T3_teaching_or_unverified", "T4_negative_or_invalid"],
            "default_deny": [
                "T3_teaching_or_unverified",
                "T4_negative_or_invalid",
            ],
            "pipeline": ["hard filters at model level", "model-level FTS/BM25 recall", "chunk-level retrieval", "rerank and source/variant diversity"],
        },
        "property_families": PROPERTY_FAMILIES,
        "attacker_terms": {key: list(value) for key, value in ATTACKER_TERMS.items()},
        "crypto_terms": {key: list(value) for key, value in CRYPTO_TERMS.items()},
        "protocol_archetypes": [name for name, _ in ARCHETYPE_TERMS] + [
            "symmetric_key_protocol", "public_key_protocol", "generic_symbolic_protocol"
        ],
    }
    (output / "model_catalog_summary.json").write_text(
        json.dumps(summary, ensure_ascii=False, indent=2), encoding="utf-8"
    )
    (output / "model_taxonomy.json").write_text(
        json.dumps(taxonomy, ensure_ascii=False, indent=2), encoding="utf-8"
    )
    return summary


def _fts_query(query: str) -> str:
    terms = [token.lower() for token in re.findall(r"[A-Za-z][A-Za-z0-9_.-]{1,}", query)]
    return " OR ".join(f'"{term}"' for term in dict.fromkeys(terms[:40]))


def retrieve_models(
    index_path: Path,
    query: str,
    *,
    capabilities: Sequence[str] = (),
    property_families: Sequence[str] = (),
    property_labels: Sequence[str] = (),
    attacker_models: Sequence[str] = (),
    crypto_primitives: Sequence[str] = (),
    protocol_archetypes: Sequence[str] = (),
    artifact_classes: Sequence[str] = ("complete_theory",),
    trusted_only: bool = True,
    top_k: int = 12,
) -> list[dict[str, Any]]:
    """Retrieve model candidates with hard filters before metadata reranking."""
    connection = sqlite3.connect(index_path)
    connection.row_factory = sqlite3.Row
    try:
        match = _fts_query(query)
        if match:
            rows = connection.execute(
                """SELECT m.*, bm25(models_fts,0.0,1.4,0.8,1.0,0.8,0.8,0.5) AS lexical
                   FROM models_fts JOIN models m USING(model_id)
                   WHERE models_fts MATCH ? ORDER BY lexical LIMIT 500""", (match,)
            ).fetchall()
        else:
            rows = connection.execute("SELECT m.*, 0.0 AS lexical FROM models m LIMIT 500").fetchall()
    finally:
        connection.close()
    wanted = {
        "capabilities": set(capabilities), "property_families": {item.upper() for item in property_families},
        "property_labels": {item.lower() for item in property_labels}, "attacker_models": set(attacker_models),
        "crypto_primitives": set(crypto_primitives), "protocol_archetypes": set(protocol_archetypes),
        "artifact_classes": set(artifact_classes),
    }
    selected: list[tuple[float, dict[str, Any]]] = []
    for row in rows:
        model = json.loads(row["metadata_json"])
        retrieval = model["retrieval"]
        if trusted_only and not retrieval["trusted_for_generation"]:
            continue
        if wanted["artifact_classes"] and model["structure"]["artifact_class"] not in wanted["artifact_classes"]:
            continue
        facets = {
            "capabilities": set(retrieval["capabilities"]),
            "property_families": set(model["security_properties"]["families"]),
            "property_labels": {item.lower() for item in model["security_properties"]["labels"]},
            "attacker_models": set(model["threat_model"]["models"]),
            "crypto_primitives": set(model["cryptography"]["primitives"]),
            "protocol_archetypes": {model["protocol"]["archetype"]},
        }
        if any(wanted[key] and not wanted[key].issubset(facets[key]) for key in facets):
            continue
        correction_search = "correction" in wanted["capabilities"]
        if correction_search and retrieval["tier"] == "T4_negative_or_invalid":
            tier_bonus = 8.0
        else:
            tier_bonus = {"T1_analyzed_reference": 5.0, "T2_trusted_unreproduced": 3.0, "T3_teaching_or_unverified": 1.0}.get(retrieval["tier"], -10.0)
        score = -float(row["lexical"] or 0.0) + tier_bonus
        score += 2.0 * sum(len(wanted[key].intersection(facets[key])) for key in facets)
        model["model_retrieval_score"] = round(score, 6)
        selected.append((score, model))
    selected.sort(key=lambda pair: (-pair[0], pair[1]["model_id"]))
    result: list[dict[str, Any]] = []
    per_group_limit = 3 if "correction" in wanted["capabilities"] else 1
    seen_variants: Counter[str] = Counter()
    for _, model in selected:
        group = model["variant"]["group_id"]
        if seen_variants[group] >= per_group_limit:
            continue
        result.append(model)
        seen_variants[group] += 1
        if len(result) >= max(1, min(top_k, 50)):
            break
    return result


__all__ = [
    "SCHEMA_VERSION", "SourceModel", "build_model_catalog", "classify_model",
    "discover_source_models", "retrieve_models",
]

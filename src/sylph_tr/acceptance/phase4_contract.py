"""Shared integrity primitives for the Phase-4 repair benchmark.

The benchmark builder and production RAG governance must use the same
fingerprints.  Keeping the implementation here prevents a benchmark source
from being normalized one way during freezing and another way at retrieval
time.
"""

from __future__ import annotations

import hashlib
import json
from pathlib import Path
import re
from typing import Any, Iterable, Mapping

import yaml

from sylph_tr.evaluation.semantic import Fact
from sylph_tr.evaluation.semantic import parse_semantic_model


def canonical_json(value: Any) -> str:
    return json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":"))


def sha256_text(value: str) -> str:
    return hashlib.sha256(value.encode("utf-8")).hexdigest()


def _strip_comments(source: str) -> str:
    source = re.sub(r"/\*.*?\*/", " ", source, flags=re.DOTALL)
    return re.sub(r"(?m)//.*$", " ", source)


def _alpha_normalized(value: str) -> str:
    """Normalize whitespace and user-chosen fresh/public variable names."""

    compact = re.sub(r"\s+", "", value)
    aliases: dict[str, str] = {}

    def replace(match: re.Match[str]) -> str:
        token = match.group(0)
        if token not in aliases:
            prefix = "fresh" if token.startswith("~") else "public"
            aliases[token] = f"{prefix}{sum(key.startswith(token[0]) for key in aliases)}"
        return aliases[token]

    return re.sub(r"[~$][A-Za-z][A-Za-z0-9_]*", replace, compact)


def _fact_ast(fact: Fact) -> dict[str, Any]:
    return {
        "name": fact.name,
        "persistent": fact.persistent,
        "arguments": [_alpha_normalized(value) for value in fact.arguments],
    }


def normalized_tamarin_ast(source: str) -> dict[str, Any]:
    """Return a deterministic AST-lite representation of a Tamarin artifact.

    It intentionally drops theory/rule/lemma display names while retaining
    declarations, fact flow, action interfaces, equations, and formulas.  This
    catches whitespace/comment copies and identifier-only rewrites without
    pretending to implement Tamarin's complete parser.
    """

    stripped = _strip_comments(source)
    model = parse_semantic_model([stripped])
    rules = [
        {
            "premises": [_fact_ast(fact) for fact in rule.premises],
            "actions": [_fact_ast(fact) for fact in rule.actions],
            "conclusions": [_fact_ast(fact) for fact in rule.conclusions],
        }
        for rule in model.rules
    ]
    lemma_blocks = re.findall(
        r"(?ims)^\s*lemma\s+[^:\n]+:\s*(.*?)"
        r"(?=^\s*(?:lemma|rule|restriction|equations|end)\b|\Z)",
        stripped,
    )
    lemmas = []
    for block in lemma_blocks:
        formulas = re.findall(r'"(.*?)"', block, flags=re.DOTALL)
        lemmas.append({
            "trace_quantifier": (
                "exists-trace" if re.search(r"\bexists-trace\b", block)
                else "all-traces"
            ),
            "formula": _alpha_normalized(formulas[0] if formulas else block),
        })
    declarations: dict[str, list[str]] = {}
    for name in ("builtins", "functions", "equations", "restrictions"):
        values = re.findall(
            rf"(?im)^\s*{name}\s*:\s*([^\r\n]+)", stripped
        )
        declarations[name] = sorted(_alpha_normalized(value) for value in values)
    return {
        "declarations": declarations,
        "rules": sorted(rules, key=canonical_json),
        "lemmas": sorted(lemmas, key=canonical_json),
    }


def normalized_artifact_payload(path: Path) -> str:
    text = path.read_text(encoding="utf-8")
    if path.suffix.lower() in {".yaml", ".yml"}:
        return canonical_json(yaml.safe_load(text))
    if path.name.endswith((".spthy", ".spthy.inc")):
        return canonical_json(normalized_tamarin_ast(text))
    return re.sub(r"\s+", " ", _strip_comments(text)).strip()


def normalized_artifact_sha256(path: Path) -> str:
    return sha256_text(normalized_artifact_payload(path))


def benchmark_artifact_fingerprints(
    dataset: Mapping[str, Any],
) -> tuple[set[str], set[str], set[str]]:
    exact: set[str] = set()
    normalized: set[str] = set()
    paths: set[str] = set()
    for task in dataset.get("tasks", []):
        if not isinstance(task, Mapping):
            continue
        reference_hash = str(task.get("verified_reference_sha256") or "")
        reference_ast = str(task.get("verified_reference_normalized_ast_sha256") or "")
        reference_path = str(task.get("verified_reference_path") or "").replace("\\", "/")
        if reference_hash:
            exact.add(reference_hash)
        if reference_ast:
            normalized.add(reference_ast)
        if reference_path:
            paths.add(reference_path)
        for artifact in task.get("verification_artifacts", []):
            if not isinstance(artifact, Mapping):
                continue
            content_hash = str(artifact.get("source_sha256") or "")
            ast_hash = str(artifact.get("normalized_ast_sha256") or "")
            artifact_path = str(artifact.get("path") or "").replace("\\", "/")
            if content_hash:
                exact.add(content_hash)
            if ast_hash:
                normalized.add(ast_hash)
            if artifact_path:
                paths.add(artifact_path)
    return exact, normalized, paths


def dataset_sha256(dataset: Mapping[str, Any]) -> str:
    payload = {
        key: value for key, value in dataset.items()
        if key not in {"generated_at", "dataset_sha256"}
    }
    return sha256_text(canonical_json(payload))


def append_hidden_lemmas(source: str, fragments: Iterable[str]) -> str:
    hidden = [fragment.strip() for fragment in fragments if fragment.strip()]
    if not hidden:
        return source
    matches = list(re.finditer(r"(?m)^end\s*$", source))
    if len(matches) != 1:
        raise ValueError("source must contain exactly one closing end marker")
    marker = matches[0]
    return source[: marker.start()].rstrip() + "\n\n" + "\n\n".join(hidden) + "\n\nend\n"


__all__ = [
    "append_hidden_lemmas", "benchmark_artifact_fingerprints", "canonical_json",
    "dataset_sha256", "normalized_artifact_payload", "normalized_artifact_sha256",
    "normalized_tamarin_ast", "sha256_text",
]

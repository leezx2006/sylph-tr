"""Research-grade census views over the model-first Tamarin catalog.

The existing catalog is deliberately model-centric.  This module adds the
missing protocol/property view without upgrading static inference or upstream
claims into local proof results.  Every exported row keeps its provenance and
separates source availability, upstream evidence, and local reproduction.
"""

from __future__ import annotations

from collections import Counter, defaultdict
import csv
from datetime import datetime, timezone
import hashlib
import json
from pathlib import Path
import re
from typing import Any, Iterable, Mapping


SCHEMA_VERSION = "sylph-tr.protocol-census/1.0"


EXACT_PROPERTY_TERMS: dict[str, tuple[str, ...]] = {
    "executability": ("executable", "reachability", "reachable", "exists trace", "honest trace"),
    "secrecy": ("secrecy", "secret", "confidential"),
    "authentication": ("authentication", "agreement", "commit", "nisynch", "weakagree"),
    "injective_authentication": ("injective", "injective agreement"),
    "integrity": ("integrity", "unforgeability", "authenticity"),
    "key_confirmation": ("key confirmation", "confirmation"),
    "forward_secrecy": ("forward secrecy", "pfs", "wfs"),
    "kci_resistance": ("kci", "key compromise impersonation"),
    "unlinkability_privacy": (
        "unlinkability", "anonymity", "privacy", "observational equivalence", "deniability"
    ),
    "accountability": ("accountability", "non repudiation", "revocability"),
    "state_or_liveness": ("state", "liveness", "alive", "availability", "no deadlocks"),
}


def _stable_hash(value: Any) -> str:
    payload = json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":"))
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()


def _slug(value: str) -> str:
    cleaned = re.sub(r"(?i)(?:_analy[sz]ed|[-_.](?:fixed|attack|partial|original|c|s))+$", "", value)
    return re.sub(r"[^a-z0-9]+", "_", cleaned.lower()).strip("_") or "unknown"


def _model_text(model: Mapping[str, Any]) -> str:
    structure = model.get("structure", {})
    lemmas = structure.get("lemmas", []) if isinstance(structure, Mapping) else []
    tokens: list[str] = [str(model.get("theory_name", ""))]
    security = model.get("security_properties", {})
    if isinstance(security, Mapping):
        tokens.extend(str(item) for item in security.get("labels", []))
    for lemma in lemmas if isinstance(lemmas, list) else []:
        if not isinstance(lemma, Mapping):
            continue
        tokens.append(str(lemma.get("name", "")))
        tokens.append(str(lemma.get("formula_shape", "")))
        tokens.extend(str(item) for item in lemma.get("property_labels", []))
    return " " + re.sub(r"[_-]+", " ", " ".join(tokens).lower()) + " "


def _exact_properties(model: Mapping[str, Any]) -> list[str]:
    text = _model_text(model)
    properties = {
        name
        for name, terms in EXACT_PROPERTY_TERMS.items()
        if any(re.search(r"(?<![a-z0-9])" + re.escape(term) + r"(?![a-z0-9])", text) for term in terms)
    }
    structure = model.get("structure", {})
    for lemma in structure.get("lemmas", []) if isinstance(structure, Mapping) else []:
        if isinstance(lemma, Mapping) and lemma.get("formula_shape") == "existential_reachability":
            properties.add("executability")
    return sorted(properties)


def _source_path(repository_root: Path, model: Mapping[str, Any]) -> tuple[Path | None, bool, str]:
    relative = model.get("source_path")
    if isinstance(relative, str):
        candidate = repository_root / Path(relative.replace("\\", "/"))
        if candidate.is_file():
            return candidate.resolve(), True, "repository"
    absolute = model.get("absolute_path")
    if isinstance(absolute, str):
        candidate = Path(absolute)
        if candidate.is_file():
            return candidate.resolve(), True, "external_absolute"
    return None, False, "missing"


def _protocol_group(model: Mapping[str, Any]) -> str:
    variant = model.get("variant", {})
    group = variant.get("group_id") if isinstance(variant, Mapping) else None
    if isinstance(group, str) and group.strip():
        return _slug(group)
    source = model.get("source", {})
    family = str(source.get("family", "unknown")) if isinstance(source, Mapping) else "unknown"
    source_path = Path(str(model.get("source_path", "unknown")))
    return _slug(f"{family}_{source_path.parent.name}_{source_path.stem}")


def summarize_model(model: Mapping[str, Any], repository_root: Path) -> dict[str, Any]:
    source = model.get("source", {}) if isinstance(model.get("source"), Mapping) else {}
    retrieval = model.get("retrieval", {}) if isinstance(model.get("retrieval"), Mapping) else {}
    structure = model.get("structure", {}) if isinstance(model.get("structure"), Mapping) else {}
    validation = model.get("validation", {}) if isinstance(model.get("validation"), Mapping) else {}
    protocol = model.get("protocol", {}) if isinstance(model.get("protocol"), Mapping) else {}
    threat = model.get("threat_model", {}) if isinstance(model.get("threat_model"), Mapping) else {}
    crypto = model.get("cryptography", {}) if isinstance(model.get("cryptography"), Mapping) else {}
    local_path, source_present, source_scope = _source_path(repository_root, model)
    upstream_level = str(validation.get("upstream_evidence_level", "V0_not_run"))
    local_level = str(validation.get("local_tamarin_level", "not_run"))
    exact_properties = _exact_properties(model)
    reasons: list[str] = []
    if source_scope != "repository":
        reasons.append("source_not_present_in_repository")
    if not retrieval.get("trusted_for_generation"):
        reasons.append("not_trusted_for_generation")
    if structure.get("artifact_class") not in {None, "complete_theory"}:
        reasons.append("not_a_complete_theory")
    if validation.get("static_status") != "pass":
        reasons.append("static_catalog_check_not_passed")
    if upstream_level not in {"V4_upstream_analyzed", "V5_reproduced"} and local_level != "V5_reproduced":
        reasons.append("no_analyzed_proof_evidence")
    if "executability" not in exact_properties:
        reasons.append("no_executability_property_detected")
    # Automated gates can nominate a model, but semantic abstraction from a
    # reference model into a finite-hole sketch always remains a manual review.
    nomination_passed = not reasons
    return {
        "schema_version": SCHEMA_VERSION,
        "model_id": model.get("model_id"),
        "protocol_group": _protocol_group(model),
        "theory_name": model.get("theory_name"),
        "source": {
            "family": source.get("family"),
            "url": source.get("url"),
            "license": source.get("license"),
            "relative_path": model.get("source_path"),
            "resolved_local_path": str(local_path) if local_path else None,
            "present": source_present,
            "location_scope": source_scope,
            "sha256": model.get("source_sha256"),
        },
        "protocol": {
            "archetype": protocol.get("archetype"),
            "topology": protocol.get("topology"),
            "roles": protocol.get("roles", []),
            "stateful": bool(protocol.get("stateful")),
            "send_count": protocol.get("message_send_count", 0),
            "receive_count": protocol.get("message_receive_count", 0),
        },
        "properties": {
            "exact": exact_properties,
            "catalog_families": model.get("security_properties", {}).get("families", [])
            if isinstance(model.get("security_properties"), Mapping) else [],
            "catalog_labels": model.get("security_properties", {}).get("labels", [])
            if isinstance(model.get("security_properties"), Mapping) else [],
            "lemma_names": [
                row.get("name") for row in structure.get("lemmas", [])
                if isinstance(row, Mapping) and row.get("name")
            ],
        },
        "cryptography": crypto.get("primitives", []),
        "threat_model": {
            "models": threat.get("models", []),
            "network_control": threat.get("network_control"),
            "reveal_capabilities": threat.get("reveal_capabilities", []),
            "reveal_timing": threat.get("reveal_timing"),
            "corruption_scope": threat.get("corruption_scope"),
        },
        "size": {
            "rules": structure.get("rule_count", 0),
            "lemmas": structure.get("lemma_count", 0),
            "restrictions": structure.get("restriction_count", 0),
        },
        "evidence": {
            "static_status": validation.get("static_status"),
            "upstream_level": upstream_level,
            "upstream_outcome": validation.get("upstream_outcome"),
            "local_tamarin_level": local_level,
            "local_tamarin_outcome": validation.get("local_tamarin_outcome"),
            "claim_boundary": "upstream evidence is not local reproduction",
        },
        "sketch_promotion": {
            "automated_nomination_passed": nomination_passed,
            "blocking_reasons": reasons,
            "manual_semantic_review_required": True,
            "promoted": False,
        },
    }


def _aggregate(rows: Iterable[Mapping[str, Any]], key: str) -> list[dict[str, Any]]:
    buckets: dict[str, list[Mapping[str, Any]]] = defaultdict(list)
    for row in rows:
        if key == "protocol_group":
            value = str(row["protocol_group"])
        elif key == "source_family":
            value = str(row["source"].get("family") or "unknown")
        else:
            value = str(row["protocol"].get("archetype") or "unknown")
        buckets[value].append(row)
    result: list[dict[str, Any]] = []
    for value, members in sorted(buckets.items()):
        properties = Counter(item for row in members for item in row["properties"]["exact"])
        crypto = Counter(item for row in members for item in row["cryptography"])
        threats = Counter(item for row in members for item in row["threat_model"]["models"])
        result.append({
            key: value,
            "model_count": len(members),
            "source_present_count": sum(bool(row["source"]["present"]) for row in members),
            "upstream_analyzed_count": sum(
                row["evidence"]["upstream_level"] in {"V4_upstream_analyzed", "V5_reproduced"}
                for row in members
            ),
            "local_reproduced_count": sum(row["evidence"]["local_tamarin_level"] == "V5_reproduced" for row in members),
            "sketch_nomination_count": sum(bool(row["sketch_promotion"]["automated_nomination_passed"]) for row in members),
            "properties": dict(sorted(properties.items())),
            "cryptography": dict(sorted(crypto.items())),
            "threat_models": dict(sorted(threats.items())),
        })
    return result


def build_protocol_census(repository_root: Path, catalog_path: Path, output_dir: Path) -> dict[str, Any]:
    repository_root = repository_root.resolve()
    catalog_path = catalog_path.resolve()
    output_dir.mkdir(parents=True, exist_ok=True)
    models = [
        json.loads(line) for line in catalog_path.read_text(encoding="utf-8").splitlines()
        if line.strip()
    ]
    rows = [summarize_model(model, repository_root) for model in models]
    groups = _aggregate(rows, "protocol_group")
    source_families = _aggregate(rows, "source_family")
    archetypes = _aggregate(rows, "archetype")
    built_at = datetime.now(timezone.utc).isoformat()
    property_counts = Counter(item for row in rows for item in row["properties"]["exact"])
    crypto_counts = Counter(item for row in rows for item in row["cryptography"])
    threat_counts = Counter(item for row in rows for item in row["threat_model"]["models"])
    archetype_counts = Counter(str(row["protocol"].get("archetype") or "unknown") for row in rows)
    summary = {
        "schema_version": SCHEMA_VERSION,
        "built_at": built_at,
        "method": "deterministic projection of the model-first catalog; no proof-status upgrading",
        "counts": {
            "models": len(rows),
            "protocol_groups": len(groups),
            "source_families": len(source_families),
            "archetypes": len(archetypes),
            "source_present": sum(bool(row["source"]["present"]) for row in rows),
            "source_present_in_repository": sum(row["source"]["location_scope"] == "repository" for row in rows),
            "source_present_external": sum(row["source"]["location_scope"] == "external_absolute" for row in rows),
            "upstream_analyzed": sum(
                row["evidence"]["upstream_level"] in {"V4_upstream_analyzed", "V5_reproduced"}
                for row in rows
            ),
            "local_reproduced": sum(row["evidence"]["local_tamarin_level"] == "V5_reproduced" for row in rows),
            "sketch_nominations": sum(bool(row["sketch_promotion"]["automated_nomination_passed"]) for row in rows),
        },
        "property_counts": dict(sorted(property_counts.items())),
        "cryptography_counts": dict(sorted(crypto_counts.items())),
        "threat_model_counts": dict(sorted(threat_counts.items())),
        "protocol_archetype_counts": dict(sorted(archetype_counts.items())),
        "claim_boundaries": [
            "GitHub-wide exhaustiveness is not claimed; the census is limited to the pinned source manifest and existing catalog.",
            "Static extraction is a property index, not a Tamarin proof.",
            "Upstream analyzed evidence is not local reproduction.",
            "Sketch nomination is not promotion; manual semantic abstraction review is mandatory.",
        ],
        "input": {
            "catalog": str(catalog_path),
            "catalog_sha256": hashlib.sha256(catalog_path.read_bytes()).hexdigest(),
        },
    }
    (output_dir / "protocol_models.jsonl").write_text(
        "".join(json.dumps(row, ensure_ascii=False, sort_keys=True) + "\n" for row in rows),
        encoding="utf-8",
    )
    for name, value in (("protocol_groups.json", groups), ("source_families.json", source_families), ("archetypes.json", archetypes)):
        (output_dir / name).write_text(json.dumps(value, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    with (output_dir / "property_matrix.csv").open("w", encoding="utf-8-sig", newline="") as handle:
        fieldnames = ["source_family", "archetype", "model_count", *EXACT_PROPERTY_TERMS]
        writer = csv.DictWriter(handle, fieldnames=fieldnames)
        writer.writeheader()
        for family in source_families:
            for archetype in sorted({row["protocol"]["archetype"] or "unknown" for row in rows if (row["source"]["family"] or "unknown") == family["source_family"]}):
                members = [row for row in rows if (row["source"]["family"] or "unknown") == family["source_family"] and (row["protocol"]["archetype"] or "unknown") == archetype]
                counts = Counter(item for row in members for item in row["properties"]["exact"])
                writer.writerow({"source_family": family["source_family"], "archetype": archetype, "model_count": len(members), **{name: counts[name] for name in EXACT_PROPERTY_TERMS}})
    summary["artifact_sha256"] = _stable_hash({"rows": rows, "groups": groups, "families": source_families})
    (output_dir / "summary.json").write_text(json.dumps(summary, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    lines = [
        "# GitHub/Tamarin 协议与安全属性普查",
        "",
        f"生成时间：`{built_at}`",
        "",
        "## 结论边界",
        "",
        *[f"- {item}" for item in summary["claim_boundaries"]],
        "",
        "## 总览",
        "",
        f"- 模型：{len(rows)}",
        f"- 归一化协议组：{len(groups)}",
        f"- 原始源码可访问：{summary['counts']['source_present']}（仓库内 {summary['counts']['source_present_in_repository']}，外部旧路径 {summary['counts']['source_present_external']}）",
        f"- 上游分析证据：{summary['counts']['upstream_analyzed']}",
        f"- 本地 V5 复验：{summary['counts']['local_reproduced']}",
        f"- 自动草图候选：{summary['counts']['sketch_nominations']}（仍须人工语义审查）",
        "",
        "## 安全属性覆盖",
        "",
        "| 属性 | 模型数 |",
        "|---|---:|",
        *[f"| {name} | {count} |" for name, count in sorted(property_counts.items(), key=lambda item: (-item[1], item[0]))],
        "",
        "## 协议类型覆盖",
        "",
        "| 类型 | 模型数 |",
        "|---|---:|",
        *[f"| {name} | {count} |" for name, count in sorted(archetype_counts.items(), key=lambda item: (-item[1], item[0]))],
        "",
        "## 密码原语覆盖",
        "",
        "| 原语 | 模型数 |",
        "|---|---:|",
        *[f"| {name} | {count} |" for name, count in sorted(crypto_counts.items(), key=lambda item: (-item[1], item[0]))],
        "",
        "## 威胁模型覆盖",
        "",
        "| 威胁模型 | 模型数 |",
        "|---|---:|",
        *[f"| {name} | {count} |" for name, count in sorted(threat_counts.items(), key=lambda item: (-item[1], item[0]))],
        "",
        "## 来源族（前 30 项）",
        "",
        "| 来源族 | 模型 | 源码在本机 | 上游已分析 | 本地 V5 | 草图候选 |",
        "|---|---:|---:|---:|---:|---:|",
        *[
            f"| {row['source_family']} | {row['model_count']} | {row['source_present_count']} | {row['upstream_analyzed_count']} | {row['local_reproduced_count']} | {row['sketch_nomination_count']} |"
            for row in sorted(source_families, key=lambda item: (-item["model_count"], item["source_family"]))[:30]
        ],
        "",
        "完整机器可读结果见 `protocol_models.jsonl`、`protocol_groups.json` 与 `property_matrix.csv`。",
        "",
    ]
    (output_dir / "PROTOCOL_CENSUS.md").write_text("\n".join(lines), encoding="utf-8")
    return summary


__all__ = ["SCHEMA_VERSION", "EXACT_PROPERTY_TERMS", "summarize_model", "build_protocol_census"]

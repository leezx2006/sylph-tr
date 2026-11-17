"""Deterministic governance and structural de-duplication for production RAG.

The governed document is the unit of provenance.  Chunks inherit the policy of
their source model; a chunk count is never presented as an independent protocol
count.  This module intentionally does not promote upstream prose or repository
reputation into a local Tamarin verification result.
"""

from __future__ import annotations

from collections import Counter, defaultdict
from datetime import datetime, timezone
import hashlib
import json
from pathlib import Path
import re
from typing import Any, Iterable, Mapping, Sequence

from sylph_tr.acceptance.phase4_contract import benchmark_artifact_fingerprints
from sylph_tr.acceptance.phase4_contract import normalized_artifact_sha256
from .template_proof_evidence import bound_pair_evidence, is_sha256


SCHEMA_VERSION = "2.0"
REQUIRED_FIELDS = (
    "document_id", "content_sha256", "normalized_ast_sha256", "semantic_fingerprint", "source_url",
    "source_repository", "source_revision", "source_path", "license",
    "license_verified", "retrieved_at", "protocol_family", "protocol_variant",
    "threat_model", "cryptographic_primitives", "equational_theories",
    "security_properties", "attack_patterns", "repair_patterns",
    "proof_strategies", "tamarin_version", "verification_status",
    "verification_report_sha256", "trust_tier", "allowed_capabilities",
    "deprecated", "supersedes",
)
BENCHMARK_MARKERS = (
    "benchmark/upstream",
    "benchmark/reproduction/upstream",
    "benchmark/reproduction/evaluation",
    "benchmarks/paper-b",
    "benchmarks/semantic-drift",
    "benchmarks/sylph_tr_legacy",
    "crypformbench",
    "local:benchmark", "local:benchmarks",
)


def canonical_json(value: Any) -> str:
    return json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":"))


def sha256_text(value: str) -> str:
    return hashlib.sha256(value.encode("utf-8")).hexdigest()


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for block in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(block)
    return digest.hexdigest()


def manifest_contract_sha256(manifest: Mapping[str, Any]) -> str:
    """Hash the complete manifest except for its own contract hash.

    This is intentionally a tamper-evident deterministic contract, not a
    signature.  A release signature may bind this value at deployment time.
    """

    payload = {key: value for key, value in manifest.items() if key != "manifest_contract_sha256"}
    return sha256_text(canonical_json(payload))


def _path(value: Any) -> str:
    return str(value or "").replace("\\", "/").lstrip("./")


def is_benchmark_reference(*values: Any) -> bool:
    text = "\n".join(_path(value).lower() for value in values)
    return any(marker in text for marker in BENCHMARK_MARKERS)


def _repository_url(url: str) -> str:
    match = re.match(r"(https://github\.com/[^/]+/[^/#]+)", url)
    if match:
        return match.group(1).removesuffix(".git")
    if "doi.org/" in url:
        return url
    parts = url.split("/")
    return "/".join(parts[:3]) if len(parts) >= 3 else url


def _normalized_source(text: str) -> str:
    text = re.sub(r"/\*.*?\*/", " ", text, flags=re.DOTALL)
    text = re.sub(r"(?m)//.*$", " ", text)
    return re.sub(r"\s+", " ", text).strip()


def _node_color(label: str) -> str:
    return sha256_text(label)[:20]


def structural_fingerprint(model: Mapping[str, Any]) -> str:
    """WL-style graph fingerprint insensitive to user-chosen identifiers.

    Attack/fix status and verifier outcome are deliberately part of the final
    fingerprint, so a vulnerable and repaired variant are never collapsed just
    because their surrounding protocol skeleton is similar.
    """

    structure = model.get("structure", {})
    rules = structure.get("rules", []) if isinstance(structure, Mapping) else []
    lemmas = structure.get("lemmas", []) if isinstance(structure, Mapping) else []
    nodes: dict[str, str] = {}
    edges: list[tuple[str, str, str]] = []

    def symbol(kind: str, value: Any) -> str:
        return f"{kind}:{str(value)}"

    for index, raw in enumerate(rules if isinstance(rules, list) else []):
        if not isinstance(raw, Mapping):
            continue
        node = f"rule:{index}"
        premise = list(raw.get("premise_facts", []))
        conclusion = list(raw.get("conclusion_facts", []))
        actions = list(raw.get("action_facts", []))
        nodes[node] = _node_color(
            f"rule|{raw.get('subtype')}|{len(premise)}|{len(conclusion)}|{len(actions)}"
        )
        for relation, kind, values in (
            ("CONSUMES", "fact", premise),
            ("PRODUCES", "fact", conclusion),
            ("EMITS", "action", actions),
        ):
            for value in values:
                target = symbol(kind, value)
                system = str(value) in {"Fr", "In", "Out", "K", "KU", "KD", "Eq", "Neq"}
                nodes.setdefault(target, _node_color(f"{kind}|{'system:' + str(value) if system else 'protocol'}"))
                edges.append((node, relation, target))
    for index, raw in enumerate(lemmas if isinstance(lemmas, list) else []):
        if not isinstance(raw, Mapping):
            continue
        node = f"lemma:{index}"
        families = sorted(str(value) for value in raw.get("property_families", []))
        nodes[node] = _node_color(
            f"lemma|{raw.get('formula_shape')}|{raw.get('trace_quantifier')}|{','.join(families)}"
        )
        for value in raw.get("action_fact_references", []):
            target = symbol("action", value)
            nodes.setdefault(target, _node_color("action|protocol"))
            edges.append((target, "SUPPORTS", node))

    incoming: dict[str, list[tuple[str, str]]] = defaultdict(list)
    outgoing: dict[str, list[tuple[str, str]]] = defaultdict(list)
    for source, relation, target in edges:
        outgoing[source].append((relation, target))
        incoming[target].append((relation, source))
    colors = dict(nodes)
    for _ in range(4):
        colors = {
            node: _node_color(canonical_json({
                "self": colors[node],
                "in": sorted((relation, colors[other]) for relation, other in incoming[node]),
                "out": sorted((relation, colors[other]) for relation, other in outgoing[node]),
            }))
            for node in sorted(nodes)
        }
    colored_edges = sorted((colors[source], relation, colors[target]) for source, relation, target in edges)
    validation = model.get("validation", {}) if isinstance(model.get("validation"), Mapping) else {}
    payload = {
        "node_colors": sorted(colors.values()),
        "edges": colored_edges,
        "crypto": sorted(model.get("cryptography", {}).get("primitives", [])),
        "equational": sorted(model.get("cryptography", {}).get("builtins", [])),
        "properties": sorted(model.get("security_properties", {}).get("formula_shapes", [])),
        "threat": sorted(model.get("threat_model", {}).get("models", [])),
        "variant_type": model.get("variant", {}).get("type", "unknown"),
        "upstream_outcome": validation.get("upstream_outcome", "unknown"),
    }
    return sha256_text(canonical_json(payload))


class SourceRegistry:
    def __init__(self, path: Path) -> None:
        self.path = path.resolve()
        raw = json.loads(self.path.read_text(encoding="utf-8"))
        self.captured_at = str(raw.get("captured_at") or raw.get("schema_version") or "unknown")
        self.entries = [dict(row) for row in raw.get("sources", []) if isinstance(row, Mapping)]
        self.census_entries: list[dict[str, Any]] = []
        # The protocol census is intentionally maintained as a separate,
        # pinned GitHub-source manifest.  Fold its accepted entries into the
        # canonical provenance registry at load time so newly fetched models
        # cannot enter the corpus while losing their commit and licence proof.
        census_manifest = self.path.parent / "protocol_census" / "source_manifest.json"
        if census_manifest.is_file():
            census = json.loads(census_manifest.read_text(encoding="utf-8"))
            audited_at = str(census.get("audited_at") or self.captured_at)
            for source in census.get("sources", []):
                if not isinstance(source, Mapping):
                    continue
                if source.get("ingestion_status") != "accepted_pinned":
                    continue
                destination = str(source.get("destination") or "").strip()
                repository = str(source.get("repository") or "").strip()
                revision = str(source.get("revision") or "").strip()
                license_id = str(source.get("license") or "").strip()
                if not (destination and repository and revision and license_id):
                    continue
                entry = {
                    "name": str(source.get("source_id") or destination),
                    "url": repository,
                    "revision": revision,
                    "branch": source.get("branch"),
                    "license": license_id,
                    "local_path": f"knowledge_base/protocol_census/sources/{destination}",
                    "role": "pinned GitHub protocol census source",
                    "status": "active pinned",
                    "retrieved_at": audited_at,
                }
                self.entries.append(entry)
                self.census_entries.append(entry)

    def match(self, source_path: str, source_url: str) -> Mapping[str, Any] | None:
        path = _path(source_path).lower()
        url = str(source_url).lower().rstrip("/")
        ranked: list[tuple[int, Mapping[str, Any]]] = []
        for row in self.entries:
            local = _path(row.get("local_path")).lower().rstrip("/")
            registered_url = str(row.get("url", "")).lower().rstrip("/")
            score = 0
            if local and (path == local or path.startswith(local + "/")):
                score = max(score, len(local) + 1000)
            if registered_url and (url.startswith(registered_url) or registered_url.startswith(url)):
                score = max(score, len(registered_url))
            if score:
                ranked.append((score, row))
        return max(ranked, key=lambda item: item[0])[1] if ranked else None

    def provenance(self, source_path: str, source_url: str, license_id: str) -> dict[str, Any]:
        row = self.match(source_path, source_url)
        if row is None:
            return {
                "source_url": source_url,
                "source_repository": _repository_url(source_url),
                "source_revision": "unknown",
                "license": license_id or "unknown",
                "license_verified": False,
                "retrieved_at": self.captured_at,
            }
        revision = (
            row.get("revision") or row.get("archive_checksum")
            or (f"branch:{row['branch']}@snapshot:{self.captured_at}" if row.get("branch") else None)
            or f"snapshot:{self.captured_at}"
        )
        registered_license = str(row.get("license") or "unknown")
        retrieved_at = row.get("retrieved_at")
        if not retrieved_at:
            path = _path(source_path).lower()
            matching_census = [
                candidate for candidate in self.census_entries
                if (local := _path(candidate.get("local_path")).lower().rstrip("/"))
                and (path == local or path.startswith(local + "/"))
            ]
            if matching_census:
                retrieved_at = max(
                    matching_census,
                    key=lambda candidate: len(_path(candidate.get("local_path"))),
                )["retrieved_at"]
        return {
            "source_url": str(row.get("url") or source_url),
            "source_repository": _repository_url(str(row.get("url") or source_url)),
            "source_revision": str(revision),
            "license": registered_license,
            "license_verified": bool(
                registered_license != "unknown" and license_id
                and license_id.lower() in registered_license.lower()
            ),
            "retrieved_at": str(retrieved_at or self.captured_at),
        }


def _verification(model: Mapping[str, Any], root: Path, *, proof_queue=None) -> tuple[str, str | None, str | None]:
    """A host-owned queue may authenticate fixed-target evidence; paths cannot.

    Never discover a key/store from a library row. Without an explicit host
    queue, old attachments (including phase2 summaries) remain audit claims.
    This label is not candidate acceptance, standard fidelity or a certificate.
    """
    validation = model.get("validation", {}) if isinstance(model.get("validation"), Mapping) else {}
    artifact = validation.get("proof_artifact")
    if artifact and proof_queue is not None:
        from sylph_tr.verification.resumable_proofs import ResumableProofQueue, proof_endpoint_from_queue
        try:
            if not isinstance(proof_queue, ResumableProofQueue):
                raise ValueError("host proof queue required")
            artifact_path = (root / _path(artifact)).resolve()
            source_path = (root / _path(model.get("source_path"))).resolve()
            if (artifact_path.name != "queue.json" or artifact_path.parent.parent != proof_queue.jobs_dir
                    or root.resolve() not in source_path.parents or source_path.name == "blind-oracle.json"):
                raise ValueError("evidence is outside the explicit host store/model scope")
            report = json.loads(artifact_path.read_text(encoding="utf-8"))
            source_hash = sha256_file(source_path)
            endpoint = proof_endpoint_from_queue(report, queue=proof_queue)
            if (source_hash == model.get("source_sha256") == report.get("model_sha256")
                    and report.get("properties") == validation.get("proof_properties")
                    and endpoint["proof_endpoint_passed"]):
                return "locally_verified", sha256_file(artifact_path), proof_queue.toolchain["runtime"]["tamarin_version"]
        except (ValueError, OSError, TypeError, KeyError):
            pass  # Preserve old claims, but do not authenticate them.
    if artifact:
        return "needs_revalidation", None, None
    outcome = str(validation.get("upstream_outcome") or "unknown")
    if outcome in {"falsified_or_attack_found", "mixed_verified_and_falsified"}:
        return "upstream_attack_evidence", None, None
    if outcome == "verified":
        return "upstream_analyzed_not_locally_reverified", None, None
    return "unverified", None, None


def governed_model(
    model: Mapping[str, Any], root: Path, registry: SourceRegistry,
    *, benchmark_exact_hashes: set[str] | None = None,
    benchmark_normalized_hashes: set[str] | None = None, proof_queue=None,
) -> dict[str, Any]:
    source = model.get("source", {}) if isinstance(model.get("source"), Mapping) else {}
    source_path = _path(model.get("source_path"))
    source_url = str(source.get("url") or "")
    provenance = registry.provenance(source_path, source_url, str(source.get("license") or ""))
    absolute = (root / source_path).resolve()
    if absolute.is_file() and root.resolve() in absolute.parents:
        text = absolute.read_text(encoding="utf-8", errors="replace")
        normalized_sha256 = sha256_text(_normalized_source(text))
        normalized_ast_sha256 = normalized_artifact_sha256(absolute)
    else:
        normalized_sha256 = sha256_text(canonical_json(model.get("structure", {})))
        normalized_ast_sha256 = normalized_sha256
    status, report_sha, tamarin_version = _verification(model, root, proof_queue=proof_queue)
    retrieval = model.get("retrieval", {}) if isinstance(model.get("retrieval"), Mapping) else {}
    variant = model.get("variant", {}) if isinstance(model.get("variant"), Mapping) else {}
    benchmark = bool(
        is_benchmark_reference(source_path, source_url, source.get("family"))
        or str(model.get("source_sha256") or "") in (benchmark_exact_hashes or set())
        or normalized_ast_sha256 in (benchmark_normalized_hashes or set())
    )
    permitted = bool(provenance["license_verified"] and not benchmark and retrieval.get("trusted_for_generation"))
    capabilities = sorted(str(value) for value in retrieval.get("capabilities", []))
    if not permitted:
        capabilities = [value for value in capabilities if value != "generation"]
    variant_type = str(variant.get("type") or "unknown")
    source_family = str(source.get("family") or "unknown")
    archetype = str(model.get("protocol", {}).get("archetype") or "unknown")
    protocol_family = source_family if archetype in {"", "unknown", "generic_symbolic_protocol"} else archetype
    proof_strategies = sorted({
        str(attr)
        for lemma in model.get("structure", {}).get("lemmas", [])
        if isinstance(lemma, Mapping)
        for attr in lemma.get("attributes", [])
    })
    attack_patterns = [variant_type] if variant_type in {"attack", "negative", "failed_fix"} else []
    repair_patterns = [variant_type] if variant_type == "fixed" else []
    return {
        "schema_version": SCHEMA_VERSION,
        "document_type": "tamarin_model",
        "document_id": f"model:{model['model_id']}",
        "content_sha256": str(model.get("source_sha256") or ""),
        "normalized_sha256": normalized_sha256,
        "normalized_ast_sha256": normalized_ast_sha256,
        "semantic_fingerprint": structural_fingerprint(model),
        **provenance,
        "source_path": source_path,
        "protocol_family": protocol_family,
        "source_family": source_family,
        "protocol_variant": variant_type,
        "threat_model": model.get("threat_model", {}),
        "cryptographic_primitives": sorted(model.get("cryptography", {}).get("primitives", [])),
        "equational_theories": sorted(model.get("cryptography", {}).get("builtins", [])),
        "security_properties": model.get("security_properties", {}),
        "attack_patterns": attack_patterns,
        "repair_patterns": repair_patterns,
        "proof_strategies": proof_strategies,
        "tamarin_version": tamarin_version,
        "verification_status": status,
        "verification_report_sha256": report_sha,
        "trust_tier": str(retrieval.get("tier") or "T3_teaching_or_unverified"),
        "allowed_capabilities": capabilities,
        "deprecated": False,
        "supersedes": [],
        "benchmark_or_oracle": benchmark,
        "governance_reasons": sorted({
            *( ["benchmark_or_oracle_excluded"] if benchmark else [] ),
            *( ["license_not_verified"] if not provenance["license_verified"] else [] ),
            *( ["not_trusted_for_generation"] if not retrieval.get("trusted_for_generation") else [] ),
        }),
    }


def _bound_template_fixture_pair(template: Mapping[str, Any], library: Path) -> bool:
    """Reparse the retained local pair before labeling a template fixture verified."""
    validation = template.get("validation")
    if (not isinstance(validation, Mapping)
            or validation.get("status") != "verified_pair"
            or validation.get("evidence_file") != "validation_results.jsonl"
            or not is_sha256(validation.get("tamarin_binary_sha256"))):
        return False
    report_path = library / "validation_results.jsonl"
    if not report_path.is_file():
        return False
    try:
        records: dict[str, dict[str, Any]] = {}
        for line in report_path.read_text(encoding="utf-8").splitlines():
            if not line.strip():
                continue
            record = json.loads(line)
            template_id = record.get("template_id")
            if not isinstance(template_id, str) or template_id in records:
                return False
            records[template_id] = record
        receipt = records.get(str(template.get("template_id")))
        return bool(
            receipt
            and receipt.get("tamarin_binary_sha256") == validation["tamarin_binary_sha256"]
            and bound_pair_evidence(dict(template), receipt, library)
        )
    except (AttributeError, KeyError, TypeError, ValueError, UnicodeError):
        return False


def _require_current_bound_template_document(
    document: Mapping[str, Any], library: Path, *, catalog_sha256: str | None = None,
) -> None:
    report_path = library / "validation_results.jsonl"
    templates_path = library / "templates.jsonl"
    if not report_path.is_file() or not templates_path.is_file():
        raise ValueError("governance template proof evidence is missing")
    if catalog_sha256 is not None and sha256_file(templates_path) != catalog_sha256:
        raise ValueError("governance template proof evidence catalog has drifted")
    try:
        catalog: dict[str, dict[str, Any]] = {}
        for line in templates_path.read_text(encoding="utf-8").splitlines():
            if not line.strip():
                continue
            item = json.loads(line)
            template_id = str(item["template_id"])
            if template_id in catalog:
                raise ValueError("duplicate template ID")
            catalog[template_id] = item
        template_id = str(document["document_id"]).removeprefix("template:")
        template = catalog.get(template_id)
        if (template is None
                or document.get("content_sha256") != sha256_text(canonical_json(template))
                or document.get("verification_report_sha256") != sha256_file(report_path)
                or not _bound_template_fixture_pair(template, library)):
            raise ValueError("bound receipt mismatch")
    except (AttributeError, KeyError, TypeError, ValueError, UnicodeError) as exc:
        raise ValueError("governance template proof evidence has drifted") from exc


def governed_template(
    template: Mapping[str, Any], root: Path, registry: SourceRegistry,
    *, template_library_root: Path | None = None,
) -> dict[str, Any]:
    sources = [dict(row) for row in template.get("sources", []) if isinstance(row, Mapping)]
    contains_benchmark_source = any(
        is_benchmark_reference(row.get("url"), row.get("kind")) for row in sources
    )
    safe_sources = [row for row in sources if not is_benchmark_reference(row.get("url"), row.get("kind"))]
    # A benchmark fixture may have been used as an additional local regression
    # test.  It grants no retrieval authority.  An independently sourced
    # official definition remains usable; benchmark-only templates do not.
    benchmark = contains_benchmark_source and not safe_sources
    primary = safe_sources[0] if safe_sources else (sources[0] if sources else {})
    source_path = _path(f"knowledge_base/security_property_templates/{template.get('template_id')}")
    provenance = registry.provenance(source_path, str(primary.get("url") or ""), str(primary.get("license") or ""))
    library = (template_library_root or root / "knowledge_base/security_property_templates").resolve()
    validation_path = library / "validation_results.jsonl"
    report_sha = sha256_file(validation_path) if validation_path.is_file() else None
    validation = template.get("validation", {}) if isinstance(template.get("validation"), Mapping) else {}
    # This proves only the fixed positive/negative fixture pair. It does not
    # certify a generated candidate or the target protocol.
    bound_pair = _bound_template_fixture_pair(template, library)
    status = "fixture_pair_verified" if bound_pair else "needs_revalidation"
    semantic = sha256_text(canonical_json({
        "family": template.get("family"), "property_type": template.get("property_type"),
        "formula_shape": re.sub(r"\{\{[^}]+\}\}", "{{VAR}}", str(template.get("formula_shape", ""))),
        "actions": [row.get("arity") for row in template.get("required_actions", []) if isinstance(row, Mapping)],
    }))
    allowed = [] if benchmark or not provenance["license_verified"] else ["generation", "interpretation"]
    return {
        "schema_version": SCHEMA_VERSION,
        "document_type": "property_template",
        "document_id": f"template:{template.get('template_id')}",
        "content_sha256": sha256_text(canonical_json(template)),
        "normalized_sha256": sha256_text(re.sub(r"\s+", " ", str(template.get("formula_shape", ""))).strip()),
        "normalized_ast_sha256": sha256_text(canonical_json({
            "family": template.get("family"), "property_type": template.get("property_type"),
            "formula_shape": re.sub(r"\s+", " ", str(template.get("formula_shape", ""))).strip(),
        })),
        "semantic_fingerprint": semantic,
        **provenance,
        "source_path": source_path,
        "protocol_family": "security_property_template",
        "protocol_variant": str(template.get("property_type") or "unknown"),
        "threat_model": {"models": ["dolev_yao"]},
        "cryptographic_primitives": [],
        "equational_theories": [],
        "security_properties": {"families": [template.get("family")], "labels": [template.get("property_type")]},
        "attack_patterns": [],
        "repair_patterns": list(template.get("anti_patterns", [])),
        "proof_strategies": list(template.get("generation_checklist", [])),
        "tamarin_version": validation.get("tamarin_version"),
        "verification_status": status,
        "verification_report_sha256": report_sha,
        "trust_tier": "T2_verified_fixture_pair" if bound_pair else "T2_verified_fixture_unbound_binary",
        "allowed_capabilities": allowed,
        "deprecated": False,
        "supersedes": [],
        "benchmark_or_oracle": benchmark,
        "excluded_sources": [row for row in sources if is_benchmark_reference(row.get("url"), row.get("kind"))],
        "governance_reasons": sorted({
            *( ["benchmark_only_template_excluded"] if benchmark else [] ),
            *( ["benchmark_source_ignored_for_authority"] if contains_benchmark_source and safe_sources else [] ),
            *( ["license_not_verified"] if not provenance["license_verified"] else [] ),
        }),
    }


def validate_document(document: Mapping[str, Any]) -> list[str]:
    violations = [f"missing:{field}" for field in REQUIRED_FIELDS if field not in document]
    if document.get("verification_status") in {"locally_verified", "fixture_pair_verified"} and not document.get("verification_report_sha256"):
        violations.append("locally_verified_without_report_hash")
    if "generation" in document.get("allowed_capabilities", []) and (
        document.get("benchmark_or_oracle") or not document.get("license_verified")
    ):
        violations.append("unsafe_generation_authority")
    return violations


def split_isolation_violations(
    assignments: Mapping[str, str], clusters: Sequence[Mapping[str, Any]]
) -> list[dict[str, Any]]:
    """Reject a near-duplicate cluster spanning train/dev/test/OOD boundaries."""

    violations: list[dict[str, Any]] = []
    for cluster in clusters:
        members = [str(value) for value in cluster.get("document_ids", [])]
        splits = sorted({str(assignments[member]) for member in members if member in assignments})
        if len(splits) > 1:
            violations.append({
                "cluster_id": cluster.get("cluster_id"), "document_ids": members, "splits": splits,
            })
    return violations


def _clusters(documents: Sequence[Mapping[str, Any]], field: str, prefix: str) -> list[dict[str, Any]]:
    grouped: dict[str, list[str]] = defaultdict(list)
    for document in documents:
        grouped[str(document[field])].append(str(document["document_id"]))
    return [
        {"cluster_id": f"{prefix}:{value[:16]}", "fingerprint": value,
         "document_ids": sorted(ids), "reason": field}
        for value, ids in sorted(grouped.items()) if value and len(ids) > 1
    ]


def build_governance(
    repository_root: Path, output_dir: Path | None = None,
    *, template_library_root: Path | None = None,
) -> dict[str, Any]:
    root = repository_root.resolve()
    active = root / "knowledge_base/active"
    template_library = (template_library_root or root / "knowledge_base/security_property_templates").resolve()
    if not template_library.is_dir() or template_library.is_symlink():
        raise ValueError("template library root must be an existing non-symlink directory")
    templates_path = template_library / "templates.jsonl"
    template_validation_path = template_library / "validation_results.jsonl"
    registry_path = root / "knowledge_base/source_registry.json"
    output = (output_dir or root / "knowledge_base/governance").resolve()
    if output.is_dir() and any(output.iterdir()):
        raise FileExistsError(f"governance output directory is not empty: {output}")
    output.mkdir(parents=True, exist_ok=True)
    benchmark_path = root / "benchmarks/effectiveness/verifier-search-repair-v1.json"
    census_manifest_path = root / "knowledge_base/protocol_census/source_manifest.json"
    input_paths = {
        "models_jsonl": active / "models.jsonl",
        "templates_jsonl": templates_path,
        "source_registry": registry_path,
    }
    if template_validation_path.is_file():
        input_paths["template_validation_results"] = template_validation_path
    if census_manifest_path.is_file():
        input_paths["protocol_census_source_manifest"] = census_manifest_path
    if benchmark_path.is_file():
        input_paths["phase4_benchmark"] = benchmark_path
    input_hashes = {name: sha256_file(path) for name, path in input_paths.items()}
    registry = SourceRegistry(registry_path)
    benchmark_exact: set[str] = set()
    benchmark_normalized: set[str] = set()
    if benchmark_path.is_file():
        benchmark_dataset = json.loads(benchmark_path.read_text(encoding="utf-8"))
        benchmark_exact, benchmark_normalized, _ = benchmark_artifact_fingerprints(benchmark_dataset)
    models = [json.loads(line) for line in (active / "models.jsonl").read_text(encoding="utf-8").splitlines() if line]
    templates = [json.loads(line) for line in templates_path.read_text(encoding="utf-8").splitlines() if line]
    documents = [
        governed_model(
            model, root, registry,
            benchmark_exact_hashes=benchmark_exact,
            benchmark_normalized_hashes=benchmark_normalized,
        )
        for model in models
    ]
    documents.extend(
        governed_template(template, root, registry, template_library_root=template_library)
        for template in templates
    )
    documents.sort(key=lambda row: str(row["document_id"]))
    violations = [
        {"document_id": document["document_id"], "violations": found}
        for document in documents if (found := validate_document(document))
    ]
    documents_bytes = "".join(canonical_json(document) + "\n" for document in documents).encode("utf-8")
    (output / "documents.jsonl").write_bytes(documents_bytes)
    cluster_payload = {
        "schema_version": SCHEMA_VERSION,
        "exact": _clusters(documents, "content_sha256", "exact"),
        "normalized": _clusters(documents, "normalized_sha256", "normalized"),
        "semantic": _clusters(documents, "semantic_fingerprint", "semantic"),
        "policy": "semantic clusters include variant type and verifier outcome; attack/fix pairs remain distinct",
    }
    cluster_bytes = (json.dumps(cluster_payload, ensure_ascii=False, sort_keys=True, indent=2) + "\n").encode("utf-8")
    (output / "duplicate_clusters.json").write_bytes(cluster_bytes)
    allowed = [row for row in documents if "generation" in row["allowed_capabilities"]]
    distributions = {
        "document_type": dict(sorted(Counter(str(row["document_type"]) for row in documents).items())),
        "protocol_family": dict(sorted(Counter(str(row["protocol_family"]) for row in documents).items())),
        "trust_tier": dict(sorted(Counter(str(row["trust_tier"]) for row in documents).items())),
        "verification_status": dict(sorted(Counter(str(row["verification_status"]) for row in documents).items())),
        "license": dict(sorted(Counter(str(row["license"]) for row in documents).items())),
        "source_repository": dict(sorted(Counter(str(row["source_repository"]) for row in documents).items())),
        "source_family": dict(sorted(Counter(str(row.get("source_family", row["document_type"])) for row in documents).items())),
        "security_property": dict(sorted(Counter(
            str(value)
            for row in documents
            for value in (
                row.get("security_properties", {}).get("labels", [])
                if isinstance(row.get("security_properties"), Mapping)
                else row.get("security_properties", [])
            )
        ).items())),
    }
    for name, path in input_paths.items():
        if not path.is_file() or sha256_file(path) != input_hashes[name]:
            raise ValueError(f"governance input changed during build: {name}")
    for name, path in (
        ("template_validation_results", template_validation_path),
        ("protocol_census_source_manifest", census_manifest_path),
        ("phase4_benchmark", benchmark_path),
    ):
        if path.is_file() != (name in input_paths):
            raise ValueError(f"governance input changed during build: {name}")
    templates_by_id = {str(row.get("template_id")): row for row in templates}
    for document in documents:
        if document["document_type"] != "property_template" or document["verification_status"] != "fixture_pair_verified":
            continue
        template_id = str(document["document_id"]).removeprefix("template:")
        if not _bound_template_fixture_pair(templates_by_id[template_id], templates_path.parent):
            raise ValueError(f"governance template proof evidence changed during build: {template_id}")
    manifest = {
        "schema_version": SCHEMA_VERSION,
        "snapshot_at": registry.captured_at,
        "document_count": len(documents),
        "generation_document_count": len(allowed),
        "field_contract": list(REQUIRED_FIELDS),
        "field_coverage": {
            field: sum(field in row and row[field] is not None for row in documents)
            for field in REQUIRED_FIELDS
        },
        "input_sha256": input_hashes,
        "documents_sha256": hashlib.sha256(documents_bytes).hexdigest(),
        "duplicate_clusters_sha256": hashlib.sha256(cluster_bytes).hexdigest(),
        "corpus_hash": sha256_text(canonical_json({
            "schema": SCHEMA_VERSION, "inputs": input_hashes,
            "documents": hashlib.sha256(documents_bytes).hexdigest(),
            "clusters": hashlib.sha256(cluster_bytes).hexdigest(),
        })),
        "distributions": distributions,
        "duplicate_cluster_counts": {key: len(cluster_payload[key]) for key in ("exact", "normalized", "semantic")},
        "benchmark_generation_leakage_count": sum(
            row["benchmark_or_oracle"] and "generation" in row["allowed_capabilities"] for row in documents
        ),
        "locally_verified_bound_report_count": sum(
            row["verification_status"] == "locally_verified" and bool(row["verification_report_sha256"])
            for row in documents
        ),
        "violations": violations,
        "quarantine_document_ids": sorted(
            str(row["document_id"]) for row in documents
            if not row["license_verified"] or not row["source_revision"]
            or row["source_revision"] == "unknown"
        ),
        "deterministic_build": True,
    }
    manifest["manifest_contract_sha256"] = manifest_contract_sha256(manifest)
    (output / "manifest.json").write_text(
        json.dumps(manifest, ensure_ascii=False, sort_keys=True, indent=2) + "\n",
        encoding="utf-8",
        newline="\n",
    )
    return manifest


class KnowledgeGovernanceIndex:
    """Fail-closed policy lookup used by every production retrieval channel."""

    def __init__(self, root: Path, *, template_library_root: Path | None = None) -> None:
        self.root = root.resolve()
        self.template_library_root = (
            template_library_root or self.root.parent.parent / "knowledge_base/security_property_templates"
        ).resolve()
        if (template_library_root is not None
                and (not self.template_library_root.is_dir() or self.template_library_root.is_symlink())):
            raise ValueError("template library root must be an existing non-symlink directory")
        self.manifest = json.loads((self.root / "manifest.json").read_text(encoding="utf-8"))
        contract = self.manifest.get("manifest_contract_sha256")
        if contract is not None and contract != manifest_contract_sha256(self.manifest):
            raise ValueError("governance manifest contract hash does not match manifest")
        documents = [
            json.loads(line) for line in (self.root / "documents.jsonl").read_text(encoding="utf-8").splitlines() if line
        ]
        if sha256_file(self.root / "documents.jsonl") != self.manifest["documents_sha256"]:
            raise ValueError("governance documents hash does not match manifest")
        cluster_path = self.root / "duplicate_clusters.json"
        expected_clusters = self.manifest.get("duplicate_clusters_sha256")
        if expected_clusters is not None:
            if not cluster_path.is_file() or sha256_file(cluster_path) != expected_clusters:
                raise ValueError("governance duplicate-cluster hash does not match manifest")
        if contract is not None:
            repository_root = self.root.parent.parent
            input_paths = {
                "models_jsonl": repository_root / "knowledge_base/active/models.jsonl",
                "templates_jsonl": self.template_library_root / "templates.jsonl",
                "template_validation_results": self.template_library_root / "validation_results.jsonl",
                "source_registry": repository_root / "knowledge_base/source_registry.json",
                "protocol_census_source_manifest": repository_root / "knowledge_base/protocol_census/source_manifest.json",
                "phase4_benchmark": repository_root / "benchmarks/effectiveness/verifier-search-repair-v1.json",
            }
            if (input_paths["template_validation_results"].is_file()
                    and "template_validation_results" not in self.manifest.get("input_sha256", {})):
                raise ValueError("governance manifest missing template_validation_results input hash")
            for name, expected in self.manifest.get("input_sha256", {}).items():
                path = input_paths.get(str(name))
                if path is None or not path.is_file() or sha256_file(path) != str(expected):
                    raise ValueError(f"governance input hash mismatch: {name}")
            expected_corpus = sha256_text(canonical_json({
                "schema": self.manifest["schema_version"],
                "inputs": self.manifest["input_sha256"],
                "documents": self.manifest["documents_sha256"],
                "clusters": self.manifest["duplicate_clusters_sha256"],
            }))
            if expected_corpus != self.manifest.get("corpus_hash"):
                raise ValueError("governance corpus hash does not match bound inputs")
            if self.manifest.get("violations"):
                raise ValueError("governance manifest contains policy violations")
            if int(self.manifest.get("benchmark_generation_leakage_count", 0)):
                raise ValueError("governance manifest permits benchmark generation leakage")
        verified_templates = [
            row for row in documents
            if row.get("document_type") == "property_template"
            and row.get("verification_status") == "fixture_pair_verified"
        ]
        if verified_templates:
            for document in verified_templates:
                _require_current_bound_template_document(
                    document, self.template_library_root,
                    catalog_sha256=self.manifest.get("input_sha256", {}).get("templates_jsonl"),
                )
        self.by_id = {str(row["document_id"]): row for row in documents}
        self.by_source = {_path(row["source_path"]): row for row in documents}

    @property
    def corpus_hash(self) -> str:
        return str(self.manifest["corpus_hash"])

    def document_for_hit(self, hit: Mapping[str, Any]) -> Mapping[str, Any] | None:
        template_id = hit.get("template_id")
        if template_id:
            return self.by_id.get(f"template:{template_id}")
        chunk_id = str(hit.get("chunk_id") or "")
        if chunk_id.startswith("template:"):
            return self.by_id.get(chunk_id)
        if chunk_id.startswith("model:"):
            return self.by_id.get(chunk_id)
        return self.by_source.get(_path(hit.get("source_path")))

    def govern_hit(self, hit: Mapping[str, Any], *, capability: str = "generation") -> dict[str, Any] | None:
        document = self.document_for_hit(hit)
        if document is None or capability not in document.get("allowed_capabilities", []):
            return None
        if (document.get("document_type") == "property_template"
                and document.get("verification_status") == "fixture_pair_verified"):
            _require_current_bound_template_document(
                document,
                self.template_library_root,
                catalog_sha256=self.manifest.get("input_sha256", {}).get("templates_jsonl"),
            )
        return {
            **dict(hit),
            "governance": {
                "document_id": document["document_id"],
                "semantic_fingerprint": document["semantic_fingerprint"],
                "source_repository": document.get("source_repository", "legacy:unknown"),
                "source_revision": document["source_revision"],
                "license": document["license"],
                "license_verified": document["license_verified"],
                "protocol_family": document["protocol_family"],
                "trust_tier": document["trust_tier"],
                "verification_status": ("needs_revalidation" if document["verification_status"] in
                    {"locally_verified", "verified_fixture_unbound_binary"} else document["verification_status"]),
                "historical_verification_status": document["verification_status"],
                "verification_scope": (
                    "fixed template fixture pair only; no target-protocol or current-candidate proof"
                    if document["verification_status"] == "fixture_pair_verified"
                    else "stored source claim only; no live proof queue or current candidate authority"
                ),
                "verification_report_sha256": document["verification_report_sha256"],
                "allowed_capabilities": document["allowed_capabilities"],
            },
        }


__all__ = [
    "KnowledgeGovernanceIndex", "REQUIRED_FIELDS", "SCHEMA_VERSION",
    "build_governance", "governed_model", "is_benchmark_reference",
    "manifest_contract_sha256", "split_isolation_violations", "structural_fingerprint", "validate_document",
]

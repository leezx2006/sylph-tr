"""Governed, deterministic cross-protocol semantic GraphRAG.

The graph is retrieval evidence only. It never grants verification or
acceptance; those decisions remain with the obligation workflow and Tamarin.
"""

from __future__ import annotations

from collections import Counter
from contextlib import closing
import heapq
import json
from pathlib import Path
import re
import sqlite3
from typing import Any, Iterable, Mapping, Sequence

from .governance import KnowledgeGovernanceIndex, canonical_json, sha256_file, sha256_text


SCHEMA_VERSION = "3.0"
GRAPH_VERSION = "cross-protocol-semantic-graph-v3"
AUTHORITY = "retrieval_ranking_and_context_expansion_only"
NODE_KINDS = (
    "Protocol", "ProtocolFamily", "ProtocolPhase", "Role", "MessagePattern",
    "StateTransition", "SecurityProperty", "ThreatModel", "Primitive",
    "EquationalTheory", "AttackPattern", "RepairPattern", "ProofStrategy",
    "Lemma", "EvidenceDocument",
)
RELATION_WEIGHTS = {
    "EVIDENCE_FOR": 1.00, "HAS_PHASE": .94, "HAS_ROLE": .88,
    "HAS_TRANSITION": .90, "SENDS": .91, "RECEIVES": .91,
    "TRANSITIONS_TO": .86, "USES_PRIMITIVE": .86,
    "USES_EQUATIONAL_THEORY": .84, "TARGETS_PROPERTY": .96,
    "ASSUMES_THREAT_MODEL": .82, "VULNERABLE_TO": .95,
    "MITIGATED_BY": .97, "PROVED_BY": .93, "HAS_REPAIR_PATTERN": .94,
    "MEMBER_OF_FAMILY": .92, "SEMANTIC_NEAR_DUPLICATE": .22,
    "SUPERSEDES": .88,
}
TRUST_WEIGHTS = {
    "T1_locally_verified": 1.0, "T1_analyzed_reference": .96,
    "T2_trusted_unreproduced": .82, "T2_verified_fixture_unbound_binary": .78,
    "T3_teaching_or_unverified": .48, "T4_negative_or_invalid": .20,
}
FAILURE_PATTERNS = (
    (re.compile(r"vacu|executab|empty trace|honest trace", re.I), "vacuous_verification"),
    (re.compile(r"arity|argument.*order|parameter.*order", re.I), "fact_arity_or_binding_mismatch"),
    (re.compile(r"parse|syntax|unbound|identifier|scope", re.I), "parse_or_scope_error"),
    (re.compile(r"timeout|loop|nonterminat|precomputation", re.I), "timeout_or_nontermination"),
    (re.compile(r"replay|persistent acceptance|uniqu", re.I), "replay_or_noninjective_trace"),
    (re.compile(r"same rule|timepoint|strict order|#i < #j", re.I), "invalid_temporal_order"),
    (re.compile(r"compromise|reveal|leak", re.I), "key_or_state_compromise"),
)


def _tokens(value: str) -> set[str]:
    raw = {token.lower() for token in re.findall(
        r"[A-Za-z][A-Za-z0-9_\-]{1,}|[\u4e00-\u9fff]{2,}", value
    )}
    return raw | {
        part for token in raw for part in re.split(r"[_\-]", token) if len(part) > 1
    }


def _stable_id(kind: str, key: str) -> str:
    prefix = re.sub(r"[^a-z0-9]+", "_", kind.lower()).strip("_")
    return f"{prefix}:{sha256_text(key.strip().lower())[:24]}"


def _json_list(value: Any) -> list[Any]:
    if isinstance(value, list):
        return value
    if isinstance(value, str):
        try:
            loaded = json.loads(value)
            return loaded if isinstance(loaded, list) else []
        except json.JSONDecodeError:
            return []
    return []


def _manifest_contract(manifest: Mapping[str, Any]) -> str:
    return sha256_text(canonical_json({
        key: value for key, value in manifest.items() if key != "manifest_contract_sha256"
    }))


def _failure_codes(text: str) -> list[str]:
    return sorted({code for pattern, code in FAILURE_PATTERNS if pattern.search(text)})


class _UnionFind:
    def __init__(self) -> None:
        self.parent: dict[str, str] = {}

    def find(self, value: str) -> str:
        self.parent.setdefault(value, value)
        if self.parent[value] != value:
            self.parent[value] = self.find(self.parent[value])
        return self.parent[value]

    def union(self, left: str, right: str) -> None:
        a, b = self.find(left), self.find(right)
        if a != b:
            self.parent[max(a, b)] = min(a, b)


def build_cross_protocol_graph(
    governance_root: Path, output_path: Path | None = None
) -> dict[str, Any]:
    governance_root = governance_root.resolve()
    repository_root = governance_root.parent.parent
    output = (output_path or governance_root / "cross_protocol_graph.sqlite3").resolve()
    if output.exists() or output.is_symlink():
        raise FileExistsError(f"cross-protocol graph output already exists: {output}")
    graph_manifest_path = governance_root / "cross_protocol_graph_manifest.json"
    if graph_manifest_path.exists() or graph_manifest_path.is_symlink():
        raise FileExistsError(f"cross-protocol graph manifest already exists: {graph_manifest_path}")
    documents_path = governance_root / "documents.jsonl"
    clusters_path = governance_root / "duplicate_clusters.json"
    model_catalog_path = repository_root / "knowledge_base/active/model_catalog.sqlite3"
    governance_manifest_path = governance_root / "manifest.json"
    input_paths = {
        "documents": documents_path,
        "duplicate_clusters": clusters_path,
        "model_catalog": model_catalog_path,
        "governance_manifest": governance_manifest_path,
    }
    input_hashes = {name: sha256_file(path) for name, path in input_paths.items()}
    documents = [json.loads(line) for line in documents_path.read_text(encoding="utf-8").splitlines() if line]
    clusters = json.loads(clusters_path.read_text(encoding="utf-8"))
    by_source = {str(row["source_path"]).replace("\\", "/"): row for row in documents}
    by_id = {str(row["document_id"]): row for row in documents}
    nodes: dict[str, dict[str, Any]] = {}
    edges: dict[str, dict[str, Any]] = {}
    protocol_for_document: dict[str, str] = {}

    def node(
        kind: str, key: str, label: str, document: Mapping[str, Any], *,
        confidence: float, extraction_method: str,
        metadata: Mapping[str, Any] | None = None,
    ) -> str:
        node_id = str(document["document_id"]) if kind == "EvidenceDocument" else _stable_id(kind, key)
        source_document = str(document["document_id"])
        existing = nodes.get(node_id, {})
        source_documents = sorted(set(existing.get("source_documents", [])) | {source_document})
        provenance = {
            "source_documents": source_documents,
            "source_repository": document.get("source_repository"),
            "source_revision": document.get("source_revision"),
            "source_path": document.get("source_path"),
            "evidence_sha256": document.get("content_sha256"),
        }
        semantic = {
            "node_id": node_id, "kind": kind, "label": label,
            "source_documents": source_documents, "extraction_method": extraction_method,
            "metadata": dict(metadata or {}),
        }
        nodes[node_id] = {
            "node_id": node_id, "kind": kind, "label": label,
            "source_document": source_documents[0], "source_documents": source_documents,
            "provenance": provenance,
            "confidence": round(max(float(existing.get("confidence", 0)), confidence), 4),
            "extraction_method": extraction_method,
            "generation_authorized": bool(
                "generation" in document.get("allowed_capabilities", [])
                or existing.get("generation_authorized")
            ),
            "content_sha256": sha256_text(canonical_json(semantic)),
            "graph_version": GRAPH_VERSION, **dict(metadata or {}),
        }
        return node_id

    def edge(
        source: str, relation: str, target: str, document: Mapping[str, Any], *,
        confidence: float, extraction_method: str, assertion_type: str = "fact",
        metadata: Mapping[str, Any] | None = None,
    ) -> None:
        if relation not in RELATION_WEIGHTS or source not in nodes or target not in nodes:
            return
        source_document = str(document["document_id"])
        authorized = (
            "generation" in document.get("allowed_capabilities", [])
            and nodes[source]["generation_authorized"] and nodes[target]["generation_authorized"]
        )
        stable = canonical_json({
            "source": source, "relation": relation, "target": target,
            "source_document": source_document, "assertion_type": assertion_type,
            "extraction_method": extraction_method,
        })
        edge_id = f"edge:{sha256_text(stable)[:28]}"
        provenance = {
            "source_document": source_document,
            "source_repository": document.get("source_repository"),
            "source_revision": document.get("source_revision"),
            "source_path": document.get("source_path"),
            "evidence_sha256": document.get("content_sha256"),
        }
        content = {
            "edge_id": edge_id, "source": source, "relation": relation, "target": target,
            "source_document": source_document, "provenance": provenance,
            "confidence": round(confidence, 4), "extraction_method": extraction_method,
            "generation_authorized": bool(authorized), "assertion_type": assertion_type,
            "weight": RELATION_WEIGHTS[relation], "graph_version": GRAPH_VERSION,
            **dict(metadata or {}),
        }
        content["content_sha256"] = sha256_text(canonical_json(content))
        edges[edge_id] = content

    for document in documents:
        node(
            "EvidenceDocument", str(document["document_id"]), str(document["document_id"]), document,
            confidence=1.0, extraction_method="governance_manifest",
            metadata={
                "document_type": document["document_type"], "source_path": document["source_path"],
                "trust_tier": document["trust_tier"],
                "allowed_capabilities": document["allowed_capabilities"],
            },
        )

    with closing(sqlite3.connect(model_catalog_path)) as connection:
        connection.row_factory = sqlite3.Row
        model_rows = connection.execute("SELECT * FROM models ORDER BY model_id").fetchall()

    for raw_model in model_rows:
        model = dict(raw_model)
        source_path = str(model["source_path"]).replace("\\", "/")
        document = by_source.get(source_path)
        if not document:
            continue
        model_metadata = json.loads(str(model["metadata_json"]))
        structure = model_metadata.get("structure", {})
        protocol = node(
            "Protocol", str(model["model_id"]), str(model["theory_name"]), document,
            confidence=1.0, extraction_method="tamarin_model_catalog",
            metadata={
                "model_id": model["model_id"], "source_path": source_path,
                "variant_type": model.get("variant_type"),
                "verification_status": document["verification_status"],
            },
        )
        protocol_for_document[str(document["document_id"])] = protocol
        edge(str(document["document_id"]), "EVIDENCE_FOR", protocol, document,
             confidence=1.0, extraction_method="source_path_join")

        family_values = {str(document["protocol_family"]), str(model.get("protocol_archetype") or "")}
        for value in sorted(v for v in family_values if v):
            family = node("ProtocolFamily", value, value, document, confidence=.98,
                          extraction_method="governed_and_catalog_metadata")
            edge(protocol, "MEMBER_OF_FAMILY", family, document, confidence=.98,
                 extraction_method="governed_and_catalog_metadata")

        roles = [str(value) for value in _json_list(model.get("roles")) if str(value).strip()]
        role_nodes: dict[str, str] = {}
        for value in roles:
            role_nodes[value.lower()] = node(
                "Role", f"{model['model_id']}:{value}", value, document,
                confidence=.82, extraction_method="model_catalog_role_heuristic",
                metadata={"protocol_id": protocol},
            )
            edge(protocol, "HAS_ROLE", role_nodes[value.lower()], document, confidence=.82,
                 extraction_method="model_catalog_role_heuristic")

        rules = [row for row in structure.get("rules", []) if isinstance(row, Mapping)]
        previous_phase: str | None = None
        previous_transition: str | None = None
        phase_nodes: list[str] = []
        for index, rule in enumerate(rules):
            rule_name = str(rule.get("name") or f"rule_{index + 1}")
            phase = node(
                "ProtocolPhase", f"{model['model_id']}:{rule_name}", rule_name, document,
                confidence=.94, extraction_method="tamarin_rule_ast",
                metadata={
                    "protocol_id": protocol, "order": index + 1,
                    "rule_subtype": rule.get("subtype"),
                },
            )
            transition = node(
                "StateTransition", f"{model['model_id']}:{rule_name}", rule_name, document,
                confidence=.92, extraction_method="tamarin_rule_ast",
                metadata={
                    "protocol_id": protocol, "phase_id": phase, "order": index + 1,
                    "premise_facts": rule.get("premise_facts", []),
                    "conclusion_facts": rule.get("conclusion_facts", []),
                },
            )
            phase_nodes.append(phase)
            edge(protocol, "HAS_PHASE", phase, document, confidence=.94,
                 extraction_method="tamarin_rule_ast")
            edge(protocol, "HAS_TRANSITION", transition, document, confidence=.92,
                 extraction_method="tamarin_rule_ast")
            edge(phase, "TRANSITIONS_TO", transition, document, confidence=.90,
                 extraction_method="phase_transition_binding")
            if previous_phase:
                edge(previous_phase, "TRANSITIONS_TO", phase, document, confidence=.72,
                     extraction_method="source_order_inference", assertion_type="inferred")
            if previous_transition:
                edge(previous_transition, "TRANSITIONS_TO", transition, document, confidence=.72,
                     extraction_method="source_order_inference", assertion_type="inferred")
            previous_phase, previous_transition = phase, transition

            rule_tokens = _tokens(rule_name)
            matched_roles = [role for name, role in role_nodes.items() if _tokens(name) & rule_tokens]
            premise = {str(value) for value in rule.get("premise_facts", [])}
            conclusion = {str(value) for value in rule.get("conclusion_facts", [])}
            for direction, present, relation in (
                ("receive", "In" in premise, "RECEIVES"),
                ("send", "Out" in conclusion, "SENDS"),
            ):
                if not present:
                    continue
                message = node(
                    "MessagePattern", f"{model['model_id']}:{rule_name}:{direction}",
                    f"{direction}:{rule_name}", document, confidence=.88,
                    extraction_method="tamarin_in_out_fact",
                    metadata={"protocol_id": protocol, "phase_id": phase, "direction": direction},
                )
                edge(phase, relation, message, document, confidence=.88,
                     extraction_method="tamarin_in_out_fact")
                for role in matched_roles:
                    edge(role, relation, message, document, confidence=.70,
                         extraction_method="rule_name_role_inference", assertion_type="inferred")

        primitives = sorted({str(v) for v in [
            *_json_list(model.get("crypto_primitives")),
            *document.get("cryptographic_primitives", []),
        ] if str(v).strip()})
        equations = sorted({str(v) for v in document.get("equational_theories", []) if str(v).strip()})
        primitive_nodes, equation_nodes = [], []
        for value in primitives:
            item = node("Primitive", value, value, document, confidence=.96,
                        extraction_method="parsed_crypto_metadata")
            primitive_nodes.append(item)
            edge(protocol, "USES_PRIMITIVE", item, document, confidence=.96,
                 extraction_method="parsed_crypto_metadata")
        for value in equations:
            item = node("EquationalTheory", value, value, document, confidence=.96,
                        extraction_method="parsed_equational_metadata")
            equation_nodes.append(item)
            edge(protocol, "USES_EQUATIONAL_THEORY", item, document, confidence=.96,
                 extraction_method="parsed_equational_metadata")
        for primitive in primitive_nodes:
            for equation in equation_nodes:
                edge(primitive, "USES_EQUATIONAL_THEORY", equation, document, confidence=.62,
                     extraction_method="protocol_cooccurrence_inference", assertion_type="inferred")

        threat_metadata = document.get("threat_model", {})
        threat_values = sorted({str(v) for v in [
            *_json_list(model.get("attacker_models")),
            *threat_metadata.get("models", []),
            *threat_metadata.get("reveal_capabilities", []),
            threat_metadata.get("corruption_scope"),
            threat_metadata.get("network_control"),
            threat_metadata.get("reveal_timing"),
        ] if v is not None and str(v).strip()})
        for value in threat_values:
            threat = node("ThreatModel", value, value, document, confidence=.94,
                          extraction_method="governed_threat_metadata")
            edge(protocol, "ASSUMES_THREAT_MODEL", threat, document, confidence=.94,
                 extraction_method="governed_threat_metadata")

        property_values = sorted({str(value) for value in [
            *document.get("security_properties", {}).get("families", []),
            *document.get("security_properties", {}).get("labels", []),
            *document.get("security_properties", {}).get("formula_shapes", []),
        ] if str(value).strip()})
        properties: dict[str, str] = {}
        for value in property_values:
            properties[value.lower()] = node(
                "SecurityProperty", value, value, document, confidence=.95,
                extraction_method="parsed_lemma_metadata",
            )
            edge(protocol, "TARGETS_PROPERTY", properties[value.lower()], document,
                 confidence=.95, extraction_method="parsed_lemma_metadata")

        strategies = []
        for value in document.get("proof_strategies", []):
            strategies.append(node(
                "ProofStrategy", str(value), str(value), document, confidence=.90,
                extraction_method="governed_proof_strategy",
            ))
        verified = (
            str(document.get("verification_status", "")).startswith("verified")
            or str(document.get("trust_tier")) == "T1_locally_verified"
        )
        for lemma_row in structure.get("lemmas", []):
            if not isinstance(lemma_row, Mapping):
                continue
            lemma_name = str(lemma_row.get("name") or "unnamed_lemma")
            lemma = node(
                "Lemma", f"{model['model_id']}:{lemma_name}", lemma_name, document,
                confidence=.98, extraction_method="tamarin_lemma_ast",
                metadata={
                    "protocol_id": protocol, "trace_quantifier": lemma_row.get("trace_quantifier"),
                    "formula_shape": lemma_row.get("formula_shape"),
                    "verification_status": document.get("verification_status"),
                },
            )
            for label in [
                *lemma_row.get("property_labels", []),
                *lemma_row.get("property_families", []), lemma_row.get("formula_shape"),
            ]:
                prop = properties.get(str(label).lower())
                if prop:
                    edge(lemma, "TARGETS_PROPERTY", prop, document, confidence=.94,
                         extraction_method="parsed_lemma_metadata")
                    if verified:
                        edge(prop, "PROVED_BY", lemma, document, confidence=.98,
                             extraction_method="lemma_and_bound_tamarin_report")
            for strategy in strategies:
                edge(lemma, "PROVED_BY", strategy, document, confidence=.70,
                     extraction_method="document_strategy_association", assertion_type="inferred")

        attacks: list[str] = []
        repairs: list[tuple[str, str]] = []
        for value in document.get("attack_patterns", []):
            attack = node("AttackPattern", str(value), str(value), document, confidence=.90,
                          extraction_method="governed_attack_pattern")
            attacks.append(attack)
            edge(protocol, "VULNERABLE_TO", attack, document, confidence=.90,
                 extraction_method="governed_attack_pattern")
        for value in document.get("repair_patterns", []):
            repair = node("RepairPattern", str(value), str(value), document, confidence=.90,
                          extraction_method="governed_repair_pattern")
            repairs.append((repair, str(value)))
            edge(protocol, "HAS_REPAIR_PATTERN", repair, document, confidence=.90,
                 extraction_method="governed_repair_pattern")
        marker = " ".join([
            source_path, str(model.get("theory_name", "")),
            str(model.get("variant_type", "")), " ".join(threat_values),
        ]).lower()
        if "replay_repair" in marker:
            failure = node(
                "AttackPattern", "tamarin_failure:replay_or_noninjective_trace",
                "Tamarin failure: replay_or_noninjective_trace", document,
                confidence=.86, extraction_method="verified_model_identity_classifier",
                metadata={"failure_code": "replay_or_noninjective_trace"},
            )
            repair = node(
                "RepairPattern", "replay_unique_acceptance_state",
                "Replay repair with linear unique-acceptance state", document,
                confidence=.86, extraction_method="verified_model_identity_classifier",
            )
            attacks.append(failure)
            repairs.append((repair, "replay unique acceptance repair"))
            edge(protocol, "VULNERABLE_TO", failure, document, confidence=.72,
                 extraction_method="model_purpose_inference", assertion_type="inferred")
            edge(protocol, "HAS_REPAIR_PATTERN", repair, document, confidence=.86,
                 extraction_method="verified_model_identity_classifier")
        if "state_compromise_recovery" in marker:
            failure = node(
                "AttackPattern", "tamarin_failure:key_or_state_compromise",
                "Tamarin failure: key_or_state_compromise", document,
                confidence=.88, extraction_method="verified_model_identity_classifier",
                metadata={"failure_code": "key_or_state_compromise"},
            )
            repair = node(
                "RepairPattern", "state_compromise_epoch_recovery",
                "Epoch update after state compromise", document,
                confidence=.88, extraction_method="verified_model_identity_classifier",
            )
            attacks.append(failure)
            repairs.append((repair, "state compromise epoch recovery"))
            edge(protocol, "VULNERABLE_TO", failure, document, confidence=.76,
                 extraction_method="model_purpose_inference", assertion_type="inferred")
            edge(protocol, "HAS_REPAIR_PATTERN", repair, document, confidence=.88,
                 extraction_method="verified_model_identity_classifier")
        elif any(value in marker for value in ("key_reveal", "state_corruption")):
            failure = node(
                "AttackPattern", "tamarin_failure:key_or_state_compromise",
                "Tamarin failure: key_or_state_compromise", document,
                confidence=.74, extraction_method="threat_model_classifier",
                metadata={"failure_code": "key_or_state_compromise"},
            )
            attacks.append(failure)
            edge(protocol, "VULNERABLE_TO", failure, document, confidence=.74,
                 extraction_method="threat_model_classifier", assertion_type="inferred")
        if "fixed" in marker and not repairs:
            repair = node(
                "RepairPattern", f"{model['model_id']}:fixed_binding_variant",
                f"Verified fixed binding variant: {model['theory_name']}", document,
                confidence=.72, extraction_method="variant_name_classifier",
            )
            repairs.append((repair, "fixed binding repair"))
            edge(protocol, "HAS_REPAIR_PATTERN", repair, document, confidence=.72,
                 extraction_method="variant_name_classifier", assertion_type="inferred")
        for attack in attacks:
            for repair, _text in repairs:
                edge(attack, "MITIGATED_BY", repair, document, confidence=.64,
                     extraction_method="same_document_attack_repair_inference", assertion_type="inferred")
        for repair, text in repairs:
            for code in _failure_codes(text):
                failure = node(
                    "AttackPattern", f"tamarin_failure:{code}", f"Tamarin failure: {code}",
                    document, confidence=.76, extraction_method="repair_text_failure_classifier",
                    metadata={"failure_code": code},
                )
                edge(failure, "MITIGATED_BY", repair, document, confidence=.72,
                     extraction_method="repair_text_failure_classifier", assertion_type="inferred")
                if code in {"replay_or_noninjective_trace", "key_or_state_compromise"}:
                    for phase in phase_nodes:
                        edge(phase, "VULNERABLE_TO", failure, document, confidence=.58,
                             extraction_method="phase_failure_scope_inference", assertion_type="inferred")

    # Keep every evidence record connected without granting it protocol or
    # proof authority.  These edges restate governed metadata and remain
    # unauthorized when the document is quarantined.
    for document in documents:
        doc_id = str(document["document_id"])
        family = node(
            "ProtocolFamily", str(document["protocol_family"]), str(document["protocol_family"]),
            document, confidence=.98, extraction_method="governance_manifest",
        )
        edge(doc_id, "MEMBER_OF_FAMILY", family, document, confidence=.98,
             extraction_method="governance_manifest")
        for value in [
            *document.get("security_properties", {}).get("families", []),
            *document.get("security_properties", {}).get("labels", []),
            *document.get("security_properties", {}).get("formula_shapes", []),
        ]:
            if not str(value).strip():
                continue
            prop = node("SecurityProperty", str(value), str(value), document, confidence=.95,
                        extraction_method="governance_manifest")
            edge(doc_id, "TARGETS_PROPERTY", prop, document, confidence=.95,
                 extraction_method="governance_manifest")
        for value in document.get("attack_patterns", []):
            attack = node("AttackPattern", str(value), str(value), document, confidence=.90,
                          extraction_method="governance_manifest")
            edge(doc_id, "VULNERABLE_TO", attack, document, confidence=.90,
                 extraction_method="governance_manifest")
        for value in document.get("repair_patterns", []):
            repair = node("RepairPattern", str(value), str(value), document, confidence=.90,
                          extraction_method="governance_manifest")
            edge(doc_id, "HAS_REPAIR_PATTERN", repair, document, confidence=.90,
                 extraction_method="governance_manifest")
    # Templates supply property → lemma → proof-strategy and failure → repair
    # paths without being presented as protocol models.
    for document in documents:
        if document["document_type"] != "property_template":
            continue
        doc_id = str(document["document_id"])
        for label in document.get("security_properties", {}).get("labels", []):
            prop = node("SecurityProperty", str(label), str(label), document, confidence=.98,
                        extraction_method="property_template_metadata")
            lemma = node(
                "Lemma", f"{doc_id}:{label}", f"template:{label}", document,
                confidence=.88, extraction_method="verified_property_template",
                metadata={"verification_status": document.get("verification_status")},
            )
            edge(prop, "PROVED_BY", lemma, document, confidence=.88,
                 extraction_method="verified_property_template")
            for value in document.get("proof_strategies", []):
                strategy = node("ProofStrategy", str(value), str(value), document, confidence=.90,
                                extraction_method="governed_proof_strategy")
                edge(lemma, "PROVED_BY", strategy, document, confidence=.78,
                     extraction_method="property_template_strategy")
        for text in document.get("repair_patterns", []):
            repair = node("RepairPattern", str(text), str(text), document, confidence=.90,
                          extraction_method="governed_repair_pattern")
            for code in _failure_codes(str(text)):
                failure = node(
                    "AttackPattern", f"tamarin_failure:{code}", f"Tamarin failure: {code}",
                    document, confidence=.76, extraction_method="repair_text_failure_classifier",
                    metadata={"failure_code": code},
                )
                edge(failure, "MITIGATED_BY", repair, document, confidence=.72,
                     extraction_method="repair_text_failure_classifier", assertion_type="inferred")

    for cluster in clusters.get("semantic", []):
        members = sorted(str(value) for value in cluster.get("document_ids", []))
        if len(members) < 2:
            continue
        for left, right in zip(members, members[1:]):
            left_node, right_node = protocol_for_document.get(left, left), protocol_for_document.get(right, right)
            document = by_id.get(left)
            if not document or left_node not in nodes or right_node not in nodes:
                continue
            edge(left_node, "SEMANTIC_NEAR_DUPLICATE", right_node, document, confidence=.93,
                 extraction_method="deterministic_structural_fingerprint")
            edge(right_node, "SEMANTIC_NEAR_DUPLICATE", left_node, document, confidence=.93,
                 extraction_method="deterministic_structural_fingerprint")

    ordered_nodes = [nodes[key] for key in sorted(nodes)]
    ordered_edges = [edges[key] for key in sorted(edges)]
    graph_hash = sha256_text(canonical_json({
        "version": GRAPH_VERSION, "nodes": ordered_nodes, "edges": ordered_edges,
    }))
    with closing(sqlite3.connect(output)) as connection:
        connection.executescript("""
            CREATE TABLE nodes (
                node_id TEXT PRIMARY KEY, kind TEXT NOT NULL, label TEXT NOT NULL,
                source_document TEXT NOT NULL, provenance_json TEXT NOT NULL,
                confidence REAL NOT NULL, extraction_method TEXT NOT NULL,
                generation_authorized INTEGER NOT NULL, content_sha256 TEXT NOT NULL,
                graph_version TEXT NOT NULL, metadata_json TEXT NOT NULL
            ) WITHOUT ROWID;
            CREATE TABLE edges (
                edge_id TEXT PRIMARY KEY, source TEXT NOT NULL, relation TEXT NOT NULL,
                target TEXT NOT NULL, source_document TEXT NOT NULL,
                provenance_json TEXT NOT NULL, confidence REAL NOT NULL,
                extraction_method TEXT NOT NULL, generation_authorized INTEGER NOT NULL,
                content_sha256 TEXT NOT NULL, graph_version TEXT NOT NULL,
                assertion_type TEXT NOT NULL, weight REAL NOT NULL, metadata_json TEXT NOT NULL
            ) WITHOUT ROWID;
            CREATE INDEX edges_source ON edges(source);
            CREATE INDEX edges_target ON edges(target);
            CREATE INDEX nodes_kind ON nodes(kind);
        """)
        connection.executemany("INSERT INTO nodes VALUES (?,?,?,?,?,?,?,?,?,?,?)", [
            (
                row["node_id"], row["kind"], row["label"], row["source_document"],
                canonical_json({
                    "document_id": row["source_document"],
                    "governance_manifest": "knowledge_base/governance/documents.jsonl",
                }), row["confidence"], row["extraction_method"],
                int(row["generation_authorized"]), row["content_sha256"], row["graph_version"],
                canonical_json({
                    key: value for key, value in row.items() if key not in {
                        "node_id", "kind", "label", "source_document", "source_documents",
                        "provenance", "confidence", "extraction_method",
                        "generation_authorized", "content_sha256", "graph_version",
                    }
                }),
            ) for row in ordered_nodes
        ])
        connection.executemany("INSERT INTO edges VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?)", [
            (
                row["edge_id"], row["source"], row["relation"], row["target"],
                row["source_document"], canonical_json({
                    "document_id": row["source_document"],
                    "governance_manifest": "knowledge_base/governance/documents.jsonl",
                }), row["confidence"],
                row["extraction_method"], int(row["generation_authorized"]),
                row["content_sha256"], row["graph_version"], row["assertion_type"],
                row["weight"], canonical_json({
                    key: value for key, value in row.items() if key not in {
                        "edge_id", "source", "relation", "target", "source_document",
                        "provenance", "confidence", "extraction_method",
                        "generation_authorized", "content_sha256", "graph_version",
                        "assertion_type", "weight",
                    }
                }),
            ) for row in ordered_edges
        ])
        connection.commit()
        integrity = connection.execute("PRAGMA integrity_check").fetchone()[0]

    union, degree = _UnionFind(), Counter()
    for row in ordered_nodes:
        union.find(row["node_id"])
    for row in ordered_edges:
        union.union(row["source"], row["target"])
        degree[row["source"]] += 1
        degree[row["target"]] += 1
    component_sizes = Counter(union.find(row["node_id"]) for row in ordered_nodes)
    for name, path in input_paths.items():
        if sha256_file(path) != input_hashes[name]:
            raise ValueError(f"cross-protocol graph input changed during build: {name}")
    manifest = {
        "schema_version": SCHEMA_VERSION, "graph_version": GRAPH_VERSION,
        "graph_hash": graph_hash,
        "governance_corpus_hash": json.loads(
            (governance_root / "manifest.json").read_text(encoding="utf-8")
        )["corpus_hash"],
        "input_sha256": input_hashes,
        "nodes": len(ordered_nodes), "edges": len(ordered_edges),
        "node_kinds": dict(sorted(Counter(row["kind"] for row in ordered_nodes).items())),
        "relation_types": dict(sorted(Counter(row["relation"] for row in ordered_edges).items())),
        "assertion_types": dict(sorted(Counter(row["assertion_type"] for row in ordered_edges).items())),
        "generation_authorized_nodes": sum(bool(row["generation_authorized"]) for row in ordered_nodes),
        "generation_authorized_edges": sum(bool(row["generation_authorized"]) for row in ordered_edges),
        "connected_components": len(component_sizes),
        "largest_component_nodes": max(component_sizes.values(), default=0),
        "isolated_nodes": sum(degree[row["node_id"]] == 0 for row in ordered_nodes),
        "authority": AUTHORITY, "proof_authority": "none_tamarin_and_obligation_closure_only",
        "node_contract_fields": [
            "stable_id", "source_document", "provenance", "confidence",
            "extraction_method", "generation_authorized", "content_sha256", "graph_version",
        ],
        "edge_contract_fields": [
            "stable_id", "source_document", "provenance", "confidence",
            "extraction_method", "generation_authorized", "content_sha256",
            "graph_version", "assertion_type",
        ],
        "sqlite_sha256": sha256_file(output), "sqlite_integrity": integrity,
        "deterministic_content": True,
    }
    manifest["manifest_contract_sha256"] = _manifest_contract(manifest)
    graph_manifest_path.write_text(
        json.dumps(manifest, ensure_ascii=False, sort_keys=True, indent=2) + "\n",
        encoding="utf-8",
        newline="\n",
    )
    return manifest


class CrossProtocolGraphRag:
    """Governed multi-hop semantic expansion across protocol documents."""

    namespace = "cross_protocol_semantic_graph"

    def __init__(
        self, graph_path: Path, graph_manifest: Path, chunk_catalog: Path,
        governance: KnowledgeGovernanceIndex, *, max_expansion_hits: int = 4,
        max_hops: int = 5, node_budget: int = 600,
    ) -> None:
        self.graph_path, self.chunk_catalog = graph_path.resolve(), chunk_catalog.resolve()
        self.governance = governance
        self.manifest = json.loads(graph_manifest.read_text(encoding="utf-8"))
        if self.manifest.get("manifest_contract_sha256") != _manifest_contract(self.manifest):
            raise ValueError("cross-protocol graph manifest contract mismatch")
        input_paths = {
            "documents": governance.root / "documents.jsonl",
            "duplicate_clusters": governance.root / "duplicate_clusters.json",
            "model_catalog": governance.root.parent.parent / "knowledge_base/active/model_catalog.sqlite3",
            "governance_manifest": governance.root / "manifest.json",
        }
        expected_inputs = self.manifest.get("input_sha256", {})
        if not {"documents", "duplicate_clusters", "model_catalog"}.issubset(expected_inputs):
            raise ValueError("graph manifest missing required input hashes")
        for name, expected_hash in expected_inputs.items():
            path = input_paths.get(name)
            if path is None or not path.is_file() or sha256_file(path) != expected_hash:
                raise ValueError(f"cross-protocol graph input hash mismatch: {name}")
        if sha256_file(self.graph_path) != self.manifest["sqlite_sha256"]:
            raise ValueError("cross-protocol graph hash does not match manifest")
        if self.manifest["governance_corpus_hash"] != governance.corpus_hash:
            raise ValueError("cross-protocol graph was built from a different governance corpus")
        self.max_expansion_hits = max(1, min(int(max_expansion_hits), 8))
        self.max_hops = max(2, min(int(max_hops), 6))
        self.node_budget = max(50, min(int(node_budget), 2000))

    @property
    def graph_hash(self) -> str:
        return str(self.manifest["graph_hash"])

    def stats(self) -> dict[str, Any]:
        return {
            "enabled": True, "namespace": self.namespace,
            "schema_version": self.manifest["schema_version"],
            "graph_version": self.manifest["graph_version"], "graph_hash": self.graph_hash,
            "edge_count": self.manifest["edges"], "node_count": self.manifest["nodes"],
            "node_kinds": self.manifest["node_kinds"],
            "relation_types": self.manifest["relation_types"],
            "assertion_types": self.manifest["assertion_types"],
            "connected_components": self.manifest["connected_components"],
            "largest_component_nodes": self.manifest["largest_component_nodes"],
            "isolated_nodes": self.manifest["isolated_nodes"],
            "authority": self.manifest["authority"],
            "proof_authority": self.manifest["proof_authority"], "max_hops": self.max_hops,
        }

    def _node(self, connection: sqlite3.Connection, node_id: str) -> dict[str, Any] | None:
        row = connection.execute(
            "SELECT node_id,kind,label,source_document,provenance_json,confidence,"
            "extraction_method,generation_authorized,content_sha256,graph_version,metadata_json "
            "FROM nodes WHERE node_id=?", (node_id,),
        ).fetchone()
        if not row:
            return None
        item = {
            "node_id": row[0], "kind": row[1], "label": row[2],
            "source_document": row[3], "provenance": json.loads(row[4]),
            "confidence": row[5], "extraction_method": row[6],
            "generation_authorized": bool(row[7]), "content_sha256": row[8],
            "graph_version": row[9],
        }
        item.update(json.loads(row[10]))
        return item

    @staticmethod
    def _desired_relations(query_tokens: set[str]) -> set[str]:
        desired: set[str] = set()
        identity_intent = bool(query_tokens & {
            "holder", "binding", "credential", "oauth", "openid", "openid4vci", "凭证",
        })
        if query_tokens & {"repair", "fix", "fixed", "failure", "error", "attack", "recovery", "mitigation", "修复", "失败", "攻击", "恢复"}:
            desired |= {"VULNERABLE_TO", "MITIGATED_BY", "HAS_REPAIR_PATTERN"}
        if query_tokens & {"phase", "message", "state", "send", "receive", "阶段", "消息", "状态"}:
            desired |= {"HAS_PHASE", "HAS_TRANSITION", "SENDS", "RECEIVES", "TRANSITIONS_TO"}
        if query_tokens & {"lemma", "property", "证明", "引理", "性质"} or (
            "proof" in query_tokens and not identity_intent
        ):
            desired |= {"TARGETS_PROPERTY", "PROVED_BY"}
        if query_tokens & {"primitive", "equation", "algebra", "原语", "等式"}:
            desired |= {"USES_PRIMITIVE", "USES_EQUATIONAL_THEORY"}
        if query_tokens & {"compromise", "reveal", "threat", "corruption", "泄露", "威胁"}:
            desired |= {"ASSUMES_THREAT_MODEL", "VULNERABLE_TO", "MITIGATED_BY"}
        if identity_intent or query_tokens & {"verifier", "角色"}:
            desired |= {"HAS_ROLE", "USES_PRIMITIVE", "MEMBER_OF_FAMILY"}
        return desired

    def _protocol_nodes(self, connection: sqlite3.Connection, document_ids: Sequence[str]) -> list[str]:
        result = list(document_ids)
        for document_id in document_ids:
            rows = connection.execute(
                "SELECT target FROM edges WHERE source=? AND relation='EVIDENCE_FOR' "
                "AND generation_authorized=1 ORDER BY target", (document_id,),
            ).fetchall()
            result.extend(str(row[0]) for row in rows)
        return list(dict.fromkeys(result))

    def _neighbors(
        self, connection: sqlite3.Connection, node_id: str, *, ablation: str,
        removed_relations: set[str], query_tokens: set[str],
    ) -> list[tuple[str, dict[str, Any]]]:
        rows = connection.execute(
            "SELECT edge_id,source,relation,target,source_document,provenance_json,"
            "confidence,extraction_method,generation_authorized,content_sha256,"
            "graph_version,assertion_type,weight,metadata_json FROM edges "
            "WHERE generation_authorized=1 "
            "AND (source=? OR target=?) ORDER BY edge_id LIMIT 5000", (node_id, node_id),
        ).fetchall()
        result: list[tuple[str, dict[str, Any]]] = []
        shuffled_candidates: list[tuple[str]] = []
        if ablation == "shuffle":
            shuffled_candidates = connection.execute(
                "SELECT node_id FROM nodes WHERE generation_authorized=1 ORDER BY node_id LIMIT 4096"
            ).fetchall()
        for row in rows:
            item = {
                "edge_id": row[0], "source": row[1], "relation": row[2], "target": row[3],
                "source_document": row[4], "provenance": json.loads(row[5]),
                "confidence": row[6], "extraction_method": row[7],
                "generation_authorized": bool(row[8]), "content_sha256": row[9],
                "graph_version": row[10], "assertion_type": row[11], "weight": row[12],
            }
            item.update(json.loads(row[13]))
            if item["relation"] in removed_relations:
                continue
            other = item["target"] if item["source"] == node_id else item["source"]
            if shuffled_candidates:
                other = str(shuffled_candidates[int(sha256_text(item["edge_id"]), 16) % len(shuffled_candidates)][0])
            result.append((other, item))
        if ablation != "shuffle":
            desired = self._desired_relations(query_tokens)
            def relevance(row: tuple[str, dict[str, Any]]) -> tuple[float, str]:
                other_node = self._node(connection, row[0]) or {}
                overlap = len(_tokens(str(other_node.get("label", ""))) & query_tokens)
                edge = row[1]
                score = (
                    3.0 * overlap + float(edge["weight"]) * float(edge["confidence"])
                    + (0.15 if edge.get("assertion_type") == "fact" else 0.0)
                    + (1.25 if edge.get("relation") in desired else 0.0)
                )
                return (-score, str(edge["edge_id"]))
            result.sort(key=relevance)
        return result

    def query_paths(
        self, *, query: str, seed_documents: Sequence[str], ablation: str = "none",
        removed_relations: Iterable[str] = (), max_paths: int = 120,
    ) -> dict[str, Any]:
        if ablation not in {"none", "shuffle"}:
            raise ValueError("unknown graph ablation")
        removed = {str(value) for value in removed_relations}
        query_tokens = _tokens(query)
        desired_relations = self._desired_relations(query_tokens)
        with closing(sqlite3.connect(self.graph_path)) as connection:
            seeds = self._protocol_nodes(connection, seed_documents)
            queue: list[tuple[float, int, str, list[str], list[dict[str, Any]], float]] = []
            serial = 0
            for seed in seeds:
                heapq.heappush(queue, (-1.0, serial, seed, [seed], [], 1.0))
                serial += 1
            visited: dict[tuple[str, int], float] = {}
            paths: list[dict[str, Any]] = []
            expanded_nodes = 0
            while queue and expanded_nodes < self.node_budget:
                _priority, _serial, current, node_path, edge_path, score = heapq.heappop(queue)
                depth = len(edge_path)
                key = (current, depth)
                if score <= visited.get(key, -1.0):
                    continue
                visited[key], expanded_nodes = score, expanded_nodes + 1
                current_node = self._node(connection, current)
                if current_node and depth >= 2 and current_node.get("kind") in {
                    "EvidenceDocument", "Protocol", "Lemma"
                }:
                    target_document = str(current_node.get("source_document") or "")
                    if current_node.get("kind") == "EvidenceDocument":
                        target_document = current
                    if target_document and target_document not in seed_documents:
                        governed = self.governance.by_id.get(target_document)
                        if governed and "generation" in governed.get("allowed_capabilities", []):
                            overlap = len(_tokens(str(current_node.get("label", ""))) & query_tokens)
                            trust = TRUST_WEIGHTS.get(str(governed.get("trust_tier")), .4)
                            final_score = score * trust * (1 + .25 * min(overlap, 4)) / (1 + .10 * depth)
                            path_relations = {edge["relation"] for edge in edge_path}
                            if desired_relations:
                                matched = len(path_relations & desired_relations)
                                final_score *= (1 + .35 * matched) if matched else .45
                            repair_intent = bool(query_tokens & {
                                "repair", "recovery", "mitigation", "fix", "修复", "恢复",
                            })
                            if repair_intent:
                                if {"VULNERABLE_TO", "MITIGATED_BY"} <= path_relations:
                                    final_score *= 3.0
                                elif not path_relations & {"MITIGATED_BY", "HAS_REPAIR_PATTERN"}:
                                    final_score *= .20
                            identity_intent = bool(query_tokens & {
                                "holder", "binding", "credential", "oauth", "openid",
                                "openid4vci", "凭证",
                            })
                            if identity_intent:
                                final_score *= 2.5 if "MEMBER_OF_FAMILY" in path_relations else .25
                            paths.append({
                                "namespace": self.namespace,
                                "source_document": seed_documents[0] if seed_documents else None,
                                "selected_document": target_document, "distance": depth,
                                "nodes": list(node_path),
                                "edges": [{
                                    "edge_id": edge["edge_id"], "from": edge["source"],
                                    "relation": edge["relation"], "to": edge["target"],
                                    "confidence": edge["confidence"],
                                    "assertion_type": edge["assertion_type"],
                                    "source_document": edge["source_document"],
                                    "generation_authorized": edge["generation_authorized"],
                                } for edge in edge_path],
                                "relations": [edge["relation"] for edge in edge_path],
                                "score": round(final_score, 8),
                                "path_content_sha256": sha256_text(canonical_json({
                                    "nodes": node_path, "edges": [e["edge_id"] for e in edge_path],
                                })),
                            })
                if depth >= self.max_hops:
                    continue
                for other, item in self._neighbors(
                    connection, current, ablation=ablation, removed_relations=removed,
                    query_tokens=query_tokens,
                ):
                    if other in node_path:
                        continue
                    other_node = self._node(connection, other)
                    if not other_node or not other_node.get("generation_authorized"):
                        continue
                    traversed_relations = {edge["relation"] for edge in edge_path}
                    repair_intent = bool(query_tokens & {
                        "repair", "recovery", "mitigation", "fix", "修复", "恢复",
                    })
                    # Once a repair-oriented walk has reached an attack, follow
                    # the causal attack->repair chain instead of flooding the
                    # queue with every protocol vulnerable to the same attack.
                    if (
                        repair_intent and current_node
                        and current_node.get("kind") == "AttackPattern"
                        and "VULNERABLE_TO" in traversed_relations
                        and item.get("relation") != "MITIGATED_BY"
                    ):
                        continue
                    if (
                        repair_intent and current_node
                        and current_node.get("kind") == "RepairPattern"
                        and "MITIGATED_BY" in traversed_relations
                        and item.get("relation") != "HAS_REPAIR_PATTERN"
                    ):
                        continue
                    edge_score = float(item["weight"]) * float(item["confidence"])
                    if item.get("assertion_type") == "inferred":
                        edge_score *= .82
                    next_score = score * edge_score
                    overlap = len(_tokens(str(other_node.get("label", ""))) & query_tokens)
                    priority = next_score * (1 + .35 * min(overlap, 4))
                    if item.get("relation") in desired_relations:
                        priority *= 1.45
                    if item.get("relation") == "MITIGATED_BY":
                        priority *= 1.35
                    if (
                        item.get("relation") == "MITIGATED_BY"
                        and "VULNERABLE_TO" in traversed_relations
                    ):
                        priority *= 5.0
                    if (
                        item.get("relation") == "HAS_REPAIR_PATTERN"
                        and "MITIGATED_BY" in traversed_relations
                    ):
                        priority *= 3.0
                    heapq.heappush(
                        queue,
                        (-priority, serial, other, [*node_path, other], [*edge_path, item], next_score),
                    )
                    serial += 1
        paths.sort(key=lambda row: (
            -row["score"], row["selected_document"], row["path_content_sha256"],
        ))
        unique, seen = [], set()
        for path in paths:
            if path["selected_document"] in seen:
                continue
            seen.add(path["selected_document"])
            unique.append(path)
        graph_query = {
            "query": query, "query_sha256": sha256_text(query), "seed_nodes": seeds,
            "seed_documents": list(seed_documents),
            "removed_relations": sorted(removed), "ablation": ablation,
            "max_hops": self.max_hops, "node_budget": self.node_budget,
        }
        return {
            "graph_query": graph_query, "paths": unique[:max_paths],
            "traversed_path_count": len(paths), "expanded_nodes": expanded_nodes,
        }

    def _representative_chunk(
        self, document: Mapping[str, Any], query_tokens: set[str]
    ) -> dict[str, Any] | None:
        with closing(sqlite3.connect(self.chunk_catalog)) as connection:
            connection.row_factory = sqlite3.Row
            rows = connection.execute(
                "SELECT metadata_json FROM chunks WHERE source_path=? ORDER BY chunk_id LIMIT 200",
                (document["source_path"],),
            ).fetchall()
        kind_bonus = {"complete_model": 5, "rule": 3, "lemma": 2, "generation_pair": 5}
        ranked = []
        for index, row in enumerate(rows):
            item = json.loads(row["metadata_json"])
            score = len(query_tokens & _tokens(
                f"{item.get('title','')} {item.get('text','')}"
            )) + kind_bonus.get(str(item.get("kind")), 0)
            ranked.append((score, -index, item))
        if not ranked:
            return None
        item = max(ranked, key=lambda row: (row[0], row[1]))[2]
        return {
            "chunk_id": str(item["chunk_id"]), "context_type": "code_example",
            "source_path": str(item["source_path"]), "source_sha256": str(item["source_sha256"]),
            "source_tier": str(item.get("source_tier", "knowledge_base")),
            "source_family": str(item.get("source_family", "knowledge_base")),
            "kind": str(item.get("kind", "document")), "title": str(item.get("title", "model")),
            "quality": item.get("quality"),
            "property_families": list(item.get("property_families", [])),
            "text": str(item.get("text", ""))[:6000],
        }

    def expand(
        self, *, query: str, obligation_ids: Iterable[str], hits: Sequence[Mapping[str, Any]],
        graph_rerank: bool = True, enabled: bool = True, graph_ablation: str = "none",
        removed_relation_types: Iterable[str] = (),
    ) -> dict[str, Any]:
        governed_hits = [
            governed for hit in hits
            if (governed := self.governance.govern_hit(hit)) is not None
        ]
        if not enabled:
            context_hash = sha256_text(canonical_json([row.get("chunk_id") for row in governed_hits]))
            return {"hits": governed_hits, "graph": {
                **self.stats(), "enabled": False, "seed_count": 0, "path_count": 0,
                "cross_protocol_related_documents": 0, "expansion_count": 0,
                "rerank_enabled": False, "selected_paths": [], "selected_documents": [],
                "context_hash": context_hash, "safe_fallback": True,
                "ablation_reason": "cross_protocol_graph_disabled",
            }}
        # Use the strongest protocol/code hit as the semantic anchor.  A
        # property template is a guardrail, not the protocol whose phases and
        # threats should seed cross-protocol traversal.
        seed_hit = next(
            (row for row in governed_hits if row.get("context_type") != "property_template"),
            governed_hits[0] if governed_hits else None,
        )
        seed_documents = list(dict.fromkeys(
            str(document["document_id"])
            for hit in ([seed_hit] if seed_hit else [])
            if (document := self.governance.document_for_hit(hit)) is not None
        ))
        query_result = self.query_paths(
            query=f"{query} {' '.join(obligation_ids)}", seed_documents=seed_documents,
            ablation=graph_ablation, removed_relations=removed_relation_types,
        )
        best_path = {path["selected_document"]: path for path in query_result["paths"]}
        rows, present = [], set()
        for hit in governed_hits:
            document = self.governance.document_for_hit(hit)
            document_id = str(document["document_id"]) if document else ""
            present.add(document_id)
            path = best_path.get(document_id)
            graph_score = float(path["score"]) if path else 0.0
            hit["graph_paths"] = [path] if path else []
            hit["graph_score"] = round(graph_score, 8)
            contribution = .30 * graph_score if graph_rerank else 0.0
            hit["graph_rerank_contribution"] = round(contribution, 8)
            hit["retrieval_score"] = round(float(hit.get("score", 0.0) or 0.0) + contribution, 8)
            rows.append(hit)
        expansion_count, query_tokens = 0, _tokens(query)
        for path in query_result["paths"]:
            document_id = str(path["selected_document"])
            if document_id in present or expansion_count >= self.max_expansion_hits:
                continue
            document = self.governance.by_id.get(document_id)
            candidate = self._representative_chunk(document, query_tokens) if document else None
            governed = self.governance.govern_hit(candidate) if candidate else None
            if governed is None:
                continue
            contribution = round(.30 * float(path["score"]), 8) if graph_rerank else 0.0
            governed.update({
                "graph_only_expansion": True, "graph_paths": [path],
                "graph_score": path["score"], "graph_rerank_contribution": contribution,
                "score": 0.0, "retrieval_score": contribution,
                "fusion": {
                    "method": "cross_protocol_semantic_graph_expansion",
                    "channels": {"cross_protocol_graph": {
                        "rank": expansion_count + 1, "contribution": contribution,
                    }},
                },
            })
            rows.append(governed)
            present.add(document_id)
            expansion_count += 1
        rows.sort(key=lambda row: (
            -float(row.get("retrieval_score", 0.0)), str(row.get("chunk_id", "")),
        ))
        # Keep one verified property template as the first guardrail, while
        # allowing graph evidence to compete with additional templates.
        leading_template = next(
            (row for row in rows if row.get("context_type") == "property_template"), None
        )
        primary_seed = next(
            (row for row in rows if row is seed_hit),
            next((row for row in rows if row.get("context_type") != "property_template"), None),
        )
        pinned = [row for row in (leading_template, primary_seed) if row is not None]
        selected = pinned + [
            row for row in rows if all(row is not item for item in pinned)
        ][:max(0, len(governed_hits) - len(pinned))]
        selected_paths = [
            path for row in selected for path in row.get("graph_paths", [])
            if isinstance(path, Mapping)
        ]
        selected_documents = list(dict.fromkeys(
            str(path["selected_document"]) for path in selected_paths
        ))
        context_hash = sha256_text(canonical_json([{
            "chunk_id": row.get("chunk_id"), "source_sha256": row.get("source_sha256"),
            "graph_contribution": row.get("graph_rerank_contribution"),
            "path_hashes": [p.get("path_content_sha256") for p in row.get("graph_paths", [])],
        } for row in selected]))
        return {"hits": selected, "graph": {
            **self.stats(), "seed_count": len(seed_documents),
            "path_count": query_result["traversed_path_count"],
            "cross_protocol_related_documents": len(best_path),
            "expansion_count": expansion_count, "rerank_enabled": bool(graph_rerank),
            "graph_query": query_result["graph_query"],
            "selected_paths": selected_paths, "selected_documents": selected_documents,
            "context_hash": context_hash, "safe_fallback": not bool(selected_paths),
            "expanded_nodes": query_result["expanded_nodes"],
            "ranking": [
                "governed_seed_score", "multi_hop_path_score", "edge_confidence",
                "fact_before_inference", "source_trust", "query_overlap",
            ],
        }}


__all__ = [
    "AUTHORITY", "GRAPH_VERSION", "NODE_KINDS", "CrossProtocolGraphRag",
    "RELATION_WEIGHTS", "build_cross_protocol_graph",
]

"""Deterministic, bounded graph expansion for Hybrid Tamarin RAG.

The graph is derived from the model catalog's parsed rule/fact/action/lemma
relations.  It is retrieval context only: none of its nodes or paths are
trusted obligation evidence.
"""

from __future__ import annotations

from collections import defaultdict, deque
from contextlib import closing
import hashlib
import json
from pathlib import Path
import sqlite3
from typing import Any, Iterable, Mapping, Sequence


RELATION_MAP = {
    "produces_fact": "PRODUCES",
    "consumes_fact": "CONSUMED_BY",
    "emits_action": "EMITS",
    "supports_lemma": "SUPPORTS",
}
RELATION_WEIGHTS = {
    "SUPPORTS": 1.0,
    "EMITS": 0.9,
    "PRODUCES": 0.8,
    "CONSUMED_BY": 0.75,
    "CONTAINS": 0.6,
}
SOURCE_WEIGHTS = {
    "locally_verified_template": 1.0,
    "official": 1.0,
    "official_verified": 1.0,
    "community_verified": 0.85,
    "knowledge_base": 0.65,
}


def _tokens(value: str) -> set[str]:
    import re

    return {
        token.lower()
        for token in re.findall(r"[A-Za-z][A-Za-z0-9_]{1,}|[\u4e00-\u9fff]{2,}", value)
    }


def _file_sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for block in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(block)
    return digest.hexdigest()


class DeterministicGraphRag:
    """Expand Hybrid RAG seeds over a bounded, explainable code graph."""

    namespace = "knowledge_graph"

    def __init__(
        self,
        model_catalog: Path,
        chunk_catalog: Path,
        *,
        max_hops: int = 2,
        max_degree: int = 12,
        node_budget: int = 48,
    ) -> None:
        self.model_catalog = model_catalog.resolve()
        self.chunk_catalog = chunk_catalog.resolve()
        self.max_hops = max(1, min(int(max_hops), 2))
        self.max_degree = max(1, min(int(max_degree), 32))
        self.node_budget = max(4, min(int(node_budget), 128))
        config = json.dumps(
            {
                "namespace": self.namespace,
                "relations": RELATION_MAP,
                "max_hops": self.max_hops,
                "max_degree": self.max_degree,
                "node_budget": self.node_budget,
            },
            sort_keys=True,
            separators=(",", ":"),
        )
        self.graph_hash = hashlib.sha256(
            (_file_sha256(self.model_catalog) + "\0" + config).encode("utf-8")
        ).hexdigest()
        with closing(sqlite3.connect(self.model_catalog)) as connection:
            self.edge_count = int(
                connection.execute(
                    "SELECT COUNT(*) FROM dependency_edges WHERE relation IN (?,?,?,?)",
                    tuple(RELATION_MAP),
                ).fetchone()[0]
            )

    def stats(self) -> dict[str, Any]:
        return {
            "enabled": True,
            "namespace": self.namespace,
            "graph_hash": self.graph_hash,
            "edge_count": self.edge_count,
            "max_hops": self.max_hops,
            "max_degree": self.max_degree,
            "node_budget": self.node_budget,
            "authority": "retrieval_context_only",
        }

    def _seed_models(
        self, hits: Sequence[Mapping[str, Any]]
    ) -> dict[int, tuple[str, str]]:
        source_by_index = {
            index: str(hit.get("source_path", ""))
            for index, hit in enumerate(hits)
            if hit.get("source_path")
        }
        chunk_by_index = {
            index: str(hit.get("chunk_id", "")).removeprefix("chunk:")
            for index, hit in enumerate(hits)
            if hit.get("chunk_id")
        }
        if chunk_by_index:
            placeholders = ",".join("?" for _ in chunk_by_index)
            with closing(sqlite3.connect(self.chunk_catalog)) as connection:
                rows = connection.execute(
                    f"SELECT chunk_id, source_path FROM chunks WHERE chunk_id IN ({placeholders})",
                    tuple(chunk_by_index.values()),
                ).fetchall()
            chunk_sources = {str(row[0]): str(row[1]) for row in rows}
            for index, chunk_id in chunk_by_index.items():
                if chunk_id in chunk_sources:
                    source_by_index[index] = chunk_sources[chunk_id]
        if not source_by_index:
            return {}
        with closing(sqlite3.connect(self.model_catalog)) as connection:
            connection.row_factory = sqlite3.Row
            rows = connection.execute(
                "SELECT model_id, source_path, theory_name FROM models"
            ).fetchall()
        by_source = {str(row["source_path"]): (str(row["model_id"]), str(row["theory_name"])) for row in rows}
        by_model = {str(row["model_id"]): (str(row["model_id"]), str(row["theory_name"])) for row in rows}
        resolved: dict[int, tuple[str, str]] = {}
        for index, source in source_by_index.items():
            direct = by_source.get(source)
            model_id = chunk_by_index.get(index, "").removeprefix("model:")
            direct = direct or by_model.get(model_id)
            if direct:
                resolved[index] = direct
        return resolved

    @staticmethod
    def _candidate_nodes(
        edges: Sequence[tuple[str, str, str, str]],
        query_tokens: set[str],
        hit: Mapping[str, Any],
    ) -> list[str]:
        names = {row[2] for row in edges} | {row[3] for row in edges}
        title_tokens = _tokens(str(hit.get("title", "")))
        ranked = sorted(
            names,
            key=lambda node: (
                -len((_tokens(node) | _tokens(node.split(":", 1)[-1])) & (query_tokens | title_tokens)),
                node,
            ),
        )
        matched = [
            node
            for node in ranked
            if (_tokens(node) | _tokens(node.split(":", 1)[-1])) & (query_tokens | title_tokens)
        ]
        return (matched or ranked)[:3]

    def _paths_for_model(
        self,
        *,
        model_id: str,
        theory_name: str,
        query_tokens: set[str],
        hit: Mapping[str, Any],
    ) -> list[dict[str, Any]]:
        with closing(sqlite3.connect(self.model_catalog)) as connection:
            rows = [
                (str(row[0]), str(row[1]), str(row[2]), str(row[3]))
                for row in connection.execute(
                    "SELECT relation, symbol, from_node, to_node FROM dependency_edges "
                    "WHERE model_id=? AND relation IN (?,?,?,?) ORDER BY relation, from_node, to_node LIMIT 20000",
                    (model_id, *RELATION_MAP),
                ).fetchall()
            ]
        if not rows:
            return []
        adjacency: dict[str, list[tuple[str, str, str]]] = defaultdict(list)
        for relation, symbol, source, target in rows:
            adjacency[source].append((RELATION_MAP[relation], target, symbol))
        for values in adjacency.values():
            values.sort(key=lambda row: (-RELATION_WEIGHTS[row[0]], row[1], row[2]))

        model_node = f"model:{model_id}"
        paths: list[dict[str, Any]] = []
        visited: set[str] = set()
        queue: deque[tuple[str, list[str], list[dict[str, str]], int]] = deque()
        for seed in self._candidate_nodes(rows, query_tokens, hit):
            queue.append(
                (
                    seed,
                    [model_node, seed],
                    [{"relation": "CONTAINS", "from": model_node, "to": seed}],
                    0,
                )
            )
        while queue and len(visited) < self.node_budget and len(paths) < 12:
            node, nodes, edge_path, depth = queue.popleft()
            visit_key = f"{node}:{depth}"
            if visit_key in visited:
                continue
            visited.add(visit_key)
            if depth > 0:
                paths.append(
                    {
                        "namespace": self.namespace,
                        "model_id": model_id,
                        "theory_name": theory_name,
                        "distance": depth,
                        "nodes": nodes,
                        "edges": edge_path,
                        "score": round(
                            sum(RELATION_WEIGHTS.get(edge["relation"], 0.5) for edge in edge_path)
                            / len(edge_path),
                            6,
                        ),
                    }
                )
            if depth >= self.max_hops:
                continue
            for relation, target, symbol in adjacency.get(node, [])[: self.max_degree]:
                queue.append(
                    (
                        target,
                        [*nodes, target],
                        [
                            *edge_path,
                            {
                                "relation": relation,
                                "from": node,
                                "to": target,
                                "symbol": symbol,
                            },
                        ],
                        depth + 1,
                    )
                )
        return paths

    def expand(
        self,
        *,
        query: str,
        obligation_ids: Iterable[str],
        hits: Sequence[Mapping[str, Any]],
        graph_rerank: bool = True,
    ) -> dict[str, Any]:
        seed_models = self._seed_models(hits)
        query_tokens = _tokens(query)
        obligation_tokens = _tokens(" ".join(obligation_ids))
        expanded: list[dict[str, Any]] = []
        path_count = 0
        for index, raw_hit in enumerate(hits):
            hit = dict(raw_hit)
            paths: list[dict[str, Any]] = []
            model = seed_models.get(index)
            if model:
                paths = self._paths_for_model(
                    model_id=model[0],
                    theory_name=model[1],
                    query_tokens=query_tokens,
                    hit=hit,
                )
            path_count += len(paths)
            base_score = float(hit.get("score", 0.0) or 0.0)
            graph_score = max((float(path["score"]) / (1 + int(path["distance"])) for path in paths), default=0.0)
            source_score = SOURCE_WEIGHTS.get(str(hit.get("source_tier", "")), 0.5)
            obligation_score = min(
                1.0,
                len(_tokens(json.dumps(hit, ensure_ascii=False)) & obligation_tokens) / 2,
            )
            hit["graph_paths"] = paths
            hit["graph_score"] = round(graph_score, 8)
            graph_contribution = 0.02 * graph_score if graph_rerank else 0.0
            hit["graph_rerank_contribution"] = round(graph_contribution, 8)
            hit["retrieval_score"] = round(
                base_score + graph_contribution + 0.005 * source_score + 0.005 * obligation_score,
                8,
            )
            expanded.append(hit)
        expanded.sort(
            key=lambda item: (
                {"property_template": 0, "code_example": 1}.get(
                    str(item.get("context_type", "")), 2
                ),
                -float(item.get("retrieval_score", 0.0)),
                str(item.get("chunk_id", "")),
            )
        )
        return {
            "hits": expanded,
            "graph": {
                **self.stats(),
                "seed_count": len(seed_models),
                "path_count": path_count,
                "relation_whitelist": sorted(RELATION_WEIGHTS),
                "rerank_enabled": graph_rerank,
                "ranking": [
                    "seed_score",
                    "graph_distance",
                    "relation_type",
                    "source_trust",
                    "obligation_relevance",
                ],
            },
        }

    @staticmethod
    def protocol_semantic_graph(dsl: Mapping[str, Any]) -> dict[str, Any]:
        """Build the canonical protocol data-flow graph used by repair retrieval."""

        nodes: dict[str, dict[str, Any]] = {}
        edges: list[dict[str, str]] = []

        def node(node_id: str, kind: str, **attributes: Any) -> None:
            nodes[node_id] = {"id": node_id, "kind": kind, **attributes}

        def edge(source: str, relation: str, target: str) -> None:
            edges.append({"from": source, "relation": relation, "to": target})

        roles = {
            str(row.get("id")): row
            for row in dsl.get("roles", [])
            if isinstance(row, Mapping) and isinstance(row.get("id"), str)
        }
        for role_id, row in roles.items():
            role_node = f"role:{role_id}"
            node(role_node, "Role", name=role_id)
            for term_id in row.get("initial_knowledge", []):
                term_node = f"term:{term_id}"
                node(term_node, "Term", name=term_id)
                edge(role_node, "KNOWS", term_node)
        for row in dsl.get("terms", []):
            if not isinstance(row, Mapping) or not isinstance(row.get("id"), str):
                continue
            term_node = f"term:{row['id']}"
            node(term_node, "Term", name=row["id"], term_type=row.get("type"))
            if row.get("owner") in roles:
                edge(f"role:{row['owner']}", "OWNS", term_node)
        for row in dsl.get("long_term_keys", []):
            if not isinstance(row, Mapping) or not isinstance(row.get("id"), str):
                continue
            key_node = f"key:{row['id']}"
            node(key_node, "Key", name=row["id"], key_type="long_term")
            if row.get("owner") in roles:
                edge(key_node, "OWNED_BY", f"role:{row['owner']}")
                edge(f"role:{row['owner']}", "KNOWS", key_node)
        for row in dsl.get("shared_keys", []):
            if not isinstance(row, Mapping) or not isinstance(row.get("id"), str):
                continue
            key_node = f"key:{row['id']}"
            node(key_node, "Key", name=row["id"], key_type="shared")
            for owner in row.get("owners", []):
                if owner in roles:
                    edge(key_node, "OWNED_BY", f"role:{owner}")
                    edge(f"role:{owner}", "KNOWS", key_node)
        for row in dsl.get("states", []):
            if not isinstance(row, Mapping) or not isinstance(row.get("id"), str):
                continue
            state_node = f"state:{row['id']}"
            node(state_node, "State", name=row["id"], persistent=bool(row.get("persistent")))
            for field in row.get("fields", []):
                if isinstance(field, Mapping) and isinstance(field.get("name"), str):
                    term_node = f"term:{field['name']}"
                    node(term_node, "Term", name=field["name"], term_type=field.get("type"))
                    edge(state_node, "CARRIES", term_node)
        for index, row in enumerate(dsl.get("transitions", [])):
            if not isinstance(row, Mapping) or not isinstance(row.get("id"), str):
                continue
            transition_node = f"transition:{row['id']}"
            node(transition_node, "Transition", name=row["id"], order=index + 1)
            if row.get("role") in roles:
                edge(f"role:{row['role']}", "EXECUTES", transition_node)
            receive = row.get("receive")
            if isinstance(receive, Mapping):
                message_node = f"message:{row['id']}:receive"
                node(message_node, "Message", direction="receive")
                edge(transition_node, "RECEIVES", message_node)
                for term_id in sorted(_term_names(receive)):
                    term_node = f"term:{term_id}"
                    node(term_node, "Term", name=term_id)
                    edge(message_node, "CONTAINS", term_node)
            send = row.get("send")
            if isinstance(send, Mapping):
                message_node = f"message:{row['id']}:send"
                node(message_node, "Message", direction="send")
                edge(transition_node, "SENDS", message_node)
                for term_id in sorted(_term_names(send)):
                    term_node = f"term:{term_id}"
                    node(term_node, "Term", name=term_id)
                    edge(message_node, "CONTAINS", term_node)
            for fresh in row.get("fresh", []):
                if isinstance(fresh, Mapping) and isinstance(fresh.get("name"), str):
                    term_node = f"term:{fresh['name']}"
                    node(term_node, "Term", name=fresh["name"], term_type=fresh.get("type"))
                    edge(term_node, "ORIGINATES_AT", transition_node)
            for term_id in row.get("requires_knowledge", []):
                target = f"key:{term_id}" if any(
                    isinstance(key, Mapping) and key.get("id") == term_id
                    for key in [*dsl.get("long_term_keys", []), *dsl.get("shared_keys", [])]
                ) else f"term:{term_id}"
                edge(transition_node, "REQUIRES_KNOWLEDGE", target)
            pre = row.get("pre_state")
            if isinstance(pre, Mapping) and isinstance(pre.get("state"), str):
                edge(transition_node, "CONSUMES", f"state:{pre['state']}")
            post = row.get("post_state")
            if isinstance(post, Mapping) and isinstance(post.get("state"), str):
                edge(transition_node, "PRODUCES", f"state:{post['state']}")
            for action in row.get("emitted_actions", []):
                if isinstance(action, Mapping) and isinstance(action.get("name"), str):
                    action_node = f"action:{action['name']}"
                    node(action_node, "Action", name=action["name"])
                    edge(transition_node, "EMITS", action_node)
        for prop in dsl.get("security_properties", []):
            if not isinstance(prop, Mapping) or not isinstance(prop.get("id"), str):
                continue
            property_node = f"property:{prop['id']}"
            node(property_node, "Property", name=prop["id"], property_kind=prop.get("kind"))
            for event in prop.get("events", []):
                if isinstance(event, Mapping) and isinstance(event.get("action"), str):
                    edge(f"action:{event['action']}", "SUPPORTS", property_node)
        ordered_nodes = [nodes[key] for key in sorted(nodes)]
        ordered_edges = sorted(edges, key=lambda row: (row["from"], row["relation"], row["to"]))
        payload = {"schema_version": "1.0", "namespace": "protocol_semantic_graph", "nodes": ordered_nodes, "edges": ordered_edges, "authority": "retrieval_and_analysis_only"}
        payload["graph_hash"] = hashlib.sha256(json.dumps(payload, ensure_ascii=False, sort_keys=True, separators=(",", ":")).encode("utf-8")).hexdigest()
        return payload


def _term_names(value: Any) -> set[str]:
    if not isinstance(value, Mapping):
        return set()
    names = {str(value["name"])} if value.get("kind") == "variable" and isinstance(value.get("name"), str) else set()
    for key in ("term", "message", "key", "base"):
        names |= _term_names(value.get(key))
    for child in value.get("items", []) if isinstance(value.get("items"), list) else []:
        names |= _term_names(child)
    return names


def rerank_with_protocol_semantic_graph(
    hits: Sequence[Mapping[str, Any]],
    semantic_graph: Mapping[str, Any] | None,
    *,
    failure_signals: Sequence[str] = (),
    enabled: bool = True,
) -> dict[str, Any]:
    """Rerank a fixed candidate pool; this graph never grants acceptance."""

    rows = [dict(hit) for hit in hits]
    graph = semantic_graph if isinstance(semantic_graph, Mapping) else {}
    nodes = [row for row in graph.get("nodes", []) if isinstance(row, Mapping)]
    edges = [row for row in graph.get("edges", []) if isinstance(row, Mapping)]
    terms = {
        str(value).lower()
        for row in nodes
        for value in (row.get("id"), row.get("name"), row.get("kind"), row.get("type"))
        if isinstance(value, str) and len(value) >= 3
    }
    terms.update(str(value).lower() for value in failure_signals if len(str(value)) >= 3)
    scored: list[tuple[float, int, dict[str, Any], list[str]]] = []
    for index, hit in enumerate(rows):
        text = json.dumps(hit, ensure_ascii=False, sort_keys=True).lower()
        matched = sorted(term for term in terms if term in text)
        scored.append((float(len(matched)) if enabled else 0.0, index, hit, matched))
    scored.sort(key=lambda row: (-row[0], row[1]) if enabled else (row[1],))
    ranked: list[dict[str, Any]] = []
    contributions: list[dict[str, Any]] = []
    for after_index, (score, before_index, hit, matched) in enumerate(scored):
        matched_edges = [
            edge for edge in edges
            if str(edge.get("from", "")).lower() in matched
            or str(edge.get("to", "")).lower() in matched
        ][:8]
        ranked.append({
            **hit,
            "protocol_graph_score": score,
            "protocol_graph_rerank_contribution": score,
            "before_rank": before_index + 1,
            "after_rank": after_index + 1,
        })
        contributions.append({
            "hit_id": hit.get("chunk_id") or hit.get("id"),
            "graph_score": score,
            "rerank_contribution": score,
            "before_rank": before_index + 1,
            "after_rank": after_index + 1,
            "matched_terms": matched,
            "relation_types": sorted({str(edge.get("relation")) for edge in matched_edges}),
            "paths": [
                {"source": edge.get("from"), "relation": edge.get("relation"), "target": edge.get("to")}
                for edge in matched_edges
            ],
        })
    return {
        "enabled": bool(enabled),
        "authority": "retrieval_ranking_only",
        "protocol_semantic_graph_hash": graph.get("graph_hash"),
        "hits": ranked,
        "contributions": contributions,
        "changed_order": [row[1] for row in scored] != list(range(len(rows))),
    }


__all__ = ["DeterministicGraphRag", "RELATION_MAP", "rerank_with_protocol_semantic_graph"]

from __future__ import annotations

import json
from pathlib import Path
import sqlite3
import tempfile
import unittest

from sylph_tr.benchmark.call_evidence import (
    build_model_call_record,
    verify_model_call_record,
)
from sylph_tr.benchmark.server import BenchmarkApiRuntime
from sylph_tr.hashing import canonical_sha256
from sylph_tr.rag.cross_protocol_graph import (
    AUTHORITY,
    NODE_KINDS,
    CrossProtocolGraphRag,
)
from sylph_tr.rag.governance import KnowledgeGovernanceIndex


ROOT = Path(__file__).resolve().parents[2]
GOVERNANCE_ROOT = ROOT / "knowledge_base" / "governance"
GRAPH_PATH = GOVERNANCE_ROOT / "cross_protocol_graph.sqlite3"
GRAPH_MANIFEST = GOVERNANCE_ROOT / "cross_protocol_graph_manifest.json"
CHUNK_CATALOG = ROOT / "knowledge_base" / "active" / "tamarin_rag.sqlite3"


class Phase3GraphRagTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.governance = KnowledgeGovernanceIndex(GOVERNANCE_ROOT)

    def graph(self, *, node_budget: int = 700) -> CrossProtocolGraphRag:
        return CrossProtocolGraphRag(
            GRAPH_PATH, GRAPH_MANIFEST, CHUNK_CATALOG,
            self.governance, node_budget=node_budget,
        )

    def test_schema_contains_complete_contract_and_fact_inference_split(self) -> None:
        manifest = json.loads(GRAPH_MANIFEST.read_text(encoding="utf-8"))
        self.assertEqual(manifest["schema_version"], "3.0")
        self.assertEqual(set(manifest["node_kinds"]), set(NODE_KINDS))
        self.assertEqual(manifest["authority"], AUTHORITY)
        self.assertEqual(manifest["proof_authority"], "none_tamarin_and_obligation_closure_only")
        self.assertGreater(manifest["assertion_types"]["fact"], 0)
        self.assertGreater(manifest["assertion_types"]["inferred"], 0)
        required_relations = {
            "HAS_PHASE", "HAS_ROLE", "SENDS", "RECEIVES", "TRANSITIONS_TO",
            "USES_PRIMITIVE", "USES_EQUATIONAL_THEORY", "TARGETS_PROPERTY",
            "ASSUMES_THREAT_MODEL", "VULNERABLE_TO", "MITIGATED_BY", "PROVED_BY",
            "HAS_REPAIR_PATTERN", "MEMBER_OF_FAMILY", "SEMANTIC_NEAR_DUPLICATE",
        }
        self.assertTrue(required_relations <= set(manifest["relation_types"]))
        with sqlite3.connect(GRAPH_PATH) as connection:
            self.assertEqual(connection.execute("PRAGMA integrity_check").fetchone()[0], "ok")
            for table in ("nodes", "edges"):
                columns = {row[1] for row in connection.execute(f"PRAGMA table_info({table})")}
                self.assertTrue({
                    "source_document", "provenance_json", "confidence", "extraction_method",
                    "generation_authorized", "content_sha256", "graph_version",
                } <= columns)

    def test_versioned_benchmark_has_twenty_queries_and_cross_protocol_majority(self) -> None:
        benchmark = json.loads((
            ROOT / "benchmarks" / "retrieval" / "graphrag-semantic-dev-v1.json"
        ).read_text(encoding="utf-8"))
        self.assertGreaterEqual(len(benchmark["queries"]), 20)
        self.assertGreaterEqual(sum(bool(row["cross_protocol_required"]) for row in benchmark["queries"]), 10)
        for row in benchmark["queries"]:
            declared = row["content_sha256"]
            content = {key: value for key, value in row.items() if key != "content_sha256"}
            self.assertEqual(declared, canonical_sha256(content))

    def test_attack_repair_path_is_causal_and_relation_ablation_breaks_it(self) -> None:
        graph = self.graph()
        query = "Voting protocol failure: find a fixed repair pattern"
        seed = ["model:tm_4ad665d43f4a5b5a956e05a3"]
        expected = "model:tm_fa792ed4349e74f6e376e249"
        normal = graph.query_paths(query=query, seed_documents=seed, max_paths=100)
        removed = graph.query_paths(
            query=query, seed_documents=seed,
            removed_relations=["MITIGATED_BY"], max_paths=100,
        )
        path = next(row for row in normal["paths"] if row["selected_document"] == expected)
        self.assertTrue({"VULNERABLE_TO", "MITIGATED_BY", "HAS_REPAIR_PATTERN"} <= set(path["relations"]))
        self.assertTrue(all(edge["generation_authorized"] for edge in path["edges"]))
        removed_path = next(row for row in removed["paths"] if row["selected_document"] == expected)
        self.assertNotIn("MITIGATED_BY", removed_path["relations"])
        self.assertLess(removed_path["score"], path["score"])

    def test_manifest_tampering_fails_closed(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            manifest_path = Path(temporary) / "manifest.json"
            manifest = json.loads(GRAPH_MANIFEST.read_text(encoding="utf-8"))
            manifest["graph_version"] = "tampered"
            manifest_path.write_text(json.dumps(manifest), encoding="utf-8")
            with self.assertRaisesRegex(ValueError, "manifest contract mismatch"):
                CrossProtocolGraphRag(
                    GRAPH_PATH, manifest_path, CHUNK_CATALOG, self.governance,
                )

    def test_no_seed_path_safely_falls_back_without_graph_authority(self) -> None:
        result = self.graph().expand(
            query="unseen protocol with no governed seed",
            obligation_ids=["O_syn"], hits=[],
        )
        self.assertEqual(result["hits"], [])
        self.assertTrue(result["graph"]["safe_fallback"])
        self.assertEqual(result["graph"]["proof_authority"], "none_tamarin_and_obligation_closure_only")

    def test_graph_call_chain_fields_are_tamper_evident(self) -> None:
        retrieval = {
            "graph": {
                "graph_hash": "a" * 64,
                "graph_version": "v3",
                "selected_paths": [{"path_content_sha256": "b" * 64}],
                "context_hash": "c" * 64,
            },
            "hits": [{"chunk_id": "model:one", "source_sha256": "d" * 64}],
        }
        context = {"retrieval": retrieval}
        context_hash = canonical_sha256(context)
        request = {"model": "deepseek-chat", "messages": [{
            "role": "user",
            "content": json.dumps({"context": context, "context_sha256": context_hash}),
        }]}
        graph = retrieval["graph"]
        record = build_model_call_record(
            model_call_id="graph-call", workflow_id="wf", round_index=1,
            langgraph_node="generate", purpose="typed_dsl", model="deepseek-chat",
            provider_attempt=1, request_payload=request, context_payload=context,
            retrieval_payload=retrieval, response_payload={"choices": []},
            source_text="protocol", provider_called=True, success=True,
            usage={"total_tokens": 1}, extra={
                "knowledge_graph_hash": graph["graph_hash"],
                "graph_version": graph["graph_version"],
                "graph_query_sha256": "e" * 64,
                "selected_graph_paths_sha256": canonical_sha256(graph["selected_paths"]),
                "graph_context_hash": graph["context_hash"],
            },
        )
        self.assertTrue(verify_model_call_record(record))
        changed = dict(record)
        changed["graph_context_hash"] = "0" * 64
        self.assertFalse(verify_model_call_record(changed))

    def test_selected_graph_path_is_in_exact_typed_dsl_prompt(self) -> None:
        path = {
            "selected_document": "model:recovery", "distance": 3,
            "nodes": ["protocol:signal", "attack:state", "repair:epoch", "protocol:recovery"],
            "relations": ["VULNERABLE_TO", "MITIGATED_BY", "HAS_REPAIR_PATTERN"],
            "path_content_sha256": "a" * 64, "score": 1.2,
        }
        retrieval = {
            "corpus_hash": "b" * 64,
            "query_sha256": "c" * 64,
            "graph": {
                "graph_hash": "d" * 64, "graph_version": "semantic-v3",
                "graph_query": {"query_sha256": "e" * 64},
                "selected_paths": [path], "selected_documents": ["model:recovery"],
                "context_hash": "f" * 64,
                "authority": "retrieval_ranking_and_context_expansion_only",
                "proof_authority": "none_tamarin_and_obligation_closure_only",
            },
            "hits": [{
                "chunk_id": "model:recovery", "context_type": "code_example",
                "text": "theory Recovery begin end", "source_sha256": "1" * 64,
                "graph_score": 1.2, "graph_rerank_contribution": .36,
                "graph_paths": [path],
            }],
        }
        runtime = object.__new__(BenchmarkApiRuntime)
        messages, evidence = runtime._typed_dsl_prompt_messages(
            input_packet={"natural_language": "recover after compromise"},
            requirement_analysis={}, retrieval_context=retrieval,
            previous_dsl=None, feedback=[], extra_instruction="",
        )
        prompt = json.loads(messages[1]["content"])
        self.assertEqual(prompt["retrieval_context"]["graph_evidence"]["selected_paths"], [path])
        self.assertEqual(prompt["retrieval_context"]["graph_evidence"]["graph_context_hash"], "f" * 64)
        self.assertEqual(evidence["selected_paths"], [path])
        self.assertEqual(prompt["retrieval_context_sha256"], evidence["context_sha256"])


if __name__ == "__main__":
    unittest.main()

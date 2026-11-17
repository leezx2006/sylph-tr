from __future__ import annotations

import json
from contextlib import closing
from pathlib import Path
import sqlite3
import tempfile
import unittest

from sylph_tr.rag.graphrag import DeterministicGraphRag, rerank_with_protocol_semantic_graph


class DeterministicGraphRagTests(unittest.TestCase):
    def test_protocol_semantic_graph_counterfactual_changes_fixed_pool_ranking(self):
        graph = {
            "graph_hash": "a" * 64,
            "nodes": [{"id": "state:Waiting", "kind": "State", "name": "Waiting"}],
            "edges": [{"from": "transition:send", "relation": "PRODUCES", "to": "state:Waiting"}],
        }
        fixed = [
            {"chunk_id": "generic", "text": "generic Tamarin syntax"},
            {"chunk_id": "state", "text": "repair Waiting state producer consumer"},
        ]
        disabled = rerank_with_protocol_semantic_graph(fixed, graph, enabled=False)
        enabled = rerank_with_protocol_semantic_graph(fixed, graph, enabled=True)
        self.assertEqual([row["chunk_id"] for row in disabled["hits"]], ["generic", "state"])
        self.assertEqual([row["chunk_id"] for row in enabled["hits"]], ["state", "generic"])
        self.assertTrue(enabled["changed_order"])
        self.assertEqual(enabled["authority"], "retrieval_ranking_only")

    def test_bounded_paths_are_attached_to_compatible_hits(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            models = root / "models.sqlite3"
            chunks = root / "chunks.sqlite3"
            with closing(sqlite3.connect(models)) as connection:
                connection.executescript(
                    """
                    CREATE TABLE models(model_id TEXT, source_path TEXT, theory_name TEXT);
                    CREATE TABLE dependency_edges(model_id TEXT, relation TEXT, from_node TEXT, to_node TEXT, symbol TEXT);
                    """
                )
                connection.execute("INSERT INTO models VALUES (?,?,?)", ("m1", "kb/a.spthy", "A"))
                connection.executemany(
                    "INSERT INTO dependency_edges VALUES (?,?,?,?,?)",
                    [
                        ("m1", "emits_action", "rule:Send", "action:Sent", "Sent"),
                        ("m1", "supports_lemma", "action:Sent", "lemma:Authentication", "Sent"),
                        ("m1", "produces_fact", "rule:Send", "fact:Pending", "Pending"),
                    ],
                )
                connection.commit()
            with closing(sqlite3.connect(chunks)) as connection:
                connection.execute("CREATE TABLE chunks(chunk_id TEXT, source_path TEXT)")
                connection.execute("INSERT INTO chunks VALUES (?,?)", ("c1", "kb/a.spthy"))
                connection.execute("INSERT INTO chunks VALUES (?,?)", ("c2", "kb/missing.spthy"))
                connection.commit()

            graph = DeterministicGraphRag(models, chunks, max_hops=2, max_degree=2, node_budget=8)
            result = graph.expand(
                query="Send authentication",
                obligation_ids=["O_pres_snd"],
                hits=[{"chunk_id": "c1", "source_path": "kb/a.spthy", "title": "Send", "score": 0.2}],
            )

        self.assertEqual(result["graph"]["namespace"], "knowledge_graph")
        self.assertEqual(result["graph"]["authority"], "retrieval_context_only")
        self.assertLessEqual(result["graph"]["path_count"], 12)
        paths = result["hits"][0]["graph_paths"]
        self.assertTrue(paths)
        self.assertTrue(
            any(edge["relation"] == "SUPPORTS" for path in paths for edge in path["edges"])
        )
        self.assertEqual(len(result["graph"]["graph_hash"]), 64)

    def test_graph_rerank_counterfactual_changes_order_and_semantic_graph_is_hashed(self):
        from tests.test_protocol_dsl import challenge_response

        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            models = root / "models.sqlite3"
            chunks = root / "chunks.sqlite3"
            with closing(sqlite3.connect(models)) as connection:
                connection.executescript(
                    """
                    CREATE TABLE models(model_id TEXT, source_path TEXT, theory_name TEXT);
                    CREATE TABLE dependency_edges(model_id TEXT, relation TEXT, from_node TEXT, to_node TEXT, symbol TEXT);
                    """
                )
                connection.execute("INSERT INTO models VALUES (?,?,?)", ("m1", "kb/a.spthy", "A"))
                connection.executemany(
                    "INSERT INTO dependency_edges VALUES (?,?,?,?,?)",
                    [
                        ("m1", "emits_action", "rule:Send", "action:Sent", "Sent"),
                        ("m1", "supports_lemma", "action:Sent", "lemma:Authentication", "Sent"),
                    ],
                )
                connection.commit()
            with closing(sqlite3.connect(chunks)) as connection:
                connection.execute("CREATE TABLE chunks(chunk_id TEXT, source_path TEXT)")
                connection.executemany(
                    "INSERT INTO chunks VALUES (?,?)",
                    [("c1", "kb/a.spthy"), ("c2", "kb/no-model.spthy")],
                )
                connection.commit()
            graph = DeterministicGraphRag(models, chunks)
            hits = [
                {"chunk_id": "c1", "source_path": "kb/a.spthy", "title": "Send", "score": 0.1, "context_type": "code_example"},
                {"chunk_id": "c2", "source_path": "kb/no-model.spthy", "title": "Other", "score": 0.105, "context_type": "code_example"},
            ]
            disabled = graph.expand(query="Send authentication", obligation_ids=["O_pres_snd"], hits=hits, graph_rerank=False)
            enabled = graph.expand(query="Send authentication", obligation_ids=["O_pres_snd"], hits=hits, graph_rerank=True)
            semantic_dsl = challenge_response()
            semantic_dsl["roles"][0]["initial_knowledge"] = ["Na"]
            semantic = graph.protocol_semantic_graph(semantic_dsl)

        self.assertEqual(disabled["hits"][0]["chunk_id"], "c2")
        self.assertEqual(enabled["hits"][0]["chunk_id"], "c1")
        self.assertGreater(enabled["hits"][0]["graph_rerank_contribution"], 0)
        relations = {row["relation"] for row in semantic["edges"]}
        self.assertTrue({"KNOWS", "ORIGINATES_AT", "RECEIVES", "SENDS", "CONTAINS", "CARRIES", "CONSUMES", "PRODUCES", "EMITS", "SUPPORTS"} <= relations)
        self.assertEqual(len(semantic["graph_hash"]), 64)


if __name__ == "__main__":
    unittest.main()

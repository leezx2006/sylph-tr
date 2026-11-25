"""Whole-unit, source-bound reference packages with explicit dependency omissions."""
from collections import OrderedDict, defaultdict, deque
from contextlib import closing
from copy import deepcopy
import json
from pathlib import Path
import re
import sqlite3
import threading

from sylph_tr.hashing import canonical_sha256, text_sha256
from .retriever import _tokens
from .source_units import structural_units, surface_check, _code_mask
from .recovered_sources import RecoveredSources


def _node(row):
    kind = row.get("kind")
    if kind not in {"rule", "lemma"}:
        return None
    masked, _ = _code_mask(row.get("text", ""))
    match = re.search(r"(?m)^\s*" + kind + r"(?:\s+\([^)]*\))?(?:\s+\[.*?\])?\s+([A-Za-z_][A-Za-z0-9_]*)", masked)
    return f"{kind}:{match.group(1)}" if match else None


def _context_surface(text, kind):
    result = surface_check(text, kind=kind)
    masked, _ = _code_mask(text)
    if kind == "complete_model" and not re.search(r"(?im)^\s*end\s*$", masked.rstrip()):
        result = {**result, "status": "fragment_or_mixed_units", "issues": [*result["issues"], "missing_complete_model_end"]}
    return result


class ContextPackager:
    def __init__(self, repository: Path, release_id: str, *, cache_size: int = 32, recovered_manifest=None, data_root=None):
        if type(cache_size) is not int or not 0 <= cache_size <= 128:
            raise ValueError("context cache capacity must be 0..128 sources")
        self.root, self.release_id, self.cache_size = repository, release_id, cache_size
        self.data_root = data_root or repository
        self._recovered = RecoveredSources(repository, recovered_manifest) if recovered_manifest else None
        self._cache, self._lock = OrderedDict(), threading.RLock()
        self._catalog_cache = OrderedDict()
        self._catalog_cache_bytes = 0
        self._catalog_cache_max_entries = 64
        self._catalog_cache_max_bytes = 32 * 1024 * 1024

    def catalog_package(self, hit):
        """Bounded source-only cache for full catalog-closure cost estimation.

        No query scores, governance decisions, target bindings or budget
        admission are cached. The byte bound counts serialized payload only.
        """
        key = (self.release_id, hit.get("source_path"), hit.get("source_sha256"), hit.get("chunk_id"))
        with self._lock:
            if key in self._catalog_cache:
                self._catalog_cache.move_to_end(key)
                return {**hit, **deepcopy(self._catalog_cache[key][0])}
        full = self.package(hit, token_budget=10**12, require_complete=True)
        payload = {name: full[name] for name in ("text", "context_package") if name in full}
        size = len(json.dumps(payload, ensure_ascii=False, sort_keys=True).encode("utf-8"))
        if size <= self._catalog_cache_max_bytes:
            with self._lock:
                if key in self._catalog_cache:
                    self._catalog_cache_bytes -= self._catalog_cache.pop(key)[1]
                self._catalog_cache[key] = (deepcopy(payload), size)
                self._catalog_cache_bytes += size
                while (len(self._catalog_cache) > self._catalog_cache_max_entries
                        or self._catalog_cache_bytes > self._catalog_cache_max_bytes):
                    _, (_, removed) = self._catalog_cache.popitem(last=False)
                    self._catalog_cache_bytes -= removed
        return full

    def _source(self, path, digest):
        key = (self.release_id, path, digest)
        with self._lock:
            if key in self._cache:
                self._cache.move_to_end(key)
                return self._cache[key]
            with closing(sqlite3.connect(self.data_root / "knowledge_base/active/tamarin_rag.sqlite3")) as connection:
                rows = [json.loads(row[0]) for row in connection.execute(
                    "SELECT metadata_json FROM chunks WHERE source_path=? AND source_sha256=? ORDER BY chunk_id", (path, digest))]
            if self._recovered and (recovered := self._recovered.read(path, digest)):
                text = recovered["text"]
                rows.append({**recovered, "recovered_source_span": {"start_char": 0, "end_char": len(text),
                    "text_sha256": text_sha256(text), "line_start": 1, "position_base": "recovered_exact_source_text",
                    **{key: recovered[key] for key in ("source_file", "source_store") if key in recovered}}})
                for part in structural_units(text):
                    if part["surface_check"]["status"] != "bounded_surface_pass":
                        continue
                    span = {key: part[key] for key in ("start_char", "end_char", "text_sha256")}
                    span.update(position_base="recovered_exact_source_text", line_start=text[:part["start_char"]].count("\n") + 1)
                    span.update({key: recovered[key] for key in ("source_file", "source_store") if key in recovered})
                    rows.append({"chunk_id": f"recovered:{digest}:{part['start_char']}:{part['end_char']}",
                                 "source_path": path, "source_sha256": digest, "kind": part["kind"],
                                 "text": part["text"], "recovered_source_span": span})
            with closing(sqlite3.connect(self.data_root / "knowledge_base/active/model_catalog.sqlite3")) as connection:
                columns = {row[1] for row in connection.execute("PRAGMA table_info(models)")}
                predicate, parameters = "m.source_path=?", (path,)
                binding = "legacy_path_only"
                if "metadata_json" in columns:
                    predicate += " AND json_extract(m.metadata_json,'$.source_sha256')=?"
                    parameters = (path, digest)
                    matched = connection.execute("SELECT COUNT(*) FROM models m WHERE " + predicate, parameters).fetchone()[0]
                    binding = "source_path_and_digest" if matched else "source_identity_unavailable"
                edges = connection.execute("SELECT e.relation,e.from_node,e.to_node,e.symbol FROM dependency_edges e "
                    "JOIN models m USING(model_id) WHERE " + predicate, parameters).fetchall()
            self._cache[key] = (rows, edges, binding)
            while len(self._cache) > self.cache_size:
                self._cache.popitem(last=False)
            return rows, edges, binding

    def package(self, hit, *, token_budget, shared_units=(), require_complete=False):
        if hit.get("context_type") != "code_example":
            return dict(hit)
        rows, edges, catalog_binding = self._source(hit.get("source_path"), hit.get("source_sha256"))
        by_id = {row["chunk_id"]: row for row in rows}
        root = by_id.get(hit.get("chunk_id"))
        if root is None:
            return {**hit, "context_package": {"status": "source_unit_unavailable", "eligible": False}}
        if root.get("kind") == "complete_model" and _context_surface(root["text"], root["kind"])["status"] != "bounded_surface_pass":
            root = next((row for row in rows if row["kind"] == "complete_model" and "recovered_source_span" in row), root)
        by_node = defaultdict(list)
        for row in rows:
            if (node := _node(row)):
                by_node[node].append(row)
        # Prefer one exact, declaration-bounded recovered unit over historical
        # mixed/truncated chunks, never a near-duplicate from another source.
        ambiguous = set()
        for node, candidates in list(by_node.items()):
            exact = [row for row in candidates if "recovered_source_span" in row]
            if exact:
                by_node[node] = exact if len(exact) == 1 else []
                if len(exact) > 1:
                    ambiguous.add(node)
        if _node(root) in ambiguous:
            return {**hit, "context_package": {"status": "ambiguous_source_declaration", "eligible": False,
                "unresolved_symbols": sorted(ambiguous), "omitted_chunk_ids": [], "fragment_or_mixed_unit_ids": [],
                "units": [], "mechanism_adoption_eligible": False, "proof_authority": "none"}}
        if (node := _node(root)) and by_node[node] and "recovered_source_span" in by_node[node][0]:
            root = by_node[node][0]
        producers, incoming, supported = defaultdict(set), defaultdict(set), defaultdict(set)
        emitted, lemmas_for_action = defaultdict(set), defaultdict(set)
        for relation, start, end, symbol in edges:
            if relation == "produces_fact":
                producers[end].add(start)
            elif relation == "consumes_fact":
                incoming[end].add(start)
            elif relation == "supports_lemma":
                supported[end].add(start)
                lemmas_for_action[start].add(end)
            elif relation == "emits_action":
                producers[end].add(start)
                emitted[start].add(end)
        required, unresolved, seen_nodes = [], set(), set()
        if catalog_binding == "source_identity_unavailable":
            unresolved.add("model_catalog_source_identity")
        # Definitions remain complete. Full-model parents already contain their
        # own declarations; partial source blocks are never silently cut again.
        if root.get("kind") != "complete_model":
            declarations = [row for row in rows if row.get("kind") in
                            {"header", "signature", "equational_theory", "macro", "predicate", "restriction"}]
            exact = [row for row in declarations if "recovered_source_span" in row]
            required.extend(exact or declarations)
        required.append(root)
        for action in sorted(emitted[_node(root)]):
            for lemma in sorted(lemmas_for_action[action]):
                required.extend(by_node[lemma])
        # An attached lemma can require other event producers too. Following
        # only the root rule would label that one-sided interface complete.
        queue = deque(dict.fromkeys(node for row in required if (node := _node(row))))
        while queue and len(seen_nodes) < 64:
            node = queue.popleft()
            if node in seen_nodes:
                continue
            seen_nodes.add(node)
            for fact in sorted(incoming[node] | supported[node]):
                definitions = producers[fact]
                if not definitions and fact not in {"fact:In", "fact:Fr"}:
                    unresolved.add(fact)
                for producer in sorted(definitions):
                    if producer not in seen_nodes:
                        if not by_node[producer]:
                            unresolved.add("source_unit:" + producer)
                        else:
                            required.extend(by_node[producer])
                            queue.append(producer)
        # Prefer the requested complete unit, then declarations and dependencies.
        unique = {root["chunk_id"]: root}
        unique.update({row["chunk_id"]: row for row in required})
        ordered = [root] + [row for key, row in unique.items() if key != root["chunk_id"]]
        units, omitted, parts, used, shared, required_ids = [], [], [], 0, [], []
        for row in ordered:
            text = row.get("text", "")
            unit_id = canonical_sha256({"source_path": row["source_path"],
                "source_sha256": row["source_sha256"], "kind": row["kind"], "text_sha256": text_sha256(text)})
            required_ids.append(unit_id)
            record = {"unit_id": unit_id, "chunk_id": row["chunk_id"], "kind": row["kind"],
                      "source_path": row["source_path"], "source_sha256": row["source_sha256"],
                      "text_sha256": text_sha256(text), "surface_check": _context_surface(text, row["kind"])}
            if "recovered_source_span" in row:
                record["recovered_source_span"] = row["recovered_source_span"]
            if unit_id in shared_units:
                shared.append(record)
                continue
            section = f"// SOURCE UNIT {row['chunk_id']} kind={row['kind']}\n{text}"
            cost = max(1, len(_tokens(section)))
            if used + cost > max(0, token_budget):
                omitted.append(row["chunk_id"])
                continue
            parts.append(section)
            used += cost
            units.append({**record, "estimated_tokens": cost})
        eligible = root["chunk_id"] in {unit["chunk_id"] for unit in [*units, *shared]}
        fragments = [unit["chunk_id"] for unit in [*units, *shared] if unit["surface_check"]["status"] != "bounded_surface_pass"]
        # A broken distributed fragment remains traceable, but must not be
        # returned as an assembled code context. Whole units may be omitted.
        dependency_complete = not (omitted or unresolved or queue or fragments)
        eligible = eligible and not fragments and (dependency_complete or not require_complete)
        summaries = [{"start_char": part["start_char"], "end_char": part["end_char"],
                      "position_base": part["position_base"], "text_sha256": part["text_sha256"],
                      "surface_check": part["surface_check"]} for part in structural_units(root["text"])]
        body = {"schema_version": "sylph-tr.context-package/2.0", "release_id": self.release_id,
                "root_chunk_id": root["chunk_id"], "eligible": eligible,
                "retrieved_chunk_id": hit.get("chunk_id"),
                "source_reconstruction": "same source identity and unique declaration name; no target parameter binding",
                "ineligibility_reason": "fragment_or_mixed_units" if fragments else None if eligible else
                    "catalog_dependency_closure_incomplete" if require_complete else "root_not_in_context_budget",
                "status": "bounded_reference" if omitted or unresolved or queue or fragments else "catalog_dependency_reference",
                "units": units, "omitted_chunk_ids": omitted, "unresolved_symbols": sorted(unresolved),
                "shared_unit_references": shared, "required_unit_ids": required_ids,
                "catalog_dependency_complete": dependency_complete,
                "selection_requires_complete_dependencies": require_complete,
                "omissions": [{"chunk_id": identifier, "reason": "whole_unit_exceeds_remaining_context_budget"} for identifier in omitted],
                "fragment_or_mixed_unit_ids": fragments, "root_mechanism_summaries": summaries,
                "applicability": {"source_protocol_family": root.get("protocol_family"),
                    "source_crypto_primitives": root.get("crypto_primitives", []),
                    "source_attacker_labels": root.get("attacker_models", []),
                    "pending": ["target_key_ownership", "target_parameter_binding", "target_state_lifecycle", "target_equational_theories"]},
                "dependency_frontier_remaining": bool(queue), "estimated_tokens": used,
                "binding": "source names only; target identities/keys/state must be explicitly rebound",
                "static_interface_check": {"scope": "catalog fact/action dependencies and conservative source-unit surface checks",
                                            "catalog_source_binding": catalog_binding,
                                           "complete_protocol_compiled": False},
                "cost": {"accounted_text_chars": len("\n\n".join(parts)),
                    "accounted_text_utf8_bytes": len("\n\n".join(parts).encode()),
                    "estimator": "legacy lexical count; excludes serialized metadata",
                    "generation_tokenizer": "unavailable", "actual_generation_tokens": None,
                    "token_estimate_error_bound": None},
                "mechanism_adoption_eligible": False,
                "proof_authority": "none", "execution_authority": "none"}
        return {**hit, "text": "\n\n".join(parts),
                "context_package": {**body, "package_sha256": canonical_sha256(body)}}

"""Immutable paper mechanism observations, bounded recall and whole-unit packing.

This is an explanatory retrieval index. Symbol closure does not establish
parameter correspondence, local derivability, compilation or security.
"""
from collections import Counter, defaultdict
from contextlib import closing
from datetime import datetime, timezone
import json
from pathlib import Path
import re
import sqlite3
import threading

from sylph_tr.hashing import canonical_sha256
from . import paper_mechanism_units, source_units, model_catalog
from .paper_collection import digest, json_bytes
from .paper_mechanism_units import extract_mechanisms
from .retriever import _tokens

SCHEMA = "sylph-tr.paper-mechanisms/1"
PROJECTIONS = {"units", "summary"}


def extraction_contract():
    return {"version": SCHEMA, "extractor_version": paper_mechanism_units.VERSION,
        "implementations": {m.__name__: digest(Path(m.__file__).read_bytes())
            for m in (paper_mechanism_units, source_units, model_catalog)},
        "store_implementation_sha256": digest(Path(__file__).read_bytes()),
        "unit_bound": paper_mechanism_units.MAX_CLOSURE_UNITS,
        "source_scope": "same exact parent only; includes/preprocessing unresolved",
        "neural_projection": "reuse unchanged source-window inputs under pinned paper encoder contract",
        "neural_aggregation": "best overlapping required-unit source window; one closure vote per channel",
        "authority": "explanation_only"}


def _projection(record, units, document):
    body = "\n\n".join(units[key]["text"] for key in record["required_unit_ids"])
    identities = document["title"] + " " + " ".join(sorted({o["source_id"] + " " + o["repository"] for o in document["origins"]}))
    summary = record["summary"] + " " + " ".join(f.get("source_term", "")
        for side in record["observations"].values() for f in side)
    return summary, body, identities


def build_paper_mechanisms(*, root, collection, output, resume=False, plan_only=False):
    from .paper_neural import checked_documents
    root, collection, output = (Path(p).resolve() for p in (root, collection, output))
    manifest, documents = checked_documents(root, collection)
    documents = [d for d in documents if d["kind"] == "tamarin_source"]
    contract = extraction_contract()
    spec = {"schema_version": SCHEMA, "collection_sha256": digest((collection / "manifest.json").read_bytes()),
        "source_manifest_sha256": manifest["source_manifest_sha256"], "contract": contract,
        "document_ids": sorted(d["document_id"] for d in documents), "authority": "explanation_only"}
    counts = Counter()
    if plan_only:
        for doc in documents:
            data = extract_mechanisms(doc)
            counts.update(parents=1, units=len(data["units"]), mechanisms=len(data["mechanisms"]))
            counts.update(r["dependency_status"] for r in data["mechanisms"])
            counts[data["source_status"]] += 1
        return {"spec": spec, "counts": dict(counts), "vectors_reencoded": 0}
    if output.exists():
        raise ValueError("published mechanism directory is immutable; choose a new output")
    work = output.with_name(output.name + ".building")
    output.parent.mkdir(parents=True, exist_ok=True)
    if work.exists():
        if not resume or json.loads((work / "build.json").read_bytes()) != spec:
            raise ValueError("mechanism resume requires identical source and extraction contract")
    else:
        work.mkdir()
        (work / "build.json").write_bytes(json_bytes(spec))
    resumed = 0
    try:
        with closing(sqlite3.connect(work / "mechanisms.sqlite3")) as db:
            db.executescript("""
                CREATE TABLE IF NOT EXISTS parents (id TEXT PRIMARY KEY, status TEXT NOT NULL);
                CREATE TABLE IF NOT EXISTS units (id TEXT PRIMARY KEY, parent TEXT NOT NULL, body TEXT NOT NULL);
                CREATE TABLE IF NOT EXISTS mechanisms (id TEXT PRIMARY KEY, parent TEXT NOT NULL, body TEXT NOT NULL);
                CREATE VIRTUAL TABLE IF NOT EXISTS mechanism_fts USING fts5(id UNINDEXED, summary, text, source);
            """)
            completed = dict(db.execute("SELECT id,status FROM parents"))
            if not completed.keys() <= set(spec["document_ids"]):
                raise ValueError("mechanism checkpoint has unknown parents")
            for ordinal, doc in enumerate(sorted(documents, key=lambda d: d["document_id"])):
                data = extract_mechanisms(doc)
                parent = doc["document_id"]
                if parent in completed:
                    existing_units = {k: json.loads(v) for k, v in db.execute("SELECT id,body FROM units WHERE parent=?", (parent,))}
                    existing_records = {k: json.loads(v) for k, v in db.execute("SELECT id,body FROM mechanisms WHERE parent=?", (parent,))}
                    if (existing_units != data["units"] or existing_records != {r["mechanism_id"]: r for r in data["mechanisms"]}
                            or json.loads(completed[parent]) != {k: data[k] for k in ("source_status", "unsupported")}):
                        raise ValueError("mechanism checkpoint source mapping mismatch")
                    resumed += 1
                else:
                    with db:
                        db.executemany("INSERT INTO units VALUES (?,?,?)",
                            ((key, parent, json_bytes(row).decode()) for key, row in data["units"].items()))
                        for row in data["mechanisms"]:
                            key = row["mechanism_id"]
                            db.execute("INSERT INTO mechanisms VALUES (?,?,?)", (key, parent, json_bytes(row).decode()))
                            db.execute("INSERT INTO mechanism_fts VALUES (?,?,?,?)", (key, *_projection(row, data["units"], doc)))
                        db.execute("INSERT INTO parents VALUES (?,?)", (parent,
                            json_bytes({k: data[k] for k in ("source_status", "unsupported")}).decode()))
                counts.update(parents=1, units=len(data["units"]), mechanisms=len(data["mechanisms"]))
                counts.update(r["dependency_status"] for r in data["mechanisms"])
                counts[data["source_status"]] += 1
                if ordinal % 50 == 0:
                    print(f"mechanism_parents={ordinal + 1}/{len(documents)}", flush=True)
            if db.execute("PRAGMA integrity_check").fetchone()[0] != "ok":
                raise ValueError("mechanism checkpoint integrity failed")
            expected_fts = {r[0] for r in db.execute("SELECT id FROM mechanisms")}
            if len(list(db.execute("SELECT id FROM mechanism_fts"))) != len(expected_fts):
                raise ValueError("mechanism checkpoint FTS cardinality mismatch")
            db.execute("INSERT INTO mechanism_fts(mechanism_fts) VALUES('integrity-check')")
            db.commit()
        current_manifest, current_docs = checked_documents(root, collection)
        if (manifest != current_manifest or documents != [d for d in current_docs if d["kind"] == "tamarin_source"]
                or extraction_contract() != contract):
            raise ValueError("mechanism inputs or implementation changed during build")
        result = {**spec, "counts": dict(counts), "resumed_parents": resumed,
            "built_at": datetime.now(timezone.utc).isoformat(), "adoption_allowed": False, "proof_authority": "none",
            "vectors_reencoded": 0, "semantic_completeness": "unverified",
            "artifacts": {name: digest((work / name).read_bytes()) for name in ("build.json", "mechanisms.sqlite3")}}
        (work / "manifest.json").write_bytes(json_bytes(result))
        # Read back and compare all rows/FTS to exact source before publishing.
        PaperMechanismIndex(directory=work, manifest_sha256=digest((work / "manifest.json").read_bytes()),
            collection=collection, documents={d["document_id"]: d for d in current_docs}).close()
        work.rename(output)
        return result
    except BaseException as error:
        (work / "manifest.json").unlink(missing_ok=True)
        (work / "failure.json").write_bytes(json_bytes({"type": type(error).__name__, "error": str(error), "published": False}))
        raise


class PaperMechanismIndex:
    def __init__(self, *, directory, manifest_sha256, collection, documents):
        self.directory = Path(directory).resolve()
        path = self.directory / "manifest.json"
        if digest(path.read_bytes()) != manifest_sha256:
            raise ValueError("paper mechanism manifest mismatch")
        m = self.manifest = json.loads(path.read_bytes())
        collection_manifest = json.loads((Path(collection) / "manifest.json").read_bytes())
        if (m.get("schema_version") != SCHEMA or m.get("contract") != extraction_contract()
                or m.get("authority") != "explanation_only" or m.get("adoption_allowed") is not False
                or m.get("proof_authority") != "none" or set(m.get("artifacts", {})) != {"build.json", "mechanisms.sqlite3"}
                or m.get("collection_sha256") != digest((Path(collection) / "manifest.json").read_bytes())
                or m.get("source_manifest_sha256") != collection_manifest["source_manifest_sha256"]):
            raise ValueError("paper mechanism source/contract/authority mismatch")
        for name, sha in m["artifacts"].items():
            if digest((self.directory / name).read_bytes()) != sha:
                raise ValueError("paper mechanism artifact mismatch: " + name)
        specification = {key: m[key] for key in ("schema_version", "collection_sha256", "source_manifest_sha256",
            "contract", "document_ids", "authority")}
        if json.loads((self.directory / "build.json").read_bytes()) != specification:
            raise ValueError("paper mechanism build specification mismatch")
        self.documents = documents
        self.units, self.mechanisms = {}, {}
        with self._db() as db:
            if db.execute("PRAGMA integrity_check").fetchone()[0] != "ok":
                raise ValueError("paper mechanism SQLite integrity failed")
            parents = {k: json.loads(v) for k, v in db.execute("SELECT id,status FROM parents")}
            expected_ids = sorted(k for k, d in documents.items() if d["kind"] == "tamarin_source")
            if sorted(parents) != expected_ids or m["document_ids"] != expected_ids:
                raise ValueError("paper mechanism parent scope mismatch")
            for key in expected_ids:
                data = extract_mechanisms(documents[key])
                if parents[key] != {k: data[k] for k in ("source_status", "unsupported")}:
                    raise ValueError("paper mechanism source status mismatch")
                self.units.update(data["units"])
                self.mechanisms.update({r["mechanism_id"]: r for r in data["mechanisms"]})
            # Retain every equality/identity check without keeping a second
            # parsed copy of the whole (potentially very large) JSON corpus.
            for table, expected in (("units", self.units), ("mechanisms", self.mechanisms)):
                seen = set()
                for key, parent, raw in db.execute("SELECT id,parent,body FROM " + table):
                    if (key not in expected or key in seen or expected[key]["parent_id"] != parent
                            or json.loads(raw) != expected[key]):
                        raise ValueError("paper mechanism unit/dependency/source mapping mismatch")
                    seen.add(key)
                if seen != expected.keys():
                    raise ValueError("paper mechanism source mapping cardinality mismatch")
            seen = set()
            for key, *values in db.execute("SELECT id,summary,text,source FROM mechanism_fts"):
                if key not in self.mechanisms or key in seen:
                    raise ValueError("paper mechanism FTS ID mismatch")
                seen.add(key)
                row = self.mechanisms[key]
                if tuple(values) != _projection(row, self.units, documents[row["parent_id"]]):
                    raise ValueError("paper mechanism FTS source projection mismatch")
            if seen != self.mechanisms.keys():
                raise ValueError("paper mechanism FTS cardinality mismatch")
            counts = m["counts"]
            if (counts["parents"] != len(parents) or counts["units"] != len(self.units)
                    or counts["mechanisms"] != len(self.mechanisms)):
                raise ValueError("paper mechanism cardinality mismatch")
        self.paths = [path, *(self.directory / n for n in m["artifacts"])]
        if not self.mechanisms:
            raise ValueError("paper mechanism index contains no supported rule anchors")
        self.identity, self.stamps = manifest_sha256, self._stamps()
        self.lock, self.closed = threading.RLock(), False
        self._window_mapping = None

    def _db(self):
        return closing(sqlite3.connect((self.directory / "mechanisms.sqlite3").as_uri() + "?mode=ro", uri=True))

    def _stamps(self):
        return tuple((p.stat().st_size, p.stat().st_mtime_ns, p.stat().st_ctime_ns) for p in self.paths)

    def assert_unchanged(self):
        if self.closed:
            raise RuntimeError("paper mechanism index is closed")
        if self._stamps() != self.stamps:
            raise ValueError("paper mechanism group changed; revalidate and restart")

    def _groups(self, allowed):
        groups = defaultdict(list)
        for key in sorted(allowed):
            row = self.mechanisms[key]
            groups[(row["parent_id"], tuple(row["required_unit_ids"]))].append(key)
        aliases = {keys[0]: keys for keys in groups.values()}
        return {key: keys[0] for keys in groups.values() for key in keys}, aliases

    def _bm25(self, query, allowed, representatives, projection):
        terms = list(dict.fromkeys(re.findall(r"[A-Za-z0-9_\u4e00-\u9fff]{2,}", query)))[:40]
        if not terms or not allowed:
            return []
        expression = " OR ".join('"' + term + '"' for term in terms)
        fields = "{text source}" if projection == "units" else "{summary source}"
        with self._db() as db:
            db.execute("CREATE TEMP TABLE eligible (id TEXT PRIMARY KEY)")
            db.executemany("INSERT INTO eligible VALUES (?)", ((key,) for key in allowed))
            rows = db.execute("SELECT mechanism_fts.id FROM mechanism_fts JOIN eligible ON eligible.id=mechanism_fts.id "
                "WHERE mechanism_fts MATCH ? ORDER BY bm25(mechanism_fts),mechanism_fts.id", (fields + " : (" + expression + ")",))
            result, seen = [], set()
            for key, in rows:
                representative = representatives[key]
                if representative not in seen:
                    result.append(representative)
                    seen.add(representative)
                if len(result) >= 40:
                    break
        return result

    def _neural(self, query, allowed, representatives, store):
        from .encoding_windows import text_windows
        with store.lock:
            if store.closed:
                raise RuntimeError("paper neural store is closed")
            store.assert_unchanged()
            if store.manifest["collection_sha256"] != self.manifest["collection_sha256"]:
                raise ValueError("paper mechanism neural source group mismatch")
            if not allowed:
                return []
            if self._window_mapping is None:
                by_parent = defaultdict(list)
                for window in store.windows:
                    by_parent[window[0]].append(window)
                mapping = {}
                for key, row in self.mechanisms.items():
                    spans = [self.units[u] for u in row["required_unit_ids"] if self.units[u]["kind"] != "annotation"]
                    mapping[key] = [w for w in by_parent[row["parent_id"]]
                        if any(w[3] < u["end_char"] and u["start_char"] < w[4] for u in spans)]
                # Bounded to this immutable release; no query or policy scores cached.
                self._window_mapping = ((store.manifest["contract"]["sha256"], canonical_sha256(store.manifest)), mapping)
            contract, mapping = self._window_mapping
            if contract != (store.manifest["contract"]["sha256"], canonical_sha256(store.manifest)):
                raise ValueError("paper mechanism window cache contract mismatch")
            missing = [key for key in allowed if not mapping[key]]
            if missing:
                raise ValueError("requested mechanism neural source windows unavailable")
            windows = text_windows(query, store.tokenizer, store.contract["encoder"])
            np = store.np
            values = np.asarray(list(store.encoder.embed([w["text"] for w in windows], batch_size=64)), dtype="float32")
            if values.shape != (len(windows), store.index.d) or not np.isfinite(values).all():
                raise ValueError("paper mechanism query encoder returned invalid vectors")
            vector = values.mean(axis=0, keepdims=True)
            if float(np.linalg.norm(vector)) <= 1e-12:
                raise ValueError("paper mechanism query has no finite direction")
            store.faiss.normalize_L2(vector)
            ids = sorted({w[2] for key in allowed for w in mapping[key]})
            if not ids:
                return []
            view = store.faiss.IndexFlatIP(store.index.d)
            view.add(store.index.reconstruct_batch(np.asarray(ids, dtype="int64")))
            scores, positions = view.search(vector, len(ids))
            by_id = {ids[int(pos)]: float(score) for pos, score in zip(positions[0], scores[0])}
            hits = {}
            for key in sorted(allowed):
                best = max(mapping[key], key=lambda w: (by_id[w[2]], -w[1]))
                representative = representatives[key]
                row = {"id": representative, "score": by_id[best[2]], "best_source_window": {
                    "parent_id": best[0], "ordinal": best[1], "vector_id": best[2],
                    "start_char": best[3], "end_char": best[4], "text_sha256": best[6]},
                    "coverage_scope": "overlapping source window may include adjacent non-mechanism text"}
                if representative not in hits or row["score"] > hits[representative]["score"]:
                    hits[representative] = row
            store.assert_unchanged()
            return sorted(hits.values(), key=lambda row: (-row["score"], row["id"]))[:40]

    def ranked(self, query, allowed, *, mode, top_k, neural_store=None, projection="units"):
        from .ranking import weighted_reciprocal_rank_fusion
        if not isinstance(query, str) or not query.strip() or len(query) > 16384:
            raise ValueError("mechanism query must contain 1..16384 characters")
        if type(top_k) is not int or not 1 <= top_k <= 200 or projection not in PROJECTIONS:
            raise ValueError("invalid mechanism top_k/projection")
        if mode not in {"bm25_only", "neural_only", "hybrid"}:
            raise ValueError("unsupported paper mechanism retrieval mode")
        if mode != "bm25_only" and neural_store is None:
            raise ValueError("requested mechanism neural channel is unavailable")
        allowed = set(allowed)
        if not allowed <= self.mechanisms.keys():
            raise ValueError("unknown mechanism candidate identity")
        with self.lock:
            self.assert_unchanged()
            representatives, aliases = self._groups(allowed)
            channels, neural = {}, []
            if mode in {"neural_only", "hybrid"}:
                neural = self._neural(query, allowed, representatives, neural_store)
                channels["neural"] = [r["id"] for r in neural]
            if mode in {"bm25_only", "hybrid"}:
                channels["bm25"] = self._bm25(query, allowed, representatives, projection)
            fused = weighted_reciprocal_rank_fusion(channels, weights={k: 1.0 for k in channels}, rrf_k=60)
            hits = [{**row, "equivalent_closure_ids": aliases[row["id"]]} for row in fused[:top_k]]
            self.assert_unchanged()
            return {"mode": mode, "context_unit": "mechanism", "projection": projection, "channels": channels,
                "neural": neural, "hits": hits, "fusion_unit": "exact parent plus required-unit closure; one vote per channel",
                "rrf_k": 60, "weights": {k: 1.0 for k in channels}, "candidates_per_channel": 40,
                "selection_basis": "equal-weight untuned baseline; not an optimality claim",
                "mechanism_manifest_sha256": self.identity, "graph_expansion": False}

    def rendered_unit(self, key):
        unit = self.units[key]
        # Full IDs/digests live in the structured record. Source-relative
        # positions remain in the body without repeating two hashes per unit.
        return f"// SOURCE UNIT chars={unit['start_char']}:{unit['end_char']}\n{unit['text']}\n"

    def pack(self, identifiers, *, max_chars=12000, token_budget=6000, max_hits=5, max_per_parent=2):
        if any(type(v) is not int or v < 0 for v in (max_chars, token_budget, max_hits, max_per_parent)):
            raise ValueError("mechanism context budgets must be non-negative integers")
        with self.lock:
            self.assert_unchanged()
            shared, selected, omissions, references = {}, [], [], []
            used = tokens = 0
            parents = Counter()
            seen_closures = set()
            for key in identifiers:
                if key not in self.mechanisms:
                    raise ValueError("unknown mechanism package identity")
                row = self.mechanisms[key]
                parent = row["parent_id"]
                closure = tuple(row["required_unit_ids"])
                references.append({"mechanism_id": key, "parent_id": parent, "entry_rule": row["entry_rule"],
                    "dependency_status": row["dependency_status"], "pending": row["pending"],
                    "unresolved": row["unresolved"], "source_sha256": row["source_sha256"]})
                new = [u for u in closure if u not in shared]
                body = "\n".join(self.rendered_unit(u) for u in new)
                shared_refs = [u for u in closure if u in shared]
                reference_text = ("// Shared complete units already present: " + ",".join(shared_refs) + "\n") if shared_refs else ""
                cost = len(_tokens(reference_text + body))
                chars = len(reference_text + body)
                reason = ("dependency_unresolved" if row["unresolved"] else
                    "duplicate_closure" if closure in seen_closures else
                    "result_limit" if len(selected) >= max_hits else
                    "parent_mechanism_cap" if parents[parent] >= max_per_parent else
                    "whole_mechanism_exceeds_character_budget" if used + chars > max_chars else
                    "whole_mechanism_exceeds_token_budget" if tokens + cost > token_budget else None)
                if reason:
                    omissions.append({"mechanism_id": key, "reason": reason, "required_characters": chars,
                        "required_estimated_tokens": cost, "remaining_characters": max_chars - used,
                        "unresolved": row["unresolved"]})
                    continue
                used += chars
                tokens += cost
                shared.update({u: self.units[u] for u in new})
                parents[parent] += 1
                seen_closures.add(closure)
                selected.append({"document_id": key, "mechanism_id": key, "parent_id": parent,
                    "source_sha256": row["source_sha256"], "entry_rule": row["entry_rule"], "text": reference_text + body,
                    "origins": self.documents[parent]["origins"], "adoption_allowed": False,
                    "context_package": {"mechanism_id": key, "required_unit_ids": list(closure),
                        "included_unit_ids": new, "shared_unit_ids": shared_refs, "omitted_unit_ids": [],
                        "dependency_status": row["dependency_status"], "semantic_completeness": "unverified",
                        "actual_parameter_bindings": [], "binding_status": "pending", "pending": row["pending"],
                        "checks": row["checks"], "estimated_tokens": cost, "characters": chars,
                        "authority": "explanation_only", "proof_authority": "none"}})
            self.assert_unchanged()
            return {"hits": selected, "units": list(shared.values()), "references": references, "omissions": omissions,
                "characters_used": used, "estimated_tokens": tokens, "character_budget": max_chars,
                "remaining_token_budget": token_budget, "tokens": None,
                "token_estimation": "lexical body plus source/reference markers; not generation tokenizer; error bound unknown",
                "shared_unit_references": sum(len(r["context_package"]["shared_unit_ids"]) for r in selected),
                "proof_authority": "none", "authority": "explanation_only"}

    def close(self):
        with self.lock:
            self.closed = True
            self._window_mapping = None
            self.units, self.mechanisms, self.documents = {}, {}, {}

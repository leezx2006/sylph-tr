"""Persistent VOST V2/V4 search graph, verifier cache, and repair memory."""

from __future__ import annotations

from datetime import datetime, timezone
import hashlib
import json
from pathlib import Path
import re
import sqlite3
from typing import Any, Mapping, Sequence


class _ClosingConnection(sqlite3.Connection):
    """Commit/rollback and release Windows file handles on context exit."""

    def __exit__(self, exc_type, exc_value, traceback):  # type: ignore[no-untyped-def]
        result = super().__exit__(exc_type, exc_value, traceback)
        self.close()
        return result


def _utc_now() -> str:
    return datetime.now(timezone.utc).isoformat()


def _json(value: Any) -> str:
    return json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":"))


def _hash(value: Any) -> str:
    return hashlib.sha256(_json(value).encode("utf-8")).hexdigest()


def search_state_key(
    *, protocol_ir_sha256: str | None, source_sha256: str, open_obligations: Sequence[str]
) -> str:
    """Transposition identity: semantically bound source plus remaining AND goals."""

    return _hash(
        {
            "protocol_ir_sha256": protocol_ir_sha256,
            "source_sha256": source_sha256,
            "open_obligations": sorted(set(open_obligations)),
        }
    )


def obligation_status_from_report(
    verification: Mapping[str, Any] | None,
    *,
    static_report: Mapping[str, Any] | None = None,
    feedback: Sequence[Mapping[str, Any]] = (),
) -> dict[str, dict[str, Any]]:
    """Extract auditable stage and per-lemma AND-obligation state."""

    status: dict[str, dict[str, Any]] = {}
    static = static_report or {}
    status["Static_gate"] = {
        "status": "closed" if static.get("passed") else "open",
        "observed": "passed" if static.get("passed") else "failed",
        "kind": "gate",
    }
    results = verification.get("results") if isinstance(verification, Mapping) else None
    if isinstance(results, list):
        for result in results:
            if not isinstance(result, Mapping):
                continue
            for stage in result.get("stages", []):
                if not isinstance(stage, Mapping):
                    continue
                stage_name = str(stage.get("name", "unknown_stage"))
                observed_stage = str(stage.get("outcome", "unknown")).lower()
                status[f"stage:{stage_name}"] = {
                    "status": "closed" if observed_stage == "passed" else "open",
                    "observed": observed_stage,
                    "kind": "stage",
                }
                details = stage.get("details")
                obligations = details.get("obligations") if isinstance(details, Mapping) else None
                if not isinstance(obligations, list):
                    continue
                for item in obligations:
                    if not isinstance(item, Mapping):
                        continue
                    lemma = str(item.get("lemma") or item.get("name") or "unknown")
                    observed = str(item.get("observed", "unknown")).lower()
                    closed = observed in {"verified", "passed", "true"}
                    status[f"lemma:{lemma}"] = {
                        "status": "closed" if closed else "open",
                        "observed": observed,
                        "kind": str(item.get("category", "lemma")),
                        "stage": stage_name,
                    }
    for item in feedback:
        if not isinstance(item, Mapping):
            continue
        obligation_id = item.get("obligation_id")
        if isinstance(obligation_id, str) and obligation_id:
            status[obligation_id] = {
                "status": "open",
                "observed": str(item.get("verdict", "failed")),
                "kind": "closure_obligation",
            }
    return status


class VostSearchStore:
    """SQLite evidence store shared by AND-OR search and trajectory retrieval."""

    schema_version = "3.0"

    def __init__(self, path: str | Path) -> None:
        self.path = Path(path).resolve()
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self._initialize()

    def _connect(self) -> sqlite3.Connection:
        connection = sqlite3.connect(
            self.path, timeout=30, factory=_ClosingConnection
        )
        connection.row_factory = sqlite3.Row
        connection.execute("PRAGMA foreign_keys=ON")
        connection.execute("PRAGMA journal_mode=WAL")
        return connection

    def _initialize(self) -> None:
        with self._connect() as connection:
            connection.executescript(
                """
                CREATE TABLE IF NOT EXISTS workflows (
                    workflow_id TEXT PRIMARY KEY,
                    protocol_ir_sha256 TEXT,
                    required_obligations_json TEXT NOT NULL,
                    created_at TEXT NOT NULL,
                    updated_at TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS search_nodes (
                    node_id TEXT PRIMARY KEY,
                    workflow_id TEXT NOT NULL REFERENCES workflows(workflow_id),
                    state_key TEXT NOT NULL,
                    node_kind TEXT NOT NULL DEFAULT 'and_state',
                    parent_id TEXT,
                    depth INTEGER NOT NULL,
                    phase TEXT NOT NULL,
                    protocol_ir_sha256 TEXT,
                    source_sha256 TEXT NOT NULL,
                    source_text TEXT NOT NULL,
                    open_obligations_json TEXT NOT NULL,
                    obligation_status_json TEXT NOT NULL,
                    failure_codes_json TEXT NOT NULL,
                    score_json TEXT NOT NULL,
                    proof_state_json TEXT NOT NULL,
                    selected INTEGER NOT NULL DEFAULT 0,
                    visits INTEGER NOT NULL DEFAULT 1,
                    created_at TEXT NOT NULL,
                    updated_at TEXT NOT NULL,
                    UNIQUE(workflow_id, state_key)
                );
                CREATE TABLE IF NOT EXISTS search_edges (
                    edge_id TEXT PRIMARY KEY,
                    workflow_id TEXT NOT NULL REFERENCES workflows(workflow_id),
                    parent_id TEXT,
                    child_id TEXT NOT NULL REFERENCES search_nodes(node_id),
                    edge_kind TEXT NOT NULL DEFAULT 'or_repair',
                    target_obligation TEXT,
                    patch_signature TEXT,
                    patch_family TEXT,
                    patch_json TEXT,
                    repair_audit_json TEXT NOT NULL DEFAULT '{}',
                    outcome TEXT NOT NULL,
                    created_at TEXT NOT NULL,
                    UNIQUE(workflow_id, parent_id, child_id, patch_signature)
                );
                CREATE TABLE IF NOT EXISTS verification_cache (
                    cache_key TEXT PRIMARY KEY,
                    source_sha256 TEXT NOT NULL,
                    verifier_key TEXT NOT NULL,
                    report_json TEXT NOT NULL,
                    created_at TEXT NOT NULL,
                    last_used_at TEXT NOT NULL,
                    hit_count INTEGER NOT NULL DEFAULT 0
                );
                CREATE TABLE IF NOT EXISTS repair_trajectories (
                    trajectory_id TEXT PRIMARY KEY,
                    workflow_id TEXT NOT NULL,
                    parent_node_id TEXT,
                    child_node_id TEXT,
                    target_obligation TEXT NOT NULL,
                    failure_codes_json TEXT NOT NULL,
                    patch_signature TEXT NOT NULL,
                    patch_family TEXT NOT NULL,
                    patch_json TEXT NOT NULL,
                    repair_audit_json TEXT NOT NULL DEFAULT '{}',
                    before_source_sha256 TEXT,
                    after_source_sha256 TEXT NOT NULL,
                    before_source TEXT,
                    after_source TEXT NOT NULL,
                    outcome TEXT NOT NULL,
                    closed_delta INTEGER NOT NULL,
                    regression_count INTEGER NOT NULL,
                    obligation_status_json TEXT NOT NULL,
                    retrieval_text TEXT NOT NULL,
                    created_at TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS search_results (
                    workflow_id TEXT PRIMARY KEY,
                    result_json TEXT NOT NULL,
                    terminal_reason TEXT NOT NULL,
                    verified_success INTEGER NOT NULL,
                    created_at TEXT NOT NULL,
                    updated_at TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS search_checkpoints (
                    workflow_id TEXT PRIMARY KEY,
                    state_json TEXT NOT NULL,
                    state_sha256 TEXT NOT NULL,
                    status TEXT NOT NULL,
                    terminal_reason TEXT,
                    created_at TEXT NOT NULL,
                    updated_at TEXT NOT NULL
                );
                CREATE INDEX IF NOT EXISTS idx_nodes_workflow ON search_nodes(workflow_id, depth);
                CREATE INDEX IF NOT EXISTS idx_edges_parent ON search_edges(workflow_id, parent_id);
                CREATE INDEX IF NOT EXISTS idx_cache_source ON verification_cache(source_sha256, verifier_key);
                CREATE INDEX IF NOT EXISTS idx_trajectory_target ON repair_trajectories(target_obligation, outcome);
                """
            )
            # Forward-compatible migration for evidence stores created by the
            # pre-template search implementation.
            for table in ("search_edges", "repair_trajectories"):
                columns = {
                    str(row[1]) for row in connection.execute(f"PRAGMA table_info({table})")
                }
                if "repair_audit_json" not in columns:
                    connection.execute(
                        f"ALTER TABLE {table} ADD COLUMN repair_audit_json TEXT NOT NULL DEFAULT '{{}}'"
                    )
            try:
                connection.execute(
                    "CREATE VIRTUAL TABLE IF NOT EXISTS repair_trajectory_fts USING fts5(trajectory_id UNINDEXED, retrieval_text)"
                )
            except sqlite3.OperationalError:
                # Some minimal SQLite distributions omit FTS5. Exact-code and
                # token-overlap fallback below still keep the channel usable.
                pass
            # A row left running can only come from a process that stopped
            # before recording a terminal checkpoint.  We fail closed and make
            # that interruption explicit instead of silently restarting from a
            # stale LLM/verifier boundary.
            connection.execute(
                """
                UPDATE search_checkpoints
                SET status='interrupted',
                    terminal_reason='service_restarted_before_terminal_checkpoint',
                    updated_at=?
                WHERE status='running'
                """,
                (_utc_now(),),
            )

    def register_workflow(
        self,
        workflow_id: str,
        *,
        protocol_ir_sha256: str | None,
        required_obligations: Sequence[str],
    ) -> None:
        now = _utc_now()
        with self._connect() as connection:
            connection.execute(
                """
                INSERT INTO workflows(workflow_id, protocol_ir_sha256, required_obligations_json, created_at, updated_at)
                VALUES(?,?,?,?,?)
                ON CONFLICT(workflow_id) DO UPDATE SET
                    protocol_ir_sha256=COALESCE(excluded.protocol_ir_sha256, workflows.protocol_ir_sha256),
                    required_obligations_json=excluded.required_obligations_json,
                    updated_at=excluded.updated_at
                """,
                (workflow_id, protocol_ir_sha256, _json(list(required_obligations)), now, now),
            )

    def record_checkpoint(
        self,
        workflow_id: str,
        state: Mapping[str, Any],
        *,
        status: str = "running",
        terminal_reason: str | None = None,
    ) -> dict[str, Any]:
        """Atomically persist the complete public search state and its hash."""

        if status not in {
            "running", "accepted", "rejected", "interrupted", "failed",
            "exhausted", "tool_error", "falsified", "verified",
        }:
            raise ValueError("invalid search checkpoint status")
        payload = dict(state)
        digest = _hash(payload)
        now = _utc_now()
        with self._connect() as connection:
            connection.execute(
                """
                INSERT INTO search_checkpoints(
                    workflow_id, state_json, state_sha256, status,
                    terminal_reason, created_at, updated_at
                ) VALUES(?,?,?,?,?,?,?)
                ON CONFLICT(workflow_id) DO UPDATE SET
                    state_json=excluded.state_json,
                    state_sha256=excluded.state_sha256,
                    status=excluded.status,
                    terminal_reason=excluded.terminal_reason,
                    updated_at=excluded.updated_at
                """,
                (
                    workflow_id, _json(payload), digest, status,
                    terminal_reason, now, now,
                ),
            )
        return {
            "workflow_id": workflow_id,
            "status": status,
            "state_sha256": digest,
            "terminal_reason": terminal_reason,
            "updated_at": now,
        }

    def checkpoint(self, workflow_id: str) -> dict[str, Any] | None:
        with self._connect() as connection:
            row = connection.execute(
                "SELECT * FROM search_checkpoints WHERE workflow_id=?",
                (workflow_id,),
            ).fetchone()
        if not row:
            return None
        state = json.loads(str(row["state_json"]))
        digest = _hash(state)
        return {
            "workflow_id": workflow_id,
            "status": str(row["status"]),
            "terminal_reason": row["terminal_reason"],
            "state": state,
            "state_sha256": str(row["state_sha256"]),
            "hash_valid": digest == str(row["state_sha256"]),
            "updated_at": str(row["updated_at"]),
        }

    def interrupted_workflows(self) -> list[str]:
        with self._connect() as connection:
            rows = connection.execute(
                "SELECT workflow_id FROM search_checkpoints WHERE status='interrupted' ORDER BY workflow_id"
            ).fetchall()
        return [str(row["workflow_id"]) for row in rows]

    def upsert_node(
        self,
        *,
        workflow_id: str,
        proof_state: Mapping[str, Any],
        source: str,
        obligation_status: Mapping[str, Any],
        selected: bool = False,
        transposition_enabled: bool = True,
    ) -> tuple[str, bool]:
        source_digest = str(proof_state.get("source_sha256"))
        open_obligations = [str(item) for item in proof_state.get("open_obligations", [])]
        logical_state_key = search_state_key(
            protocol_ir_sha256=(
                str(proof_state.get("protocol_ir_sha256"))
                if proof_state.get("protocol_ir_sha256")
                else None
            ),
            source_sha256=source_digest,
            open_obligations=open_obligations,
        )
        state_key = (
            logical_state_key
            if transposition_enabled
            else _hash(
                {
                    "schema_version": "unmerged-search-state/1.0",
                    "logical_state_key": logical_state_key,
                    "node_id": proof_state.get("node_id"),
                }
            )
        )
        node_id = _hash({"workflow_id": workflow_id, "state_key": state_key})[:24]
        now = _utc_now()
        with self._connect() as connection:
            existing = connection.execute(
                "SELECT node_id FROM search_nodes WHERE workflow_id=? AND state_key=?",
                (workflow_id, state_key),
            ).fetchone()
            if existing:
                existing_id = str(existing["node_id"])
                connection.execute(
                    "UPDATE search_nodes SET visits=visits+1, selected=MAX(selected, ?), updated_at=? WHERE node_id=?",
                    (int(selected), now, existing_id),
                )
                return existing_id, True
            normalized_state = dict(proof_state)
            normalized_state["node_id"] = node_id
            normalized_state["state_key"] = state_key
            normalized_state["logical_state_key"] = logical_state_key
            normalized_state["obligation_status"] = dict(obligation_status)
            connection.execute(
                """
                INSERT INTO search_nodes(
                    node_id, workflow_id, state_key, parent_id, depth, phase,
                    protocol_ir_sha256, source_sha256, source_text,
                    open_obligations_json, obligation_status_json, failure_codes_json,
                    score_json, proof_state_json, selected, created_at, updated_at
                ) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)
                """,
                (
                    node_id,
                    workflow_id,
                    state_key,
                    proof_state.get("parent_id"),
                    int(proof_state.get("depth", 0)),
                    str(proof_state.get("phase", "unknown")),
                    proof_state.get("protocol_ir_sha256"),
                    source_digest,
                    source,
                    _json(open_obligations),
                    _json(obligation_status),
                    _json(proof_state.get("failure_codes", [])),
                    _json(proof_state.get("score", [])),
                    _json(normalized_state),
                    int(selected),
                    now,
                    now,
                ),
            )
        return node_id, False

    def add_edge(
        self,
        *,
        workflow_id: str,
        parent_id: str | None,
        child_id: str,
        patch: Mapping[str, Any] | None,
        patch_signature: str | None,
        target_obligation: str | None,
        outcome: str,
        repair_audit: Mapping[str, Any] | None = None,
    ) -> str:
        changes = patch.get("changes", []) if isinstance(patch, Mapping) else []
        operations = [
            str(item.get("operation")) for item in changes if isinstance(item, Mapping)
        ]
        patch_family = "+".join(sorted(set(operations))) or "initial_generation"
        edge_id = _hash(
            {
                "workflow_id": workflow_id,
                "parent_id": parent_id,
                "child_id": child_id,
                "patch_signature": patch_signature,
            }
        )[:24]
        with self._connect() as connection:
            connection.execute(
                """
                INSERT OR IGNORE INTO search_edges(
                    edge_id, workflow_id, parent_id, child_id, target_obligation,
                    patch_signature, patch_family, patch_json, repair_audit_json,
                    outcome, created_at
                ) VALUES(?,?,?,?,?,?,?,?,?,?,?)
                """,
                (
                    edge_id,
                    workflow_id,
                    parent_id,
                    child_id,
                    target_obligation,
                    patch_signature,
                    patch_family,
                    _json(patch or {}),
                    _json(repair_audit or {}),
                    outcome,
                    _utc_now(),
                ),
            )
        return edge_id

    def mark_selected(self, workflow_id: str, node_id: str) -> None:
        with self._connect() as connection:
            connection.execute(
                "UPDATE search_nodes SET selected=0 WHERE workflow_id=?", (workflow_id,)
            )
            connection.execute(
                "UPDATE search_nodes SET selected=1, updated_at=? WHERE workflow_id=? AND node_id=?",
                (_utc_now(), workflow_id, node_id),
            )

    def get_cached_verification(
        self,
        *,
        source_sha256: str,
        verifier_key: str,
        successful_only: bool = True,
    ) -> Mapping[str, Any] | None:
        cache_key = _hash({"source_sha256": source_sha256, "verifier_key": verifier_key})
        with self._connect() as connection:
            row = connection.execute(
                "SELECT report_json FROM verification_cache WHERE cache_key=?", (cache_key,)
            ).fetchone()
            if not row:
                return None
            connection.execute(
                "UPDATE verification_cache SET hit_count=hit_count+1, last_used_at=? WHERE cache_key=?",
                (_utc_now(), cache_key),
            )
        value = json.loads(str(row["report_json"]))
        if not isinstance(value, Mapping):
            return None
        if successful_only and value.get("return_code") != 0:
            return None
        return value

    def put_cached_verification(
        self, *, source_sha256: str, verifier_key: str, report: Mapping[str, Any]
    ) -> None:
        cache_key = _hash({"source_sha256": source_sha256, "verifier_key": verifier_key})
        now = _utc_now()
        with self._connect() as connection:
            connection.execute(
                """
                INSERT INTO verification_cache(cache_key, source_sha256, verifier_key, report_json, created_at, last_used_at)
                VALUES(?,?,?,?,?,?)
                ON CONFLICT(cache_key) DO UPDATE SET report_json=excluded.report_json, last_used_at=excluded.last_used_at
                """,
                (cache_key, source_sha256, verifier_key, _json(report), now, now),
            )

    def source_for_node(self, node_id: str | None) -> str | None:
        if not node_id:
            return None
        with self._connect() as connection:
            row = connection.execute(
                "SELECT source_text FROM search_nodes WHERE node_id=?", (node_id,)
            ).fetchone()
        return str(row["source_text"]) if row else None

    def failed_patch_signatures(self, parent_node_id: str) -> list[str]:
        """Return deterministic no-progress/regressed transitions for pruning."""

        with self._connect() as connection:
            rows = connection.execute(
                """
                SELECT DISTINCT patch_signature FROM repair_trajectories
                WHERE parent_node_id=? AND outcome IN ('no_progress','regressed')
                ORDER BY patch_signature
                """,
                (parent_node_id,),
            ).fetchall()
        return [str(row["patch_signature"]) for row in rows]

    def record_search_result(
        self, workflow_id: str, result: Mapping[str, Any]
    ) -> None:
        """Persist the complete auditable search result without private reasoning."""

        now = _utc_now()
        with self._connect() as connection:
            connection.execute(
                """
                INSERT INTO search_results(
                    workflow_id, result_json, terminal_reason,
                    verified_success, created_at, updated_at
                ) VALUES(?,?,?,?,?,?)
                ON CONFLICT(workflow_id) DO UPDATE SET
                    result_json=excluded.result_json,
                    terminal_reason=excluded.terminal_reason,
                    verified_success=excluded.verified_success,
                    updated_at=excluded.updated_at
                """,
                (
                    workflow_id,
                    _json(result),
                    str(result.get("terminal_reason", "unknown")),
                    int(bool(result.get("verified_success"))),
                    now,
                    now,
                ),
            )

    def search_result(self, workflow_id: str) -> dict[str, Any] | None:
        with self._connect() as connection:
            row = connection.execute(
                "SELECT result_json FROM search_results WHERE workflow_id=?",
                (workflow_id,),
            ).fetchone()
        if not row:
            return None
        value = json.loads(str(row["result_json"]))
        return dict(value) if isinstance(value, Mapping) else None

    def export_training_data(self, workflow_id: str) -> dict[str, Any]:
        """Export machine-labelled SFT and same-parent ranking records."""

        result = self.search_result(workflow_id)
        if not result:
            return {
                "patch_proposer_sft": [],
                "repair_decision_sft": [],
                "value_ranking_pairs": [],
            }
        from sylph_tr.generation.search.test_time_search import export_training_data

        attempts = result.get("attempts", [])
        return export_training_data(
            [item for item in attempts if isinstance(item, Mapping)]
            if isinstance(attempts, list)
            else []
        )

    def record_trajectory(
        self,
        *,
        workflow_id: str,
        parent_node_id: str | None,
        child_node_id: str,
        patch: Mapping[str, Any],
        patch_signature: str,
        failure_codes: Sequence[str],
        before_status: Mapping[str, Any],
        after_status: Mapping[str, Any],
        after_source: str,
        repair_audit: Mapping[str, Any] | None = None,
    ) -> str:
        target = str(patch.get("target_obligation", "Tamarin_check"))
        operations = [
            str(item.get("operation"))
            for item in patch.get("changes", [])
            if isinstance(item, Mapping)
        ]
        patch_family = "+".join(sorted(set(operations))) or "unknown"
        before_closed = {
            key for key, value in before_status.items()
            if isinstance(value, Mapping) and value.get("status") == "closed"
        }
        after_closed = {
            key for key, value in after_status.items()
            if isinstance(value, Mapping) and value.get("status") == "closed"
        }
        closed_delta = len(after_closed - before_closed)
        regressions = len(before_closed - after_closed)
        outcome = "regressed" if regressions else ("improved" if closed_delta else "no_progress")
        before_source = self.source_for_node(parent_node_id)
        after_digest = hashlib.sha256(after_source.encode("utf-8")).hexdigest()
        before_digest = (
            hashlib.sha256(before_source.encode("utf-8")).hexdigest()
            if before_source is not None
            else patch.get("base_source_sha256")
        )
        trajectory_id = _hash(
            {
                "workflow_id": workflow_id,
                "parent": parent_node_id,
                "child": child_node_id,
                "patch_signature": patch_signature,
            }
        )[:24]
        retrieval_text = " ".join(
            [
                target,
                *failure_codes,
                patch_family,
                outcome,
                *[str(key) for key in sorted(after_status)],
                _json(patch),
                _json(repair_audit or {}),
            ]
        )[:80_000]
        values = (
            trajectory_id,
            workflow_id,
            parent_node_id,
            child_node_id,
            target,
            _json(list(dict.fromkeys(failure_codes))),
            patch_signature,
            patch_family,
            _json(patch),
            _json(repair_audit or {}),
            before_digest,
            after_digest,
            before_source,
            after_source,
            outcome,
            closed_delta,
            regressions,
            _json(after_status),
            retrieval_text,
            _utc_now(),
        )
        with self._connect() as connection:
            connection.execute(
                """
                INSERT OR REPLACE INTO repair_trajectories(
                    trajectory_id, workflow_id, parent_node_id, child_node_id,
                    target_obligation, failure_codes_json, patch_signature,
                    patch_family, patch_json, repair_audit_json,
                    before_source_sha256,
                    after_source_sha256, before_source, after_source, outcome,
                    closed_delta, regression_count, obligation_status_json,
                    retrieval_text, created_at
                ) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)
                """,
                values,
            )
            try:
                connection.execute(
                    "DELETE FROM repair_trajectory_fts WHERE trajectory_id=?", (trajectory_id,)
                )
                connection.execute(
                    "INSERT INTO repair_trajectory_fts(trajectory_id, retrieval_text) VALUES(?,?)",
                    (trajectory_id, retrieval_text),
                )
            except sqlite3.OperationalError:
                pass
        return trajectory_id

    def search_trajectories(
        self,
        query: str,
        *,
        obligation_ids: Sequence[str] = (),
        failure_codes: Sequence[str] = (),
        top_k: int = 4,
    ) -> list[dict[str, Any]]:
        tokens = list(
            dict.fromkeys(
                re.findall(
                    r"[A-Za-z0-9_.:-]+",
                    " ".join([query, *obligation_ids, *failure_codes]).lower(),
                )
            )
        )[:40]
        limit = max(1, min(int(top_k), 12))
        rows: list[sqlite3.Row] = []
        with self._connect() as connection:
            if tokens:
                match_query = " OR ".join(f'"{token.replace(chr(34), "")}"' for token in tokens)
                try:
                    rows = connection.execute(
                        """
                        SELECT t.*, bm25(repair_trajectory_fts) AS lexical_rank
                        FROM repair_trajectory_fts
                        JOIN repair_trajectories t USING(trajectory_id)
                        WHERE repair_trajectory_fts MATCH ?
                        ORDER BY CASE t.outcome WHEN 'improved' THEN 0 WHEN 'no_progress' THEN 1 ELSE 2 END,
                                 t.regression_count, lexical_rank
                        LIMIT ?
                        """,
                        (match_query, limit * 4),
                    ).fetchall()
                except sqlite3.OperationalError:
                    rows = []
            if not rows:
                rows = connection.execute(
                    """
                    SELECT *, 0.0 AS lexical_rank FROM repair_trajectories
                    ORDER BY CASE outcome WHEN 'improved' THEN 0 WHEN 'no_progress' THEN 1 ELSE 2 END,
                             regression_count, created_at DESC LIMIT ?
                    """,
                    (limit * 4,),
                ).fetchall()
        wanted_obligations = set(obligation_ids)
        wanted_codes = set(failure_codes)
        hits: list[tuple[float, dict[str, Any]]] = []
        for row in rows:
            codes = set(json.loads(str(row["failure_codes_json"])))
            exact = 4 * len(codes & wanted_codes)
            if str(row["target_obligation"]) in wanted_obligations:
                exact += 3
            # Hard filter: lexical similarity alone is not enough to inject a
            # repair. At least one machine failure code or obligation must bind.
            if exact == 0:
                continue
            outcome_bonus = {"improved": 4, "no_progress": 0, "regressed": -5}.get(str(row["outcome"]), -1)
            score = float(exact + outcome_bonus + int(row["closed_delta"]) - 2 * int(row["regression_count"]))
            patch = json.loads(str(row["patch_json"]))
            hit = {
                "chunk_id": f"trajectory:{row['trajectory_id']}",
                "context_type": "repair_trajectory",
                "source_path": str(self.path),
                "source_sha256": str(row["after_source_sha256"]),
                "source_tier": "locally_verified_trajectory",
                "kind": "repair_trajectory",
                "title": f"{row['target_obligation']} / {row['patch_family']} / {row['outcome']}",
                "target_obligation": str(row["target_obligation"]),
                "failure_codes": sorted(codes),
                "patch_family": str(row["patch_family"]),
                "outcome": str(row["outcome"]),
                "closed_delta": int(row["closed_delta"]),
                "regression_count": int(row["regression_count"]),
                "patch": patch,
                "repair_audit": json.loads(str(row["repair_audit_json"] or "{}")),
                "text": str(row["retrieval_text"])[:12_000],
                "score": score,
            }
            hits.append((score, hit))
        hits.sort(key=lambda item: (-item[0], item[1]["chunk_id"]))
        return [item for _, item in hits[:limit]]

    def snapshot(self, workflow_id: str, *, node_limit: int = 256) -> dict[str, Any]:
        with self._connect() as connection:
            node_rows = connection.execute(
                """
                SELECT node_id, state_key, parent_id, depth, phase, source_sha256,
                       source_text, proof_state_json,
                       open_obligations_json, obligation_status_json, failure_codes_json,
                       score_json, selected, visits
                FROM search_nodes WHERE workflow_id=? ORDER BY depth, created_at LIMIT ?
                """,
                (workflow_id, max(1, min(node_limit, 2_000))),
            ).fetchall()
            edge_rows = connection.execute(
                """
                SELECT edge_id, parent_id, child_id, edge_kind, target_obligation,
                       patch_signature, patch_family, patch_json, outcome
                       , repair_audit_json
                FROM search_edges WHERE workflow_id=? ORDER BY created_at LIMIT ?
                """,
                (workflow_id, max(1, min(node_limit * 4, 8_000))),
            ).fetchall()
            cache = connection.execute(
                "SELECT COUNT(*) AS entries, COALESCE(SUM(hit_count),0) AS hits FROM verification_cache"
            ).fetchone()
            trajectories = connection.execute(
                "SELECT COUNT(*) AS total, SUM(CASE WHEN outcome='improved' THEN 1 ELSE 0 END) AS improved FROM repair_trajectories"
            ).fetchone()
        nodes = []
        for row in node_rows:
            nodes.append(
                {
                    "node_id": row["node_id"],
                    "state_key": row["state_key"],
                    "parent_id": row["parent_id"],
                    "kind": "and_state",
                    "depth": row["depth"],
                    "phase": row["phase"],
                    "source_sha256": row["source_sha256"],
                    "source": row["source_text"],
                    "open_obligations": json.loads(row["open_obligations_json"]),
                    "obligation_status": json.loads(row["obligation_status_json"]),
                    "failure_codes": json.loads(row["failure_codes_json"]),
                    "score": json.loads(row["score_json"]),
                    "selected": bool(row["selected"]),
                    "visits": int(row["visits"]),
                    "proof_state": json.loads(row["proof_state_json"]),
                }
            )
        edges = []
        for row in edge_rows:
            edge = dict(row)
            edge["typed_patch"] = json.loads(str(edge.pop("patch_json") or "{}"))
            edge["repair_audit"] = json.loads(str(edge.pop("repair_audit_json") or "{}"))
            edges.append(edge)
        return {
            "schema_version": self.schema_version,
            "algorithm": "persistent_and_or_dag",
            "workflow_id": workflow_id,
            "storage_path": str(self.path),
            "nodes": nodes,
            "edges": edges,
            "transposition_merges": sum(max(0, int(node["visits"]) - 1) for node in nodes),
            "verification_cache": {"entries": int(cache["entries"]), "hits": int(cache["hits"])},
            "trajectory_library": {
                "total": int(trajectories["total"] or 0),
                "improved": int(trajectories["improved"] or 0),
            },
        }


__all__ = [
    "VostSearchStore",
    "obligation_status_from_report",
    "search_state_key",
]

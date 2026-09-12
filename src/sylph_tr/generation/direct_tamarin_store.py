"""Content-addressed persistence and deterministic replay for direct generation."""

from __future__ import annotations

from dataclasses import dataclass
import json
import os
from pathlib import Path
import re
import tempfile
from typing import Any, Mapping

from .direct_tamarin_actions import DecisionStatus, apply_direct_action
from .direct_tamarin_state import DirectTamarinState
from .direct_tamarin_types import DirectTamarinError, canonical_json, canonical_sha256
from .online_constraint_engine import ProofBackedConstraintEngine


WORKFLOW_ID = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,127}\Z")


class DirectStoreError(RuntimeError):
    """Persistent direct-generation evidence is malformed or inconsistent."""


def _atomic_json(path: Path, value: Any) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.NamedTemporaryFile(
        "w",
        encoding="utf-8",
        newline="\n",
        dir=path.parent,
        prefix=path.name + ".",
        suffix=".tmp",
        delete=False,
    ) as handle:
        temporary = Path(handle.name)
        handle.write(json.dumps(value, ensure_ascii=True, sort_keys=True, indent=2))
        handle.write("\n")
        handle.flush()
        os.fsync(handle.fileno())
    os.replace(temporary, path)


def _atomic_jsonl(path: Path, rows: list[Mapping[str, Any]]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.NamedTemporaryFile(
        "w",
        encoding="utf-8",
        newline="\n",
        dir=path.parent,
        prefix=path.name + ".",
        suffix=".tmp",
        delete=False,
    ) as handle:
        temporary = Path(handle.name)
        for row in rows:
            handle.write(canonical_json(row) + "\n")
        handle.flush()
        os.fsync(handle.fileno())
    os.replace(temporary, path)


@dataclass(slots=True)
class DirectTamarinStore:
    root: Path
    engine: ProofBackedConstraintEngine | None = None

    def __init__(
        self,
        root: str | Path,
        *,
        engine: ProofBackedConstraintEngine | None = None,
    ) -> None:
        self.root = Path(root).resolve()
        self.root.mkdir(parents=True, exist_ok=True)
        self.engine = engine

    def _workflow(self, workflow_id: str) -> Path:
        if not isinstance(workflow_id, str) or WORKFLOW_ID.fullmatch(workflow_id) is None:
            raise DirectStoreError("workflow_id is unsafe")
        return self.root / workflow_id

    def _manifest_path(self, workflow_id: str) -> Path:
        return self._workflow(workflow_id) / "manifest.json"

    def _ledger_path(self, workflow_id: str) -> Path:
        return self._workflow(workflow_id) / "ledger.jsonl"

    def _snapshot_path(self, workflow_id: str, state_sha256: str) -> Path:
        return self._workflow(workflow_id) / "snapshots" / f"{state_sha256}.json"

    def create(self, workflow_id: str, state: DirectTamarinState) -> str:
        directory = self._workflow(workflow_id)
        if directory.exists() and any(directory.iterdir()):
            raise DirectStoreError("workflow already exists")
        if state.revision != 0 or state.parent_sha256 is not None:
            raise DirectStoreError("genesis state must have revision zero and no parent")
        state_hash = self._write_snapshot(workflow_id, state)
        manifest_body = {
            "schema_version": "sylph-tr.direct-store-manifest/1.0",
            "workflow_id": workflow_id,
            "genesis_state_sha256": state_hash,
            "head_state_sha256": state_hash,
            "transition_count": 0,
            "ledger_head_sha256": None,
        }
        _atomic_json(
            self._manifest_path(workflow_id),
            {**manifest_body, "manifest_sha256": canonical_sha256(manifest_body)},
        )
        _atomic_jsonl(self._ledger_path(workflow_id), [])
        return state_hash

    def _write_snapshot(self, workflow_id: str, state: DirectTamarinState) -> str:
        state_hash = state.state_sha256
        path = self._snapshot_path(workflow_id, state_hash)
        if path.is_file():
            existing = DirectTamarinState.from_data(json.loads(path.read_text(encoding="utf-8")))
            if existing != state:
                raise DirectStoreError("content-addressed state hash collision")
            return state_hash
        _atomic_json(path, state.to_data())
        return state_hash

    def _read_manifest(self, workflow_id: str) -> dict[str, Any]:
        path = self._manifest_path(workflow_id)
        if not path.is_file():
            raise DirectStoreError("workflow manifest is missing")
        raw = json.loads(path.read_text(encoding="utf-8"))
        if not isinstance(raw, dict) or "manifest_sha256" not in raw:
            raise DirectStoreError("workflow manifest is malformed")
        body = {key: value for key, value in raw.items() if key != "manifest_sha256"}
        if raw["manifest_sha256"] != canonical_sha256(body):
            raise DirectStoreError("workflow manifest hash is invalid")
        if body.get("workflow_id") != workflow_id:
            raise DirectStoreError("workflow manifest ID drifted")
        return raw

    def ledger(self, workflow_id: str) -> list[dict[str, Any]]:
        path = self._ledger_path(workflow_id)
        if not path.is_file():
            raise DirectStoreError("workflow ledger is missing")
        rows: list[dict[str, Any]] = []
        for index, line in enumerate(path.read_text(encoding="utf-8").splitlines(), start=1):
            if not line.strip():
                continue
            value = json.loads(line)
            if not isinstance(value, dict):
                raise DirectStoreError(f"ledger row {index} is not an object")
            rows.append(value)
        previous: str | None = None
        for sequence, row in enumerate(rows, start=1):
            if row.get("sequence") != sequence or row.get("previous_entry_sha256") != previous:
                raise DirectStoreError("ledger sequence or hash chain is invalid")
            body = {key: value for key, value in row.items() if key != "entry_sha256"}
            if row.get("entry_sha256") != canonical_sha256(body):
                raise DirectStoreError("ledger entry hash is invalid")
            previous = row["entry_sha256"]
        return rows

    def load_snapshot(self, workflow_id: str, state_sha256: str) -> DirectTamarinState:
        if not isinstance(state_sha256, str) or len(state_sha256) != 64:
            raise DirectStoreError("state_sha256 is malformed")
        path = self._snapshot_path(workflow_id, state_sha256)
        if not path.is_file():
            raise DirectStoreError("state snapshot is missing")
        state = DirectTamarinState.from_data(json.loads(path.read_text(encoding="utf-8")))
        if state.state_sha256 != state_sha256:
            raise DirectStoreError("snapshot path does not match state hash")
        return state

    def recover(self, workflow_id: str) -> DirectTamarinState:
        manifest = self._read_manifest(workflow_id)
        return self.load_snapshot(workflow_id, manifest["head_state_sha256"])

    def apply_and_persist(
        self,
        workflow_id: str,
        state: DirectTamarinState,
        action: Mapping[str, Any],
    ) -> dict[str, Any]:
        manifest = self._read_manifest(workflow_id)
        if manifest["head_state_sha256"] != state.state_sha256:
            raise DirectStoreError("provided state is not the workflow head")
        result = (
            self.engine.check(state, dict(action))
            if self.engine is not None
            else self._unchecked_engine_result(state, action)
        )
        if result["status"] not in {
            DecisionStatus.ACCEPT.value,
            DecisionStatus.FINISH_READY.value,
        }:
            return result
        next_state = DirectTamarinState.from_data(result["state"])
        if next_state.parent_sha256 != state.state_sha256:
            raise DirectStoreError("accepted transition does not bind its parent")
        next_hash = self._write_snapshot(workflow_id, next_state)
        rows = self.ledger(workflow_id)
        previous = rows[-1]["entry_sha256"] if rows else None
        entry_body = {
            "schema_version": "sylph-tr.direct-store-entry/1.0",
            "sequence": len(rows) + 1,
            "previous_entry_sha256": previous,
            "before_state_sha256": state.state_sha256,
            "after_state_sha256": next_hash,
            "action": dict(action),
            "action_sha256": canonical_sha256(action),
            "decision_status": result["status"],
            "proof_boundary": result.get("proof_boundary"),
        }
        entry = {**entry_body, "entry_sha256": canonical_sha256(entry_body)}
        rows.append(entry)
        _atomic_jsonl(self._ledger_path(workflow_id), rows)
        next_manifest_body = {
            "schema_version": "sylph-tr.direct-store-manifest/1.0",
            "workflow_id": workflow_id,
            "genesis_state_sha256": manifest["genesis_state_sha256"],
            "head_state_sha256": next_hash,
            "transition_count": len(rows),
            "ledger_head_sha256": entry["entry_sha256"],
        }
        _atomic_json(
            self._manifest_path(workflow_id),
            {**next_manifest_body, "manifest_sha256": canonical_sha256(next_manifest_body)},
        )
        return result

    @staticmethod
    def _unchecked_engine_result(
        state: DirectTamarinState, action: Mapping[str, Any]
    ) -> dict[str, Any]:
        decision = apply_direct_action(state, action)
        return decision.to_data()

    def verify_and_replay(self, workflow_id: str) -> dict[str, Any]:
        manifest = self._read_manifest(workflow_id)
        rows = self.ledger(workflow_id)
        current = self.load_snapshot(workflow_id, manifest["genesis_state_sha256"])
        seal_count = 0
        lean_checked_boundaries = 0
        for row in rows:
            if current.state_sha256 != row["before_state_sha256"]:
                raise DirectStoreError("replay state does not match ledger parent")
            action = row["action"]
            result = (
                self.engine.check(current, action)
                if self.engine is not None
                else self._unchecked_engine_result(current, action)
            )
            if result["status"] != row["decision_status"]:
                raise DirectStoreError("replayed decision status drifted")
            current = DirectTamarinState.from_data(result["state"])
            if current.state_sha256 != row["after_state_sha256"]:
                raise DirectStoreError("replayed state hash drifted")
            if action.get("kind") == "SealRule":
                seal_count += 1
            proof = row.get("proof_boundary")
            if isinstance(proof, Mapping) and proof.get("lean_checked") is True:
                lean_checked_boundaries += 1
        if current.state_sha256 != manifest["head_state_sha256"]:
            raise DirectStoreError("replay head differs from manifest")
        body = {
            "schema_version": "sylph-tr.direct-replay-report/1.0",
            "workflow_id": workflow_id,
            "transition_count": len(rows),
            "seal_count": seal_count,
            "lean_checked_boundaries": lean_checked_boundaries,
            "head_state_sha256": current.state_sha256,
            "passed": True,
            "formal_results": [
                "direct_boundary_runs_preserve",
                "direct_generated_finish_sound",
                "direct_boundary_beam_inherits_safety",
            ],
        }
        return {**body, "report_sha256": canonical_sha256(body)}


__all__ = ["DirectStoreError", "DirectTamarinStore"]

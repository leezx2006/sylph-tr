from __future__ import annotations

import copy
import json
import math
import os
import re
import tempfile
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Mapping, Sequence

from sylph_tr.hashing import canonical_sha256


ONLINE_STATE_SCHEMA_VERSION = "sylph-tr.online-generation-state/1.0"
ONLINE_OBLIGATION_SCHEMA_VERSION = "sylph-tr.online-obligations/1.0"
ONLINE_EVIDENCE_SCHEMA_VERSION = "sylph-tr.online-evidence/1.0"
ONLINE_SNAPSHOT_SCHEMA_VERSION = "sylph-tr.online-state-snapshot/1.0"
ONLINE_LEDGER_SCHEMA_VERSION = "sylph-tr.online-state-ledger/1.0"
ONLINE_MANIFEST_SCHEMA_VERSION = "sylph-tr.online-state-manifest/1.0"

OBLIGATION_STATUSES = frozenset({"open", "closed", "failed", "reopened"})
_WORKFLOW_ID = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.:-]{0,127}$")
_SHA256 = re.compile(r"^[0-9a-f]{64}$")


class OnlineStateError(ValueError):
    """Raised when an online-generation state or ledger fails closed."""


class OnlineStateIntegrityError(OnlineStateError):
    """Raised when content-addressed state or ledger material was modified."""


def _require_json_value(value: Any, *, path: str = "$") -> None:
    if value is None or isinstance(value, (str, bool, int)):
        return
    if isinstance(value, float):
        if not math.isfinite(value):
            raise OnlineStateError(f"{path} contains a non-finite number")
        return
    if isinstance(value, list):
        for index, item in enumerate(value):
            _require_json_value(item, path=f"{path}[{index}]")
        return
    if isinstance(value, dict):
        for key, item in value.items():
            if not isinstance(key, str):
                raise OnlineStateError(f"{path} contains a non-string object key")
            _require_json_value(item, path=f"{path}.{key}")
        return
    raise OnlineStateError(f"{path} contains non-JSON value {type(value).__name__}")


def _require_exact_keys(
    value: Mapping[str, Any],
    *,
    required: set[str],
    optional: set[str] | None = None,
    path: str,
) -> None:
    optional = optional or set()
    missing = sorted(required - set(value))
    extra = sorted(set(value) - required - optional)
    if missing:
        raise OnlineStateError(f"{path} missing fields: {', '.join(missing)}")
    if extra:
        raise OnlineStateError(f"{path} has unknown fields: {', '.join(extra)}")


def _is_sha256(value: Any) -> bool:
    return isinstance(value, str) and bool(_SHA256.fullmatch(value))


def evidence_root_sha256(evidence: Mapping[str, Any]) -> str:
    return canonical_sha256(
        {
            "schema_version": evidence.get("schema_version"),
            "bindings": evidence.get("bindings"),
            "items": evidence.get("items"),
        }
    )


def build_online_evidence(
    *,
    bindings: Mapping[str, str | None] | None = None,
    items: Sequence[Mapping[str, Any]] = (),
) -> dict[str, Any]:
    normalized_bindings = {
        "corpus_hash": None,
        "governance_hash": None,
        "graph_hash": None,
        "retrieval_hash": None,
        **dict(bindings or {}),
    }
    normalized_items = [copy.deepcopy(dict(item)) for item in items]
    evidence: dict[str, Any] = {
        "schema_version": ONLINE_EVIDENCE_SCHEMA_VERSION,
        "bindings": normalized_bindings,
        "items": normalized_items,
    }
    evidence["evidence_root_sha256"] = evidence_root_sha256(evidence)
    return evidence


def make_obligation(
    obligation_id: str,
    *,
    status: str = "open",
    reason_codes: Sequence[str] = (),
    binding: Mapping[str, Any] | None = None,
    last_action_signature: str | None = None,
) -> dict[str, Any]:
    if not obligation_id or not isinstance(obligation_id, str):
        raise OnlineStateError("obligation_id must be a non-empty string")
    if status not in OBLIGATION_STATUSES:
        raise OnlineStateError(f"unsupported obligation status: {status}")
    return {
        "obligation_id": obligation_id,
        "status": status,
        "reason_codes": sorted(set(str(value) for value in reason_codes)),
        "binding": copy.deepcopy(dict(binding or {})),
        "last_action_signature": last_action_signature,
    }


def new_online_state(
    workflow_id: str,
    *,
    protocol_id: str = "PartialProtocol",
    security_goals: Sequence[Mapping[str, Any]] = (),
    obligations: Sequence[Mapping[str, Any]] = (),
    evidence_bindings: Mapping[str, str | None] | None = None,
    evidence_items: Sequence[Mapping[str, Any]] = (),
) -> dict[str, Any]:
    if not _WORKFLOW_ID.fullmatch(workflow_id):
        raise OnlineStateError("workflow_id has an unsafe or unsupported form")

    goal_items = [copy.deepcopy(dict(goal)) for goal in security_goals]
    default_obligations = [
        make_obligation("semantic.anchor", status="closed" if goal_items else "open"),
        make_obligation("protocol.roles"),
        make_obligation("protocol.primitives"),
        make_obligation("protocol.equational_theory"),
        make_obligation("protocol.states"),
        make_obligation("protocol.transitions"),
        make_obligation("property.coverage" if goal_items else "semantic.goal"),
        make_obligation("honest_trace.structure"),
    ]
    for index, goal in enumerate(goal_items):
        kind = str(goal.get("kind", ""))
        goal_id = str(goal.get("id", f"goal_{index + 1}"))
        if kind == "secrecy":
            default_obligations.append(
                make_obligation(
                    f"security.secrecy:{goal_id}",
                    binding={"goal_id": goal_id, "goal": goal.get("goal")},
                )
            )
        elif kind in {
            "aliveness",
            "weak_agreement",
            "noninjective_agreement",
            "injective_agreement",
            "session_key_consistency",
        }:
            default_obligations.append(
                make_obligation(
                    f"security.authentication:{goal_id}",
                    binding={"goal_id": goal_id, "goal": goal.get("goal"), "kind": kind},
                )
            )
    obligation_items = {
        item["obligation_id"]: item
        for item in default_obligations
    }
    for raw in obligations:
        item = make_obligation(
            str(raw.get("obligation_id", "")),
            status=str(raw.get("status", "open")),
            reason_codes=tuple(raw.get("reason_codes", ())),
            binding=raw.get("binding") if isinstance(raw.get("binding"), Mapping) else {},
            last_action_signature=(
                str(raw["last_action_signature"])
                if raw.get("last_action_signature") is not None
                else None
            ),
        )
        obligation_items[item["obligation_id"]] = item

    state: dict[str, Any] = {
        "schema_version": ONLINE_STATE_SCHEMA_VERSION,
        "workflow_id": workflow_id,
        "revision": 0,
        "parent_state_sha256": None,
        "A": {
            "schema_version": "sylph-tr.partial-protocol-ast/1.0",
            "protocol_id": protocol_id,
            "semantic_goals": goal_items,
            "roles": [],
            "terms": [],
            "long_term_keys": [],
            "shared_keys": [],
            "states": [],
            "transitions": [],
            "compromise_capabilities": [],
            "honest_trace": [],
            "security_properties": [],
            "selected_primitives": [],
            "selected_equational_theories": [],
            "template_history": [],
            "completion": None,
        },
        "Gamma": {
            "schema_version": "sylph-tr.online-gamma/1.0",
            "variables": {},
            "role_knowledge": {},
        },
        "Sigma": {
            "schema_version": "sylph-tr.online-sigma/1.0",
            "linear_facts": {},
            "persistent_facts": {},
            "state_lifecycle": {},
        },
        "O": {
            "schema_version": ONLINE_OBLIGATION_SCHEMA_VERSION,
            "items": obligation_items,
            "history": [],
        },
        "F": {
            "schema_version": "sylph-tr.online-failures/1.0",
            "failed_actions": [],
            "no_good_constraints": [],
            "patch_signatures": [],
        },
        "E": build_online_evidence(
            bindings=evidence_bindings,
            items=evidence_items,
        ),
    }
    validate_online_state(state)
    return state


def validate_online_state(state: Mapping[str, Any]) -> None:
    _require_json_value(dict(state))
    _require_exact_keys(
        state,
        required={
            "schema_version",
            "workflow_id",
            "revision",
            "parent_state_sha256",
            "A",
            "Gamma",
            "Sigma",
            "O",
            "F",
            "E",
        },
        path="$",
    )
    if state["schema_version"] != ONLINE_STATE_SCHEMA_VERSION:
        raise OnlineStateError("unsupported online state schema_version")
    if not isinstance(state["workflow_id"], str) or not _WORKFLOW_ID.fullmatch(state["workflow_id"]):
        raise OnlineStateError("invalid workflow_id")
    if not isinstance(state["revision"], int) or isinstance(state["revision"], bool) or state["revision"] < 0:
        raise OnlineStateError("revision must be a non-negative integer")
    parent = state["parent_state_sha256"]
    if parent is not None and not _is_sha256(parent):
        raise OnlineStateError("parent_state_sha256 must be null or a sha256")

    for key in ("A", "Gamma", "Sigma", "O", "F", "E"):
        if not isinstance(state[key], Mapping):
            raise OnlineStateError(f"{key} must be an object")

    ast = state["A"]
    _require_exact_keys(
        ast,
        required={
            "schema_version",
            "protocol_id",
            "semantic_goals",
            "roles",
            "terms",
            "long_term_keys",
            "shared_keys",
            "states",
            "transitions",
            "compromise_capabilities",
            "honest_trace",
            "security_properties",
            "selected_primitives",
            "selected_equational_theories",
            "template_history",
            "completion",
        },
        path="$.A",
    )
    if ast["schema_version"] != "sylph-tr.partial-protocol-ast/1.0":
        raise OnlineStateError("unsupported partial AST schema_version")
    if not isinstance(ast["protocol_id"], str) or not ast["protocol_id"]:
        raise OnlineStateError("A.protocol_id must be a non-empty string")
    for field in (
        "semantic_goals",
        "roles",
        "terms",
        "long_term_keys",
        "shared_keys",
        "states",
        "transitions",
        "compromise_capabilities",
        "honest_trace",
        "security_properties",
        "selected_primitives",
        "selected_equational_theories",
        "template_history",
    ):
        if not isinstance(ast[field], list):
            raise OnlineStateError(f"A.{field} must be an array")
    completion = ast["completion"]
    if completion is not None:
        if not isinstance(completion, Mapping):
            raise OnlineStateError("A.completion must be null or an object")
        _require_exact_keys(
            completion,
            required={
                "status",
                "protocol_dsl_sha256",
                "batch_validation_sha256",
                "finish_action_signature",
            },
            path="$.A.completion",
        )
        if completion["status"] != "finished":
            raise OnlineStateError("A.completion.status must be finished")
        for field in (
            "protocol_dsl_sha256",
            "batch_validation_sha256",
            "finish_action_signature",
        ):
            if not _is_sha256(completion[field]):
                raise OnlineStateError(f"A.completion.{field} must be a sha256")

    gamma = state["Gamma"]
    _require_exact_keys(
        gamma,
        required={"schema_version", "variables", "role_knowledge"},
        path="$.Gamma",
    )
    if gamma["schema_version"] != "sylph-tr.online-gamma/1.0":
        raise OnlineStateError("unsupported Gamma schema_version")
    if not isinstance(gamma["variables"], Mapping) or not isinstance(gamma["role_knowledge"], Mapping):
        raise OnlineStateError("Gamma variables and role_knowledge must be objects")

    sigma = state["Sigma"]
    _require_exact_keys(
        sigma,
        required={"schema_version", "linear_facts", "persistent_facts", "state_lifecycle"},
        path="$.Sigma",
    )
    if sigma["schema_version"] != "sylph-tr.online-sigma/1.0":
        raise OnlineStateError("unsupported Sigma schema_version")
    for field in ("linear_facts", "persistent_facts", "state_lifecycle"):
        if not isinstance(sigma[field], Mapping):
            raise OnlineStateError(f"Sigma.{field} must be an object")

    obligation_set = state["O"]
    _require_exact_keys(
        obligation_set,
        required={"schema_version", "items", "history"},
        path="$.O",
    )
    if obligation_set["schema_version"] != ONLINE_OBLIGATION_SCHEMA_VERSION:
        raise OnlineStateError("unsupported obligation schema_version")
    if not isinstance(obligation_set["items"], Mapping) or not isinstance(obligation_set["history"], list):
        raise OnlineStateError("O.items must be an object and O.history an array")
    for obligation_id, raw in obligation_set["items"].items():
        if not isinstance(raw, Mapping):
            raise OnlineStateError(f"obligation {obligation_id} must be an object")
        _require_exact_keys(
            raw,
            required={
                "obligation_id",
                "status",
                "reason_codes",
                "binding",
                "last_action_signature",
            },
            path=f"$.O.items.{obligation_id}",
        )
        if raw["obligation_id"] != obligation_id:
            raise OnlineStateError(f"obligation key/id mismatch for {obligation_id}")
        if raw["status"] not in OBLIGATION_STATUSES:
            raise OnlineStateError(f"invalid status for obligation {obligation_id}")
        if not isinstance(raw["reason_codes"], list) or not isinstance(raw["binding"], Mapping):
            raise OnlineStateError(f"invalid binding/reason_codes for obligation {obligation_id}")
        signature = raw["last_action_signature"]
        if signature is not None and not _is_sha256(signature):
            raise OnlineStateError(f"invalid last_action_signature for obligation {obligation_id}")

    failures = state["F"]
    _require_exact_keys(
        failures,
        required={"schema_version", "failed_actions", "no_good_constraints", "patch_signatures"},
        path="$.F",
    )
    if failures["schema_version"] != "sylph-tr.online-failures/1.0":
        raise OnlineStateError("unsupported F schema_version")
    for field in ("failed_actions", "no_good_constraints", "patch_signatures"):
        if not isinstance(failures[field], list):
            raise OnlineStateError(f"F.{field} must be an array")

    evidence = state["E"]
    _require_exact_keys(
        evidence,
        required={"schema_version", "bindings", "items", "evidence_root_sha256"},
        path="$.E",
    )
    if evidence["schema_version"] != ONLINE_EVIDENCE_SCHEMA_VERSION:
        raise OnlineStateError("unsupported E schema_version")
    if not isinstance(evidence["bindings"], Mapping) or not isinstance(evidence["items"], list):
        raise OnlineStateError("E.bindings must be an object and E.items an array")
    if evidence["evidence_root_sha256"] != evidence_root_sha256(evidence):
        raise OnlineStateIntegrityError("E evidence root hash mismatch")


def online_state_sha256(state: Mapping[str, Any]) -> str:
    validate_online_state(state)
    return canonical_sha256(dict(state))


def snapshot_envelope(state: Mapping[str, Any]) -> dict[str, Any]:
    state_copy = copy.deepcopy(dict(state))
    state_hash = online_state_sha256(state_copy)
    body = {
        "schema_version": ONLINE_SNAPSHOT_SCHEMA_VERSION,
        "state_sha256": state_hash,
        "state": state_copy,
    }
    return {**body, "envelope_sha256": canonical_sha256(body)}


def verify_snapshot_envelope(envelope: Mapping[str, Any]) -> dict[str, Any]:
    _require_exact_keys(
        envelope,
        required={"schema_version", "state_sha256", "state", "envelope_sha256"},
        path="$snapshot",
    )
    if envelope["schema_version"] != ONLINE_SNAPSHOT_SCHEMA_VERSION:
        raise OnlineStateIntegrityError("unsupported snapshot schema_version")
    body = {
        "schema_version": envelope["schema_version"],
        "state_sha256": envelope["state_sha256"],
        "state": envelope["state"],
    }
    if envelope["envelope_sha256"] != canonical_sha256(body):
        raise OnlineStateIntegrityError("snapshot envelope hash mismatch")
    if not isinstance(envelope["state"], Mapping):
        raise OnlineStateIntegrityError("snapshot state is not an object")
    actual_state_hash = online_state_sha256(envelope["state"])
    if envelope["state_sha256"] != actual_state_hash:
        raise OnlineStateIntegrityError("snapshot state hash mismatch")
    return copy.deepcopy(dict(envelope["state"]))


def _atomic_write_json(path: Path, value: Mapping[str, Any]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    payload = json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":")) + "\n"
    descriptor, temporary_name = tempfile.mkstemp(
        prefix=f".{path.name}.",
        suffix=".tmp",
        dir=str(path.parent),
        text=True,
    )
    temporary_path = Path(temporary_name)
    try:
        with os.fdopen(descriptor, "w", encoding="utf-8", newline="\n") as handle:
            handle.write(payload)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(temporary_path, path)
    finally:
        temporary_path.unlink(missing_ok=True)


def _read_json(path: Path) -> dict[str, Any]:
    try:
        value = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise OnlineStateIntegrityError(f"cannot read valid JSON from {path}: {exc}") from exc
    if not isinstance(value, dict):
        raise OnlineStateIntegrityError(f"expected JSON object in {path}")
    return value


def _transition_hash(entry: Mapping[str, Any]) -> str:
    body = {key: value for key, value in entry.items() if key != "transition_sha256"}
    return canonical_sha256(body)


def _manifest_hash(manifest: Mapping[str, Any]) -> str:
    body = {key: value for key, value in manifest.items() if key != "manifest_sha256"}
    return canonical_sha256(body)


@dataclass(frozen=True)
class OnlineStateStore:
    root: Path

    def __init__(self, root: str | Path) -> None:
        object.__setattr__(self, "root", Path(root).resolve())

    def _workflow_dir(self, workflow_id: str) -> Path:
        if not _WORKFLOW_ID.fullmatch(workflow_id):
            raise OnlineStateError("workflow_id has an unsafe or unsupported form")
        path = (self.root / workflow_id).resolve()
        if path.parent != self.root:
            raise OnlineStateError("workflow path escapes state store")
        return path

    def _manifest_path(self, workflow_id: str) -> Path:
        return self._workflow_dir(workflow_id) / "manifest.json"

    def _ledger_path(self, workflow_id: str) -> Path:
        return self._workflow_dir(workflow_id) / "ledger.jsonl"

    def _snapshot_path(self, workflow_id: str, state_hash: str) -> Path:
        if not _is_sha256(state_hash):
            raise OnlineStateError("invalid state hash")
        return self._workflow_dir(workflow_id) / "snapshots" / f"{state_hash}.json"

    def create(self, state: Mapping[str, Any]) -> str:
        state_copy = copy.deepcopy(dict(state))
        validate_online_state(state_copy)
        workflow_id = state_copy["workflow_id"]
        workflow_dir = self._workflow_dir(workflow_id)
        manifest_path = self._manifest_path(workflow_id)
        if manifest_path.exists():
            raise OnlineStateError(f"workflow already exists: {workflow_id}")
        workflow_dir.mkdir(parents=True, exist_ok=True)
        state_hash = self._persist_snapshot(workflow_id, state_copy)
        manifest = {
            "schema_version": ONLINE_MANIFEST_SCHEMA_VERSION,
            "workflow_id": workflow_id,
            "head_state_sha256": state_hash,
            "transition_count": 0,
            "ledger_head_sha256": None,
        }
        manifest["manifest_sha256"] = _manifest_hash(manifest)
        _atomic_write_json(manifest_path, manifest)
        return state_hash

    def _persist_snapshot(self, workflow_id: str, state: Mapping[str, Any]) -> str:
        envelope = snapshot_envelope(state)
        state_hash = str(envelope["state_sha256"])
        path = self._snapshot_path(workflow_id, state_hash)
        if path.exists():
            existing = _read_json(path)
            verify_snapshot_envelope(existing)
            if existing != envelope:
                raise OnlineStateIntegrityError("content-addressed snapshot collision")
            return state_hash
        _atomic_write_json(path, envelope)
        return state_hash

    def append(
        self,
        *,
        before_state: Mapping[str, Any],
        action: Mapping[str, Any],
        after_state: Mapping[str, Any],
    ) -> str:
        before_hash = online_state_sha256(before_state)
        after_copy = copy.deepcopy(dict(after_state))
        validate_online_state(after_copy)
        workflow_id = str(before_state["workflow_id"])
        if after_copy["workflow_id"] != workflow_id:
            raise OnlineStateError("cannot append a state for another workflow")
        if after_copy["parent_state_sha256"] != before_hash:
            raise OnlineStateError("after state is not bound to the current parent")
        if after_copy["revision"] != int(before_state["revision"]) + 1:
            raise OnlineStateError("after state revision is not monotonic")

        manifest = self._read_verified_manifest(workflow_id)
        if manifest["head_state_sha256"] != before_hash:
            raise OnlineStateIntegrityError("append base is not the persisted workflow head")
        recovered = self.load_snapshot(workflow_id, before_hash)
        if recovered != dict(before_state):
            raise OnlineStateIntegrityError("append base differs from its persisted snapshot")

        after_hash = self._persist_snapshot(workflow_id, after_copy)
        sequence = int(manifest["transition_count"]) + 1
        entry: dict[str, Any] = {
            "schema_version": ONLINE_LEDGER_SCHEMA_VERSION,
            "sequence": sequence,
            "workflow_id": workflow_id,
            "before_state_sha256": before_hash,
            "after_state_sha256": after_hash,
            "action": copy.deepcopy(dict(action)),
            "previous_transition_sha256": manifest["ledger_head_sha256"],
        }
        entry["transition_sha256"] = _transition_hash(entry)
        ledger_path = self._ledger_path(workflow_id)
        ledger_path.parent.mkdir(parents=True, exist_ok=True)
        line = json.dumps(entry, ensure_ascii=False, sort_keys=True, separators=(",", ":")) + "\n"
        with ledger_path.open("a", encoding="utf-8", newline="\n") as handle:
            handle.write(line)
            handle.flush()
            os.fsync(handle.fileno())

        updated_manifest = {
            "schema_version": ONLINE_MANIFEST_SCHEMA_VERSION,
            "workflow_id": workflow_id,
            "head_state_sha256": after_hash,
            "transition_count": sequence,
            "ledger_head_sha256": entry["transition_sha256"],
        }
        updated_manifest["manifest_sha256"] = _manifest_hash(updated_manifest)
        _atomic_write_json(self._manifest_path(workflow_id), updated_manifest)
        return after_hash

    def _read_verified_manifest(self, workflow_id: str) -> dict[str, Any]:
        manifest = _read_json(self._manifest_path(workflow_id))
        _require_exact_keys(
            manifest,
            required={
                "schema_version",
                "workflow_id",
                "head_state_sha256",
                "transition_count",
                "ledger_head_sha256",
                "manifest_sha256",
            },
            path="$manifest",
        )
        if manifest["schema_version"] != ONLINE_MANIFEST_SCHEMA_VERSION:
            raise OnlineStateIntegrityError("unsupported manifest schema_version")
        if manifest["workflow_id"] != workflow_id:
            raise OnlineStateIntegrityError("manifest workflow_id mismatch")
        if manifest["manifest_sha256"] != _manifest_hash(manifest):
            raise OnlineStateIntegrityError("manifest hash mismatch")
        if not _is_sha256(manifest["head_state_sha256"]):
            raise OnlineStateIntegrityError("invalid manifest head hash")
        if not isinstance(manifest["transition_count"], int) or manifest["transition_count"] < 0:
            raise OnlineStateIntegrityError("invalid manifest transition count")
        ledger_head = manifest["ledger_head_sha256"]
        if ledger_head is not None and not _is_sha256(ledger_head):
            raise OnlineStateIntegrityError("invalid manifest ledger head")
        return manifest

    def _read_ledger(self, workflow_id: str) -> list[dict[str, Any]]:
        ledger_path = self._ledger_path(workflow_id)
        if not ledger_path.exists():
            return []
        entries: list[dict[str, Any]] = []
        try:
            lines = ledger_path.read_text(encoding="utf-8").splitlines()
        except OSError as exc:
            raise OnlineStateIntegrityError(f"cannot read ledger: {exc}") from exc
        for index, line in enumerate(lines, start=1):
            if not line.strip():
                raise OnlineStateIntegrityError(f"blank ledger line at {index}")
            try:
                value = json.loads(line)
            except json.JSONDecodeError as exc:
                raise OnlineStateIntegrityError(f"invalid ledger JSON at line {index}") from exc
            if not isinstance(value, dict):
                raise OnlineStateIntegrityError(f"ledger line {index} is not an object")
            entries.append(value)
        return entries

    def verify(self, workflow_id: str) -> dict[str, Any]:
        manifest = self._read_verified_manifest(workflow_id)
        entries = self._read_ledger(workflow_id)
        if len(entries) != manifest["transition_count"]:
            raise OnlineStateIntegrityError("manifest/ledger transition count mismatch")
        previous: str | None = None
        expected_before: str | None = None
        for index, entry in enumerate(entries, start=1):
            _require_exact_keys(
                entry,
                required={
                    "schema_version",
                    "sequence",
                    "workflow_id",
                    "before_state_sha256",
                    "after_state_sha256",
                    "action",
                    "previous_transition_sha256",
                    "transition_sha256",
                },
                path=f"$ledger[{index}]",
            )
            if entry["schema_version"] != ONLINE_LEDGER_SCHEMA_VERSION:
                raise OnlineStateIntegrityError("unsupported ledger schema_version")
            if entry["sequence"] != index or entry["workflow_id"] != workflow_id:
                raise OnlineStateIntegrityError("ledger sequence/workflow mismatch")
            if entry["previous_transition_sha256"] != previous:
                raise OnlineStateIntegrityError("ledger hash chain mismatch")
            if entry["transition_sha256"] != _transition_hash(entry):
                raise OnlineStateIntegrityError("ledger transition hash mismatch")
            before = self.load_snapshot(workflow_id, entry["before_state_sha256"])
            after = self.load_snapshot(workflow_id, entry["after_state_sha256"])
            if online_state_sha256(before) != entry["before_state_sha256"]:
                raise OnlineStateIntegrityError("ledger before snapshot mismatch")
            if online_state_sha256(after) != entry["after_state_sha256"]:
                raise OnlineStateIntegrityError("ledger after snapshot mismatch")
            if after["parent_state_sha256"] != entry["before_state_sha256"]:
                raise OnlineStateIntegrityError("ledger state-parent binding mismatch")
            if after["revision"] != before["revision"] + 1:
                raise OnlineStateIntegrityError("ledger revision chain mismatch")
            if expected_before is not None and entry["before_state_sha256"] != expected_before:
                raise OnlineStateIntegrityError("ledger state chain is discontinuous")
            expected_before = entry["after_state_sha256"]
            previous = entry["transition_sha256"]
        if previous != manifest["ledger_head_sha256"]:
            raise OnlineStateIntegrityError("manifest ledger head mismatch")
        if entries and entries[-1]["after_state_sha256"] != manifest["head_state_sha256"]:
            raise OnlineStateIntegrityError("manifest state head mismatch")
        self.load_snapshot(workflow_id, manifest["head_state_sha256"])
        return {
            "workflow_id": workflow_id,
            "head_state_sha256": manifest["head_state_sha256"],
            "transition_count": manifest["transition_count"],
            "ledger_head_sha256": manifest["ledger_head_sha256"],
            "manifest_sha256": manifest["manifest_sha256"],
        }

    def load_snapshot(self, workflow_id: str, state_hash: str) -> dict[str, Any]:
        envelope = _read_json(self._snapshot_path(workflow_id, state_hash))
        state = verify_snapshot_envelope(envelope)
        if online_state_sha256(state) != state_hash:
            raise OnlineStateIntegrityError("snapshot filename/content hash mismatch")
        if state["workflow_id"] != workflow_id:
            raise OnlineStateIntegrityError("snapshot workflow_id mismatch")
        return state

    def recover(self, workflow_id: str) -> dict[str, Any]:
        verification = self.verify(workflow_id)
        return self.load_snapshot(workflow_id, verification["head_state_sha256"])

    def ledger(self, workflow_id: str) -> list[dict[str, Any]]:
        self.verify(workflow_id)
        return copy.deepcopy(self._read_ledger(workflow_id))


__all__ = [
    "OBLIGATION_STATUSES",
    "ONLINE_EVIDENCE_SCHEMA_VERSION",
    "ONLINE_LEDGER_SCHEMA_VERSION",
    "ONLINE_MANIFEST_SCHEMA_VERSION",
    "ONLINE_OBLIGATION_SCHEMA_VERSION",
    "ONLINE_SNAPSHOT_SCHEMA_VERSION",
    "ONLINE_STATE_SCHEMA_VERSION",
    "OnlineStateError",
    "OnlineStateIntegrityError",
    "OnlineStateStore",
    "build_online_evidence",
    "evidence_root_sha256",
    "make_obligation",
    "new_online_state",
    "online_state_sha256",
    "snapshot_envelope",
    "validate_online_state",
    "verify_snapshot_envelope",
]

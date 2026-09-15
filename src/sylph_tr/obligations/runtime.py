"""Fail-closed evidence runtime for obligation hypergraph certificates."""

from __future__ import annotations

import hashlib
import hmac
import json
import os
import re
import threading
import uuid
from dataclasses import dataclass, field
from datetime import datetime, timezone
from enum import Enum
from pathlib import Path
from typing import Any, Mapping

from .core import (
    HypergraphValidationError,
    ObligationHypergraph,
    build_tamarin_certificate_graph,
)


SHA256_RE = re.compile(r"^[0-9a-f]{64}$")
REQUEST_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.:-]{0,127}$")


def _utc_now() -> str:
    return datetime.now(timezone.utc).isoformat()


def _canonical_hash(value: Mapping[str, Any]) -> str:
    encoded = json.dumps(
        value,
        ensure_ascii=False,
        sort_keys=True,
        separators=(",", ":"),
    ).encode("utf-8")
    return hashlib.sha256(encoded).hexdigest()


def _require_sha256(value: Any, *, label: str) -> str:
    if not isinstance(value, str) or not SHA256_RE.fullmatch(value):
        raise ValueError(f"{label} must be a lowercase SHA-256 hex digest")
    return value


class AttemptNotFoundError(KeyError):
    pass


class CheckerAuthorizationError(PermissionError):
    pass


class EvidenceBindingError(ValueError):
    pass


class EvidenceConflictError(RuntimeError):
    def __init__(self, message: str, *, attempt: dict[str, Any]) -> None:
        super().__init__(message)
        self.attempt = attempt


class EvidenceVerdict(str, Enum):
    DISCHARGED = "discharged"
    FAILED = "failed"
    UNKNOWN = "unknown"
    CONFLICT = "conflict"


@dataclass(frozen=True, slots=True)
class ArtifactBindings:
    source_sha256: str
    ir_sha256: str
    model_sha256: str

    def __post_init__(self) -> None:
        for name in ("source_sha256", "ir_sha256", "model_sha256"):
            _require_sha256(getattr(self, name), label=name)

    def to_dict(self) -> dict[str, str]:
        return {
            "source_sha256": self.source_sha256,
            "ir_sha256": self.ir_sha256,
            "model_sha256": self.model_sha256,
        }

    @classmethod
    def from_mapping(cls, raw: Mapping[str, Any]) -> "ArtifactBindings":
        if not isinstance(raw, Mapping):
            raise ValueError("artifacts must be a JSON object")
        return cls(
            source_sha256=raw.get("source_sha256"),
            ir_sha256=raw.get("ir_sha256"),
            model_sha256=raw.get("model_sha256"),
        )


@dataclass(frozen=True, slots=True)
class CandidateRecord:
    candidate_id: str
    obligation_id: str
    submitted_at: str
    content_sha256: str
    summary: str

    def __post_init__(self) -> None:
        if not re.fullmatch(r"[0-9a-f]{24}", self.candidate_id):
            raise ValueError("candidate_id must be 24 lowercase hexadecimal characters")
        _require_sha256(self.content_sha256, label="candidate content_sha256")
        if not isinstance(self.obligation_id, str):
            raise ValueError("candidate obligation_id must be a string")
        if not isinstance(self.submitted_at, str) or not self.submitted_at:
            raise ValueError("candidate submitted_at must be a non-empty string")
        if not isinstance(self.summary, str) or len(self.summary) > 2_000:
            raise ValueError("candidate summary must be a string up to 2000 characters")

    def to_dict(self) -> dict[str, Any]:
        return {
            "event": "candidate",
            "candidate_id": self.candidate_id,
            "obligation_id": self.obligation_id,
            "submitted_at": self.submitted_at,
            "content_sha256": self.content_sha256,
            "summary": self.summary,
        }

    @classmethod
    def from_dict(cls, raw: Mapping[str, Any]) -> "CandidateRecord":
        return cls(
            candidate_id=raw["candidate_id"],
            obligation_id=raw["obligation_id"],
            submitted_at=raw["submitted_at"],
            content_sha256=raw["content_sha256"],
            summary=raw.get("summary", ""),
        )


@dataclass(frozen=True, slots=True)
class EvidenceRecord:
    evidence_id: str
    request_id: str
    obligation_id: str
    verdict: EvidenceVerdict
    graph_hash: str
    artifacts: ArtifactBindings
    checker: str
    checker_version: str
    command: str
    evidence_sha256: tuple[str, ...]
    assumptions: tuple[str, ...]
    recorded_at: str
    record_hash: str
    conflict_with: str | None = None

    def __post_init__(self) -> None:
        if not re.fullmatch(r"[0-9a-f]{24}", self.evidence_id):
            raise ValueError("evidence_id must be 24 lowercase hexadecimal characters")
        if not REQUEST_ID_RE.fullmatch(self.request_id):
            raise ValueError("evidence request_id is invalid")
        if not isinstance(self.obligation_id, str):
            raise ValueError("evidence obligation_id must be a string")
        _require_sha256(self.graph_hash, label="evidence graph_hash")
        if not self.checker or not self.checker_version or not self.command:
            raise ValueError("evidence checker, checker_version, and command are required")
        if not self.evidence_sha256:
            raise ValueError("evidence_sha256 must not be empty")
        for digest in self.evidence_sha256:
            _require_sha256(digest, label="evidence_sha256 item")
        if any(not isinstance(item, str) for item in self.assumptions):
            raise ValueError("evidence assumptions must be strings")
        if not isinstance(self.recorded_at, str) or not self.recorded_at:
            raise ValueError("evidence recorded_at must be a non-empty string")
        if self.record_hash:
            _require_sha256(self.record_hash, label="evidence record_hash")
        if self.conflict_with is not None and not re.fullmatch(
            r"[0-9a-f]{24}", self.conflict_with
        ):
            raise ValueError("conflict_with must be a 24-character evidence id")

    def fingerprint_payload(self) -> dict[str, Any]:
        return {
            "request_id": self.request_id,
            "obligation_id": self.obligation_id,
            "verdict": self.verdict.value,
            "graph_hash": self.graph_hash,
            "artifacts": self.artifacts.to_dict(),
            "checker": self.checker,
            "checker_version": self.checker_version,
            "command": self.command,
            "evidence_sha256": list(self.evidence_sha256),
            "assumptions": list(self.assumptions),
            "conflict_with": self.conflict_with,
        }

    @property
    def request_fingerprint(self) -> str:
        """Hash stable across retries of the same logical checker submission."""

        return _canonical_hash(self.fingerprint_payload())

    def record_payload(self) -> dict[str, Any]:
        """All persisted record fields covered by the integrity hash."""

        return {
            "evidence_id": self.evidence_id,
            **self.fingerprint_payload(),
            "recorded_at": self.recorded_at,
        }

    def to_dict(self) -> dict[str, Any]:
        return {
            "event": "evidence",
            "evidence_id": self.evidence_id,
            **self.fingerprint_payload(),
            "recorded_at": self.recorded_at,
            "record_hash": self.record_hash,
        }

    @classmethod
    def from_dict(cls, raw: Mapping[str, Any]) -> "EvidenceRecord":
        record = cls(
            evidence_id=raw["evidence_id"],
            request_id=raw["request_id"],
            obligation_id=raw["obligation_id"],
            verdict=EvidenceVerdict(raw["verdict"]),
            graph_hash=raw["graph_hash"],
            artifacts=ArtifactBindings.from_mapping(raw["artifacts"]),
            checker=raw["checker"],
            checker_version=raw["checker_version"],
            command=raw["command"],
            evidence_sha256=tuple(raw["evidence_sha256"]),
            assumptions=tuple(raw.get("assumptions", [])),
            recorded_at=raw["recorded_at"],
            record_hash=raw["record_hash"],
            conflict_with=raw.get("conflict_with"),
        )
        if _canonical_hash(record.record_payload()) != record.record_hash:
            raise ValueError(f"evidence record hash mismatch: {record.evidence_id}")
        return record


@dataclass(slots=True)
class CertificationAttempt:
    attempt_id: str
    graph: ObligationHypergraph
    root_obligation: str
    artifacts: ArtifactBindings
    goal: str
    created_at: str
    candidates: list[CandidateRecord] = field(default_factory=list)
    evidence: list[EvidenceRecord] = field(default_factory=list)

    def _leaf_status(self, obligation_id: str) -> str:
        records = [
            record for record in self.evidence if record.obligation_id == obligation_id
        ]
        verdicts = {record.verdict for record in records}
        if EvidenceVerdict.CONFLICT in verdicts or (
            EvidenceVerdict.DISCHARGED in verdicts
            and EvidenceVerdict.FAILED in verdicts
        ):
            return EvidenceVerdict.CONFLICT.value
        if EvidenceVerdict.FAILED in verdicts:
            return EvidenceVerdict.FAILED.value
        if EvidenceVerdict.DISCHARGED in verdicts:
            return EvidenceVerdict.DISCHARGED.value
        if EvidenceVerdict.UNKNOWN in verdicts:
            return EvidenceVerdict.UNKNOWN.value
        if any(
            candidate.obligation_id == obligation_id for candidate in self.candidates
        ):
            return "candidate"
        return "required"

    def public_dict(self) -> dict[str, Any]:
        closure = self.graph.reverse_closure([self.root_obligation])
        required = set(closure.required)
        statuses: dict[str, str] = {}
        direct_discharged: set[str] = set()
        for obligation_id in sorted(required):
            if self.graph.is_leaf(obligation_id):
                status = self._leaf_status(obligation_id)
                statuses[obligation_id] = status
                if status == EvidenceVerdict.DISCHARGED.value:
                    direct_discharged.add(obligation_id)

        certification = self.graph.forward_certify(
            root=self.root_obligation,
            directly_discharged=direct_discharged,
        )
        certified = set(certification.certified)
        precedence = ("conflict", "failed", "unknown", "candidate", "required")
        for _ in range(len(required)):
            changed = False
            for obligation_id in sorted(required):
                dependencies = self.graph.dependencies(obligation_id)
                if not dependencies:
                    continue
                if obligation_id in certified:
                    status = "discharged"
                else:
                    dependency_statuses = [
                        statuses.get(item, "required") for item in dependencies
                    ]
                    status = next(
                        (
                            candidate
                            for candidate in precedence
                            if candidate in dependency_statuses
                        ),
                        "required",
                    )
                if statuses.get(obligation_id) != status:
                    statuses[obligation_id] = status
                    changed = True
            if not changed:
                break

        node_index = self.graph.node_index
        obligations = [
            {
                **node_index[item].to_dict(),
                "status": statuses[item],
                "composite": not self.graph.is_leaf(item),
                "dependencies": sorted(self.graph.dependencies(item)),
                "candidate_count": sum(
                    candidate.obligation_id == item for candidate in self.candidates
                ),
                "evidence_count": sum(
                    record.obligation_id == item for record in self.evidence
                ),
            }
            for item in closure.required
        ]
        missing = [
            item
            for item in closure.required
            if self.graph.is_leaf(item) and statuses[item] != "discharged"
        ]
        return {
            "schema_version": "1.0",
            "attempt_id": self.attempt_id,
            "created_at": self.created_at,
            "goal": self.goal,
            "root_obligation": self.root_obligation,
            "graph_hash": self.graph.graph_hash,
            "artifacts": self.artifacts.to_dict(),
            "closure": closure.to_dict(),
            "obligations": obligations,
            "certification": certification.to_dict(),
            "missing_leaf_obligations": missing,
            "accepted": certification.accepted and not missing,
            "candidate_count": len(self.candidates),
            "evidence_count": len(self.evidence),
            "invariants": {
                "fixed_graph_and_artifacts": True,
                "llm_candidate_only": True,
                "fail_closed_unknown": True,
                "append_only_evidence": True,
                "acceptance_recomputed": True,
            },
        }


class ObligationService:
    """Thread-safe, persistent service around the deterministic graph kernel."""

    def __init__(
        self,
        storage_root: str | Path,
        *,
        checker_token: str | None = None,
        graph: ObligationHypergraph | None = None,
    ) -> None:
        self.storage_root = Path(storage_root).resolve()
        self.storage_root.mkdir(parents=True, exist_ok=True)
        self.checker_token = checker_token
        self.graph = graph or build_tamarin_certificate_graph()
        self._attempts: dict[str, CertificationAttempt] = {}
        self._lock = threading.RLock()
        self.load_errors: list[str] = []
        self._load_existing()

    def graph_payload(self) -> dict[str, Any]:
        closure = self.graph.reverse_closure(["C_sys"])
        return {
            "schema_version": "1.0",
            "graph_hash": self.graph.graph_hash,
            "graph": self.graph.to_dict(),
            "root_obligation": "C_sys",
            "root_closure": closure.to_dict(),
            "root_leaf_obligations": list(self.graph.leaves_for(["C_sys"])),
            "dependency_cycles": [
                list(component) for component in self.graph.dependency_cycles()
            ],
            "load_errors": list(self.load_errors),
        }

    def _attempt_dir(self, attempt_id: str) -> Path:
        if not re.fullmatch(r"[0-9a-f]{24}", attempt_id):
            raise AttemptNotFoundError(attempt_id)
        path = (self.storage_root / attempt_id).resolve()
        if path.parent != self.storage_root:
            raise AttemptNotFoundError(attempt_id)
        return path

    def _metadata_payload(self, attempt: CertificationAttempt) -> dict[str, Any]:
        return {
            "schema_version": "1.0",
            "attempt_id": attempt.attempt_id,
            "created_at": attempt.created_at,
            "goal": attempt.goal,
            "root_obligation": attempt.root_obligation,
            "graph_hash": attempt.graph.graph_hash,
            "artifacts": attempt.artifacts.to_dict(),
        }

    def _write_metadata(self, attempt: CertificationAttempt) -> None:
        directory = self._attempt_dir(attempt.attempt_id)
        directory.mkdir(parents=True, exist_ok=False)
        payload = json.dumps(
            self._metadata_payload(attempt), ensure_ascii=False, indent=2
        )
        (directory / "attempt.json").write_text(payload, encoding="utf-8")
        (directory / "events.jsonl").touch()

    def _append_event(self, attempt_id: str, payload: Mapping[str, Any]) -> None:
        path = self._attempt_dir(attempt_id) / "events.jsonl"
        encoded = json.dumps(payload, ensure_ascii=False, sort_keys=True)
        with path.open("a", encoding="utf-8", newline="\n") as handle:
            handle.write(encoded + "\n")
            handle.flush()
            os.fsync(handle.fileno())

    def _load_existing(self) -> None:
        for directory in sorted(self.storage_root.iterdir()):
            if not directory.is_dir() or not re.fullmatch(r"[0-9a-f]{24}", directory.name):
                continue
            try:
                metadata = json.loads(
                    (directory / "attempt.json").read_text(encoding="utf-8")
                )
                if metadata.get("graph_hash") != self.graph.graph_hash:
                    raise ValueError("stored graph hash differs from active graph")
                attempt = CertificationAttempt(
                    attempt_id=metadata["attempt_id"],
                    graph=self.graph,
                    root_obligation=metadata["root_obligation"],
                    artifacts=ArtifactBindings.from_mapping(metadata["artifacts"]),
                    goal=metadata.get("goal", ""),
                    created_at=metadata["created_at"],
                )
                if attempt.attempt_id != directory.name:
                    raise ValueError("stored attempt id differs from its directory")
                self.graph.node(attempt.root_obligation)
                required = set(
                    self.graph.reverse_closure([attempt.root_obligation]).required
                )
                events_path = directory / "events.jsonl"
                if events_path.is_file():
                    for line_number, line in enumerate(
                        events_path.read_text(encoding="utf-8").splitlines(), 1
                    ):
                        if not line.strip():
                            continue
                        event = json.loads(line)
                        if event.get("event") == "candidate":
                            candidate = CandidateRecord.from_dict(event)
                            if (
                                candidate.obligation_id not in required
                                or not self.graph.is_leaf(candidate.obligation_id)
                            ):
                                raise ValueError(
                                    f"candidate binding mismatch at line {line_number}"
                                )
                            attempt.candidates.append(candidate)
                        elif event.get("event") == "evidence":
                            evidence = EvidenceRecord.from_dict(event)
                            if evidence.graph_hash != self.graph.graph_hash:
                                raise ValueError(
                                    f"evidence graph binding mismatch at line {line_number}"
                                )
                            if evidence.artifacts != attempt.artifacts:
                                raise ValueError(
                                    f"evidence artifact binding mismatch at line {line_number}"
                                )
                            if (
                                evidence.obligation_id not in required
                                or not self.graph.is_leaf(evidence.obligation_id)
                            ):
                                raise ValueError(
                                    f"evidence obligation binding mismatch at line {line_number}"
                                )
                            attempt.evidence.append(evidence)
                        else:
                            raise ValueError(f"unknown event at line {line_number}")
                self._attempts[attempt.attempt_id] = attempt
            except (
                OSError,
                TypeError,
                ValueError,
                KeyError,
                json.JSONDecodeError,
            ) as exc:
                self.load_errors.append(f"{directory.name}: {exc}")

    def create_attempt(self, payload: Mapping[str, Any]) -> dict[str, Any]:
        artifacts = ArtifactBindings.from_mapping(payload.get("artifacts", {}))
        root = payload.get("root_obligation", "C_sys")
        if not isinstance(root, str):
            raise ValueError("root_obligation must be a string")
        self.graph.node(root)
        goal = payload.get("goal", "")
        if not isinstance(goal, str) or len(goal) > 4_000:
            raise ValueError("goal must be a string no longer than 4000 characters")
        attempt = CertificationAttempt(
            attempt_id=uuid.uuid4().hex[:24],
            graph=self.graph,
            root_obligation=root,
            artifacts=artifacts,
            goal=goal,
            created_at=_utc_now(),
        )
        with self._lock:
            self._write_metadata(attempt)
            self._attempts[attempt.attempt_id] = attempt
            return attempt.public_dict()

    def get_attempt(self, attempt_id: str) -> dict[str, Any] | None:
        with self._lock:
            attempt = self._attempts.get(attempt_id)
            return None if attempt is None else attempt.public_dict()

    def _require_attempt(self, attempt_id: str) -> CertificationAttempt:
        attempt = self._attempts.get(attempt_id)
        if attempt is None:
            raise AttemptNotFoundError(attempt_id)
        return attempt

    def submit_candidate(
        self,
        attempt_id: str,
        payload: Mapping[str, Any],
    ) -> dict[str, Any]:
        obligation_id = payload.get("obligation_id")
        content = payload.get("content")
        summary = payload.get("summary", "")
        if not isinstance(obligation_id, str):
            raise ValueError("obligation_id must be a string")
        if not isinstance(content, str) or not content or len(content) > 200_000:
            raise ValueError("content must be a non-empty string up to 200000 characters")
        if not isinstance(summary, str) or len(summary) > 2_000:
            raise ValueError("summary must be a string up to 2000 characters")
        with self._lock:
            attempt = self._require_attempt(attempt_id)
            attempt.graph.node(obligation_id)
            if obligation_id not in set(
                attempt.graph.reverse_closure([attempt.root_obligation]).required
            ):
                raise ValueError("candidate obligation is outside the attempt closure")
            if not attempt.graph.is_leaf(obligation_id):
                raise ValueError("composite obligations cannot receive candidates")
            record = CandidateRecord(
                candidate_id=uuid.uuid4().hex[:24],
                obligation_id=obligation_id,
                submitted_at=_utc_now(),
                content_sha256=hashlib.sha256(content.encode("utf-8")).hexdigest(),
                summary=summary,
            )
            self._append_event(attempt_id, record.to_dict())
            attempt.candidates.append(record)
            return attempt.public_dict()

    def _authorize(self, supplied_token: str | None) -> None:
        if not self.checker_token:
            raise CheckerAuthorizationError(
                "trusted checker evidence endpoint is disabled; configure "
                "SYLPH_TR_CHECKER_TOKEN"
            )
        if not isinstance(supplied_token, str) or not hmac.compare_digest(
            supplied_token, self.checker_token
        ):
            raise CheckerAuthorizationError("invalid trusted checker token")

    def record_evidence(
        self,
        attempt_id: str,
        payload: Mapping[str, Any],
        *,
        checker_token: str | None,
    ) -> tuple[dict[str, Any], bool]:
        self._authorize(checker_token)
        request_id = payload.get("request_id")
        obligation_id = payload.get("obligation_id")
        if not isinstance(request_id, str) or not REQUEST_ID_RE.fullmatch(request_id):
            raise ValueError("request_id is invalid")
        if not isinstance(obligation_id, str):
            raise ValueError("obligation_id must be a string")
        try:
            verdict = EvidenceVerdict(payload.get("verdict"))
        except ValueError as exc:
            raise ValueError("verdict must be discharged, failed, or unknown") from exc
        if verdict is EvidenceVerdict.CONFLICT:
            raise ValueError("conflict is reserved for runtime-detected inconsistencies")
        graph_hash = _require_sha256(payload.get("graph_hash"), label="graph_hash")
        artifacts = ArtifactBindings.from_mapping(payload.get("artifacts", {}))
        checker = payload.get("checker")
        checker_version = payload.get("checker_version")
        command = payload.get("command")
        if not isinstance(checker, str) or not checker or len(checker) > 200:
            raise ValueError("checker must be a non-empty string up to 200 characters")
        if (
            not isinstance(checker_version, str)
            or not checker_version
            or len(checker_version) > 200
        ):
            raise ValueError(
                "checker_version must be a non-empty string up to 200 characters"
            )
        if not isinstance(command, str) or not command or len(command) > 4_000:
            raise ValueError("command must be a non-empty string up to 4000 characters")
        evidence_sha256 = payload.get("evidence_sha256")
        if (
            not isinstance(evidence_sha256, list)
            or not evidence_sha256
            or len(evidence_sha256) > 64
        ):
            raise ValueError("evidence_sha256 must be a non-empty list up to 64 items")
        normalized_hashes = tuple(
            sorted(
                dict.fromkeys(
                    _require_sha256(item, label="evidence_sha256 item")
                    for item in evidence_sha256
                )
            )
        )
        assumptions = payload.get("assumptions", [])
        if (
            not isinstance(assumptions, list)
            or len(assumptions) > 64
            or any(not isinstance(item, str) or len(item) > 1_000 for item in assumptions)
        ):
            raise ValueError("assumptions must be a string list with bounded items")
        normalized_assumptions = tuple(assumptions)

        with self._lock:
            attempt = self._require_attempt(attempt_id)
            attempt.graph.node(obligation_id)
            if obligation_id not in set(
                attempt.graph.reverse_closure([attempt.root_obligation]).required
            ):
                raise EvidenceBindingError(
                    "evidence obligation is outside the attempt closure"
                )
            if not attempt.graph.is_leaf(obligation_id):
                raise EvidenceBindingError(
                    "composite obligations are derived and cannot be directly discharged"
                )
            if graph_hash != attempt.graph.graph_hash:
                raise EvidenceBindingError("graph hash does not match the attempt")
            if artifacts != attempt.artifacts:
                raise EvidenceBindingError("artifact hashes do not match the attempt")

            template = EvidenceRecord(
                evidence_id=uuid.uuid4().hex[:24],
                request_id=request_id,
                obligation_id=obligation_id,
                verdict=verdict,
                graph_hash=graph_hash,
                artifacts=artifacts,
                checker=checker,
                checker_version=checker_version,
                command=command,
                evidence_sha256=normalized_hashes,
                assumptions=normalized_assumptions,
                recorded_at=_utc_now(),
                record_hash="",
            )
            fingerprint = template.request_fingerprint
            existing = next(
                (
                    record
                    for record in attempt.evidence
                    if record.request_id == request_id
                    and record.verdict is not EvidenceVerdict.CONFLICT
                ),
                None,
            )
            if existing is not None:
                if existing.request_fingerprint == fingerprint:
                    return attempt.public_dict(), True
                conflict_template = EvidenceRecord(
                    evidence_id=uuid.uuid4().hex[:24],
                    request_id=request_id,
                    obligation_id=obligation_id,
                    verdict=EvidenceVerdict.CONFLICT,
                    graph_hash=graph_hash,
                    artifacts=artifacts,
                    checker="sylph-tr-runtime",
                    checker_version="1.0",
                    command="idempotency-conflict",
                    evidence_sha256=(existing.record_hash, fingerprint),
                    assumptions=(),
                    recorded_at=_utc_now(),
                    record_hash="",
                    conflict_with=existing.evidence_id,
                )
                conflict = EvidenceRecord(
                    evidence_id=conflict_template.evidence_id,
                    request_id=conflict_template.request_id,
                    obligation_id=conflict_template.obligation_id,
                    verdict=conflict_template.verdict,
                    graph_hash=conflict_template.graph_hash,
                    artifacts=conflict_template.artifacts,
                    checker=conflict_template.checker,
                    checker_version=conflict_template.checker_version,
                    command=conflict_template.command,
                    evidence_sha256=conflict_template.evidence_sha256,
                    assumptions=conflict_template.assumptions,
                    recorded_at=conflict_template.recorded_at,
                    record_hash=_canonical_hash(conflict_template.record_payload()),
                    conflict_with=conflict_template.conflict_with,
                )
                self._append_event(attempt_id, conflict.to_dict())
                attempt.evidence.append(conflict)
                raise EvidenceConflictError(
                    "the same request_id was reused with different evidence",
                    attempt=attempt.public_dict(),
                )

            record = EvidenceRecord(
                evidence_id=template.evidence_id,
                request_id=template.request_id,
                obligation_id=template.obligation_id,
                verdict=template.verdict,
                graph_hash=template.graph_hash,
                artifacts=template.artifacts,
                checker=template.checker,
                checker_version=template.checker_version,
                command=template.command,
                evidence_sha256=template.evidence_sha256,
                assumptions=template.assumptions,
                recorded_at=template.recorded_at,
                record_hash=_canonical_hash(template.record_payload()),
            )
            self._append_event(attempt_id, record.to_dict())
            attempt.evidence.append(record)
            return attempt.public_dict(), False

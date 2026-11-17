"""Load a host-pinned, source-reviewed public RAG snapshot.

The digest and review records bind a release's contents; they do not prove a
reviewer's identity or the semantic truth of a card. The expected digest must
come from the host's release registry, not a retrieval request or model text.
"""
from __future__ import annotations

from dataclasses import dataclass
import json
from pathlib import Path
import re
from typing import Any, Mapping, Sequence

from sylph_tr.generation.search.signature_operator_search import (
    SIGNATURE_TYPED_CONTRACT_VERSION, signature_atomic_operator_catalog,
)
from sylph_tr.hashing import canonical_sha256
from sylph_tr.rag.benchmark_rag_isolation import (
    resolve_benchmark_rag_policy, resolve_public_rag_policy,
)
from sylph_tr.rag.public_knowledge import knowledge_eligibility
from sylph_tr.rag.knowledge_claim_review import validate_claim_review


RELEASE_SCHEMA = "sylph-tr.reviewed-public-release/1.0"
RELEASE_SCHEMA_V2 = "sylph-tr.reviewed-public-release/2.0"
_HASH = re.compile(r"[0-9a-f]{64}\Z")
_RELEASE_FIELDS = {"schema_version", "release_id", "status", "documents", "reviews",
                   "manifest", "release_sha256"}
_RELEASE_V2_FIELDS = _RELEASE_FIELDS | {"claim_reviews"}
_REVIEW_FIELDS = {"document_id", "content_sha256", "source_ids", "author_id",
                  "reviewer_id", "source_fidelity", "modeling_applicability", "review_notes"}


@dataclass(frozen=True)
class ReviewedPublicRelease:
    """Immutable value returned after host-pinned release validation.

    This is not a cryptographic capability against malicious in-process code.
    HTTP handlers must not deserialize client material into this type.
    """

    release_sha256: str
    _snapshot_json: str

    @property
    def schema_version(self) -> str:
        return json.loads(self._snapshot_json)["schema_version"]

    @property
    def documents(self) -> list[dict[str, Any]]:
        return json.loads(self._snapshot_json)["documents"]

    @property
    def manifest(self) -> dict[str, Any]:
        return json.loads(self._snapshot_json)["manifest"]

    @property
    def review_count(self) -> int:
        return len(json.loads(self._snapshot_json)["reviews"])


def _strings(value: Any, label: str) -> list[str]:
    if (not isinstance(value, list) or not value
            or any(not isinstance(item, str) or not item.strip() for item in value)
            or len(set(value)) != len(value)):
        raise ValueError(f"release.{label}: nonempty distinct strings required")
    return value


def validate_reviewed_public_release(value: Mapping[str, Any], *,
                                     expected_release_sha256: str,
                                     revoked_release_sha256: Sequence[str] = ()) -> ReviewedPublicRelease:
    """Validate the entire immutable snapshot against an out-of-band host pin."""
    if not isinstance(expected_release_sha256, str) or not _HASH.fullmatch(expected_release_sha256):
        raise ValueError("release.pinned_digest: host SHA-256 required")
    if (not isinstance(revoked_release_sha256, (list, tuple, set))
            or any(not isinstance(item, str) or not _HASH.fullmatch(item)
                   for item in revoked_release_sha256)):
        raise ValueError("release.revocations: invalid host revocation list")
    if (not isinstance(value, Mapping)
            or ((value.get("schema_version") != RELEASE_SCHEMA
                 or set(value) != _RELEASE_FIELDS)
                and (value.get("schema_version") != RELEASE_SCHEMA_V2
                     or set(value) != _RELEASE_V2_FIELDS))):
        raise ValueError("release.schema: exact reviewed public release required")
    if not isinstance(value["release_id"], str) or not value["release_id"].strip():
        raise ValueError("release.id: nonempty release identity required")
    if value["status"] != "active":
        raise ValueError("release.status: only active releases are loadable")
    release_sha256 = canonical_sha256({key: item for key, item in value.items()
                                      if key != "release_sha256"})
    if (value["release_sha256"] != release_sha256
            or expected_release_sha256 != release_sha256
            or release_sha256 in revoked_release_sha256):
        raise ValueError("release.pinned_digest: content differs from host pin or is revoked")

    documents, reviews, manifest = value["documents"], value["reviews"], value["manifest"]
    if not isinstance(documents, list) or not documents or not isinstance(reviews, list):
        raise ValueError("release.documents: nonempty public corpus and review records required")
    if not isinstance(manifest, dict) or not isinstance(manifest.get("tasks"), dict) or not manifest["tasks"]:
        raise ValueError("release.manifest: host policy tasks required")
    for task_id, task in manifest["tasks"].items():
        if not isinstance(task_id, str) or not task_id.strip() or not isinstance(task, dict):
            raise ValueError("release.manifest: invalid host task")
        if task.get("usage") == "ordinary":
            if task_id != "ordinary":
                raise ValueError("release.manifest: ordinary policy must use ordinary task ID")
            resolve_public_rag_policy(host_manifest=manifest)
        else:
            resolve_benchmark_rag_policy(task_id, host_manifest=manifest)
    registry_rows = manifest.get("documents")
    if not isinstance(registry_rows, list):
        raise ValueError("release.manifest: document registry required")
    registry = {row["document_id"]: row for row in registry_rows}
    if len(registry) != len(registry_rows):
        raise ValueError("release.manifest: duplicate document registry entry")

    operator_ids = {row["operator_id"] for row in
        signature_atomic_operator_catalog(version=SIGNATURE_TYPED_CONTRACT_VERSION)["operators"]}
    rows: dict[str, dict[str, Any]] = {}
    for row in documents:
        if not isinstance(row, dict):
            raise ValueError("release.documents: invalid public card")
        identifier = row.get("document_id")
        if not isinstance(identifier, str) or not identifier or identifier in rows:
            raise ValueError("release.documents: duplicate or missing document ID")
        sources = _strings(row.get("source_ids"), "document_sources")
        if any(not source.startswith("https://") for source in sources):
            raise ValueError("release.documents: public HTTPS source URLs required")
        if (row.get("forbidden_oracle_material_present") is not False
                or row.get("proof_authority") != "none"):
            raise ValueError("release.documents: oracle or proof authority is not public advice")
        knowledge = row.get("knowledge")
        provenance = knowledge.get("provenance") if isinstance(knowledge, dict) else None
        if (not isinstance(provenance, dict)
                or provenance.get("interpretation_status") != "independently_reviewed"
                or not isinstance(provenance.get("source_url"), str)
                or not any(source.startswith(provenance["source_url"]) for source in sources)):
            raise ValueError("release.documents: reviewed source provenance required")
        knowledge_eligibility(row, None, phase="initial", operator_ids=operator_ids)
        record = registry.get(identifier)
        if (not isinstance(record, dict) or record.get("content_sha256") != canonical_sha256(row)
                or record.get("source_ids") != sources
                or row.get("family_id") not in record.get("family_ids", [])):
            raise ValueError("release.manifest: document provenance differs from public card")
        rows[identifier] = row
    if set(rows) != set(registry):
        raise ValueError("release.manifest: unregistered or omitted public document")

    reviewed: set[str] = set()
    for review in reviews:
        if not isinstance(review, dict) or set(review) != _REVIEW_FIELDS:
            raise ValueError("release.reviews: exact review record required")
        identifier = review["document_id"]
        if identifier not in rows or identifier in reviewed:
            raise ValueError("release.reviews: unknown or duplicate document review")
        row = rows[identifier]
        if (review["content_sha256"] != canonical_sha256(row)
                or review["source_ids"] != row["source_ids"]
                or any(not isinstance(review[key], str) or not review[key].strip()
                       for key in ("author_id", "reviewer_id", "review_notes"))
                or review["author_id"] == review["reviewer_id"]
                or review["source_fidelity"] != "accepted"
                or review["modeling_applicability"] != "accepted"):
            raise ValueError("release.reviews: stale, pending or non-independent review")
        reviewed.add(identifier)
    if reviewed != set(rows):
        raise ValueError("release.reviews: every public card needs its own current review")

    if value["schema_version"] == RELEASE_SCHEMA_V2:
        claim_reviews = value["claim_reviews"]
        if not isinstance(claim_reviews, list) or len(claim_reviews) != len(rows):
            raise ValueError("release.claim_reviews: every card needs one current claim review")
        reviewers = {review["document_id"]: review["reviewer_id"] for review in reviews}
        checked: set[str] = set()
        for claim_review in claim_reviews:
            if not isinstance(claim_review, dict):
                raise ValueError("release.claim_reviews: invalid claim review")
            identifier = claim_review.get("document_id")
            if identifier not in rows or identifier in checked:
                raise ValueError("release.claim_reviews: unknown or duplicate card")
            validate_claim_review(rows[identifier], claim_review,
                                  expected_reviewer_id=reviewers[identifier])
            checked.add(identifier)

    frozen = json.dumps(dict(value), ensure_ascii=False, sort_keys=True, separators=(",", ":"), allow_nan=False)
    return ReviewedPublicRelease(release_sha256, frozen)


def load_reviewed_public_release(path: str | Path, *, expected_release_sha256: str,
                                 revoked_release_sha256: Sequence[str] = ()) -> ReviewedPublicRelease:
    """Read a candidate file only after the host supplies its pinned digest."""
    value = json.loads(Path(path).read_text(encoding="utf8"))
    return validate_reviewed_public_release(value,
        expected_release_sha256=expected_release_sha256,
        revoked_release_sha256=revoked_release_sha256)

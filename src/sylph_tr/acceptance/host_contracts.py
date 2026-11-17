"""Host-owned contracts and execution receipts, never imported from HTTP results.

The local account, configured registry and this key directory are in the TCB.
HMAC authenticates a host record; it is not expert review or a proof checker.
"""
from __future__ import annotations

from copy import deepcopy
import hashlib
import hmac
import json
import os
from pathlib import Path
import re
import secrets
from typing import Any, Mapping

from sylph_tr.hashing import canonical_sha256

REGISTRY_SCHEMA = "sylph-tr.host-task-registry/1.0"
CONTRACT_SCHEMA = "sylph-tr.frozen-task-contract/1.0"
POLICY_VERSION = "sylph-tr.strict-verdict/1.0"
RESULT_SCHEMA = "sylph-tr.semantic-action-pipeline-result/1.0"
_RESERVED_TASK_KEYS = {"workflow_id", "task_id", "schema_version", "acceptance_policy_version", "required_lemmas",
                       "registry_sha256", "property_ast_sha256", "parent_workflow_id", "parent_contract_sha256",
                       "benchmark_rag_manifest"}


def _clarification_stage(stage):
    return stage in {'draft', 'draft-prepared', 'resolution', 'object-registry', 'manual-revision-1',
                     'language-revision-1',
                     'registry-manual-revision-1', 'registry-lineage',
                     'source-revision-1', 'source-lineage', 'source-version', 'source-manifest-2',
                     'screen-recovery-1', 'extraction-raw', 'format-probe', 'shape-probe',
                     'shape-adoption', 'async-submission', 'async-started', 'async-result',
                     'source-screen-request', 'source-screen-result',
                     'registry-proposal-request', 'registry-proposal-result',
                     'extraction-request', 'extraction-result',
                     'language-relations-source', 'rag-evaluation-arm', 'rag-evaluation-slot',
                     'rag-evaluation-slot-claim', 'rag-evaluation-layer1-slot'} or bool(
        re.fullmatch(r'source-review-[1-9][0-9]{0,2}|working-review-[1-9][0-9]{0,2}|source-repair-[12]|repair-budget-[12]|'
                     r'language-alignment-[0-2]|'
                     r'language-review-[1-9][0-9]{0,2}|'
                     r'language-review-[0-9a-f]{24}-[1-9][0-9]{0,2}|'
                     r'language-(?:handoff|task-review)-[0-9a-f]{24}|'
                     r'object-registry-repair-[12]|'
                     r'repair-op-[0-9a-f]{24}-(?:intent|prepared|failed|ready|committed|generation-(?:request|result)|screen-[12]-(?:request|result))', stage))


def _identifier(value: str) -> str:
    if not isinstance(value, str) or not re.fullmatch(r"[A-Za-z0-9_-]{1,160}", value):
        raise ValueError("invalid host task identifier")
    return value


def _clarification_io_path(root: Path, identity: str, filename: str) -> Path:
    """Use Windows extended paths for Layer 1 records, without changing names or bodies."""
    path = root / 'clarifications' / identity / filename
    if os.name != 'nt':
        return path
    absolute = str(path.absolute())
    if absolute.startswith('\\\\?\\'):
        return path
    if absolute.startswith('\\\\'):
        return Path('\\\\?\\UNC\\' + absolute[2:])
    return Path('\\\\?\\' + absolute)


def _write_new(path: Path, value: Mapping) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("x", encoding="utf-8", newline="\n") as handle:
        json.dump(value, handle, ensure_ascii=False, indent=2)
        handle.flush()
        os.fsync(handle.fileno())


def _publish_new_record(path: Path, value: Mapping) -> None:
    """Publish complete bytes exclusively; never expose a partial final file."""
    # Keep the temporary in the same directory for atomic publication, but do
    # not repeat a long stage name: the final record may fit Windows MAX_PATH
    # while an expanded temporary filename does not.
    temporary = path.with_name('.tmp-' + secrets.token_hex(12))
    try:
        _write_new(temporary, value)
        # Linking is an atomic, no-replace publish on the local NTFS/POSIX
        # store. Unlike replace(), a competing immutable record cannot be lost.
        os.link(temporary, path)
    finally:
        temporary.unlink(missing_ok=True)


def _publish_host_key(path: Path) -> None:
    """Expose the first host key only after its complete bytes are durable."""
    temporary = path.with_name('.' + path.name + '.' + secrets.token_hex(12) + '.tmp')
    try:
        with temporary.open('xb') as handle:
            handle.write(secrets.token_bytes(32))
            handle.flush()
            os.fsync(handle.fileno())
        temporary.chmod(0o600)
        try:
            os.link(temporary, path)
        except FileExistsError:
            # Another initializer published its complete key first.
            pass
    finally:
        temporary.unlink(missing_ok=True)


def required_targets(properties: Any) -> list[dict[str, str]]:
    if not isinstance(properties, list) or not properties:
        raise ValueError("host contract must freeze a nonempty Property AST")
    result = []
    seen = set()
    for prop in properties:
        if not isinstance(prop, Mapping):
            raise ValueError("invalid frozen property")
        lemma = prop.get("id")
        if not isinstance(lemma, str) or not re.fullmatch(r"[A-Za-z][A-Za-z0-9_]*", lemma) or lemma in seen:
            raise ValueError("missing or duplicate frozen lemma")
        kind = prop.get("kind")
        if kind not in {"exists_trace", "secrecy", "injective_agreement", "noninjective_agreement", "session_key_consistency", "authentication_evidence"}:
            raise ValueError("unsupported frozen property kind")
        trace_quantifier = "exists-trace" if kind == "exists_trace" else "all-traces"
        if prop.get("trace_quantifier") != trace_quantifier:
            raise ValueError("missing or contradictory frozen property trace quantifier")
        events = prop.get("events")
        if (not isinstance(events, list) or not events
                or any(not isinstance(event, Mapping) or not isinstance(event.get("action"), str)
                       or not event["action"] or not isinstance(event.get("arguments"), list) for event in events)):
            raise ValueError("frozen property must bind explicit event semantics")
        if kind in {"injective_agreement", "noninjective_agreement", "session_key_consistency"} and len(events) != 2:
            raise ValueError("agreement must bind exactly two event observations")
        from sylph_tr.compiler.tamarin_ast import render_formula
        render_formula(prop.get("formula_ast"))
        seen.add(lemma)
        result.append({"lemma": lemma, "trace_quantifier": "exists-trace" if kind == "exists_trace" else "all-traces",
                       "kind": "executability" if kind == "exists_trace" else "security_goal"})
    if {row["kind"] for row in result} != {"executability", "security_goal"}:
        raise ValueError("both executability and security goals must be frozen")
    return result


def validate_compiled_property_document(document: Any) -> list[dict[str, str]]:
    if (not isinstance(document, Mapping) or document.get("schema_version") != "1.0"
            or document.get("source") != "deterministic_protocol_dsl_compiler"):
        raise ValueError("unknown compiled Property AST schema or source")
    if set(document) != {"schema_version", "source", "properties", "action_signatures", "tamarin_action_fact_map", "property_ast_sha256"}:
        raise ValueError("compiled Property AST fields are missing or unknown")
    expected = canonical_sha256({k: v for k, v in document.items() if k != "property_ast_sha256"})
    if document.get("property_ast_sha256") != expected:
        raise ValueError("compiled Property AST digest mismatch")
    targets = required_targets(document.get("properties"))
    signatures, names = document["action_signatures"], document["tamarin_action_fact_map"]
    if not isinstance(signatures, Mapping) or not isinstance(names, Mapping) or not signatures or set(signatures) != set(names):
        raise ValueError("compiled Property AST source event mapping is incomplete")
    if (any(not isinstance(name, str) or not re.fullmatch(r"[A-Za-z][A-Za-z0-9_]*", name) for name in names.values())
            or len(set(names.values())) != len(names)):
        raise ValueError("compiled Property AST event map is invalid or ambiguous")
    for prop in document["properties"]:
        if prop["kind"] == "authentication_evidence":
            from sylph_tr.compiler.authentication_evidence import compile_evidence
            from sylph_tr.compiler.authentication_evidence import evidence_events
            evidence = prop.get("evidence")
            expected_formula = compile_evidence(evidence, signatures, action_names=names)
            expected_events = [{"action": e["action"], "arguments": e["arguments"]} for e in evidence_events(evidence)]
            if prop.get("formula_ast") != expected_formula or prop.get("events") != expected_events:
                raise ValueError("authentication evidence differs from compiled formula or event mapping")
        for event in prop["events"]:
            signature = signatures.get(event["action"])
            if (not isinstance(signature, list) or len(signature) != len(event["arguments"])
                    or any(not isinstance(term, Mapping) for term in event["arguments"])):
                raise ValueError("compiled property event is not bound to its source signature")
    return targets


def validate_execution_result(result: Any) -> None:
    if not isinstance(result, Mapping) or result.get("schema_version") != RESULT_SCHEMA:
        raise ValueError("unknown host execution result schema")
    _identifier(result.get("run_id"))
    expected = canonical_sha256({k: v for k, v in result.items() if k != "result_sha256"})
    if result.get("result_sha256") != expected:
        raise ValueError("host execution result checksum mismatch")


class HostContractStore:
    def __init__(self, root: Path, registry: Mapping[str, Any], *, source_fingerprint: str = "test-only"):
        if not isinstance(registry, Mapping) or registry.get("schema_version") != REGISTRY_SCHEMA or not isinstance(registry.get("tasks"), Mapping):
            raise ValueError("unsupported host task registry")
        self.root = Path(root).resolve()
        self.root.mkdir(parents=True, exist_ok=True)
        self.registry = deepcopy(dict(registry))
        self.source_fingerprint = source_fingerprint
        key_file = self.root / ".host-evidence-key"
        if not key_file.exists():
            if (self.root / "contracts").exists():
                raise ValueError("host evidence key missing; do not regenerate over existing contracts")
            _publish_host_key(key_file)
        self._key = key_file.read_bytes()
        if len(self._key) != 32 or key_file.is_symlink():
            raise ValueError("invalid host evidence key")

    def _tag(self, value: Mapping) -> str:
        return hmac.new(self._key, canonical_sha256(value).encode("ascii"), hashlib.sha256).hexdigest()

    def save_clarification(self, identity: str, stage: str, record: Mapping) -> None:
        """Authenticate an immutable console record, never expert approval.

        Existing host key and local-account trust boundary; no new trust root.
        Exclusive publication prevents overwrites and hides interrupted writes.
        """
        if not _clarification_stage(stage):
            raise ValueError("invalid clarification stage")
        body = {"clarification_id": _identifier(identity), "stage": stage, "record": deepcopy(dict(record))}
        path = _clarification_io_path(self.root, identity, f"{stage}.json")
        _publish_new_record(path, {**body, "authentication": self._tag(body)})

    def load_clarification(self, identity: str, stage: str) -> dict | None:
        if not _clarification_stage(stage):
            raise ValueError("invalid clarification stage")
        path = _clarification_io_path(self.root, _identifier(identity), f"{stage}.json")
        if not path.exists():
            return None
        try:
            envelope = json.loads(path.read_text(encoding="utf-8"))
            body = {k: v for k, v in envelope.items() if k != "authentication"}
            if (path.is_symlink() or path.parent.is_symlink() or not isinstance(body.get("record"), dict)
                    or set(body) != {"clarification_id", "stage", "record"}
                    or body["clarification_id"] != identity or body["stage"] != stage
                    or not hmac.compare_digest(str(envelope.get("authentication", "")), self._tag(body))):
                raise ValueError("invalid record")
        except (OSError, ValueError, TypeError, AttributeError) as exc:
            raise ValueError("clarification.authentication: invalid host record; create a new review draft") from exc
        return deepcopy(body["record"])

    def save_extraction_attempt(self, identity: str, round_index: int, record: Mapping) -> None:
        """Save a first-pass or bounded repair record before a draft can exist."""
        if type(round_index) is not int or not 0 <= round_index <= 2 or not isinstance(record, Mapping):
            raise ValueError("extraction.attempt: invalid round or record")
        if ("attempt_sha256" in record and record["attempt_sha256"] != canonical_sha256(
                {key: value for key, value in record.items() if key != "attempt_sha256"})):
            raise ValueError("extraction.attempt: self hash differs from immutable record")
        identity = _identifier(identity)
        body = {"clarification_id": identity, "round_index": round_index,
                "record": deepcopy(dict(record))}
        path = _clarification_io_path(self.root, identity, f"extraction-{round_index}.json")
        _publish_new_record(path, {**body, "authentication": self._tag(body)})

    def load_extraction_attempt(self, identity: str, round_index: int) -> dict | None:
        if type(round_index) is not int or not 0 <= round_index <= 2:
            raise ValueError("extraction.attempt: invalid round")
        identity = _identifier(identity)
        path = _clarification_io_path(self.root, identity, f"extraction-{round_index}.json")
        if not path.exists():
            return None
        try:
            envelope = json.loads(path.read_text(encoding="utf-8"))
            body = {k: v for k, v in envelope.items() if k != "authentication"}
            if (path.is_symlink() or path.parent.is_symlink() or set(body) !=
                    {"clarification_id", "round_index", "record"}
                    or body["clarification_id"] != identity or body["round_index"] != round_index
                    or not isinstance(body["record"], dict)
                    or ("attempt_sha256" in body["record"] and body["record"]["attempt_sha256"] !=
                        canonical_sha256({key: value for key, value in body["record"].items()
                                          if key != "attempt_sha256"}))
                    or not hmac.compare_digest(str(envelope.get("authentication", "")), self._tag(body))):
                raise ValueError("invalid record")
        except (OSError, ValueError, TypeError, AttributeError) as exc:
            raise ValueError("extraction.authentication: invalid immutable attempt") from exc
        record = deepcopy(body["record"])
        if round_index == 0:
            raw = self.load_clarification(identity, "extraction-raw")
            if (raw is not None and (record.get("original_response_sha256") != raw.get("original_response_sha256")
                    or record.get("source_sha256") != raw.get("source_sha256")
                    or record.get("original_response") != raw.get("original_response"))):
                raise ValueError("extraction.binding: first attempt differs from preserved raw response")
        if record.get("schema_version") == "sylph-tr.layer1-extraction-attempt/1.0" and round_index > 0:
            parent = self.load_extraction_attempt(identity, round_index - 1)
            context = record.get("context")
            if (parent is None or not isinstance(context, dict)
                    or record.get("parent_attempt_sha256") != parent.get("attempt_sha256")
                    or context.get("parent_attempt_sha256") != parent.get("attempt_sha256")
                    or context.get("parent_candidate_sha256") != parent.get("candidate_sha256")
                    or context.get("original_response_sha256") != parent.get("original_response_sha256")):
                raise ValueError("extraction.binding: immutable repair ancestry differs")
        return record

    def resolve_input(self, task_id: str, source: Mapping, *, parent_workflow_id: str | None = None) -> dict:
        """Project public requirements only; never return targets, review data or answers.

        requirement_environment is the registry's generation-visible requirement
        interface. The separately frozen property_ast is evaluator-only.
        """
        task = self.load(parent_workflow_id) if parent_workflow_id else self.registry["tasks"].get(task_id)
        if not isinstance(task, Mapping) or (parent_workflow_id and task["task_id"] != task_id):
            raise ValueError("task_id is not registered by the host or differs from parent")
        if source.get("natural_language") != task.get("natural_language"):
            raise ValueError("request differs from frozen host natural_language")
        self._validate_modeling_identity(task, source)
        environment = task["requirement_environment"]
        for key, expected in (("protocol_id", environment["protocol_id"]),
                              ("requirement_version", task.get("requirement_version")),
                              ("requirement_environment", environment)):
            if key in source and source[key] is not None and source[key] != expected:
                raise ValueError(f"request differs from frozen host {key}")
        return deepcopy(environment)

    @staticmethod
    def _validate_modeling_identity(task: Mapping, source: Mapping) -> None:
        """Mode and public source contract belong to the host, not the candidate.

        Older tasks stay readable; absence never grants modeling acceptance.
        Omission in a request asks the host to supply its registered values.
        Explicit null is a change, not permission to fall back to design mode.
        """
        for field in ("task_mode", "document_contract"):
            if field in task and field in source and source[field] != task[field]:
                raise ValueError(f"request differs from frozen host {field}")
        if "task_mode" not in task:
            return
        from sylph_tr.requirements.protocol_document_contract import validate_document_contract
        from sylph_tr.generation.planning.signature_source_admission import validate_task_mode
        validate_task_mode(task["task_mode"])
        document = task.get("document_contract")
        if document is not None:
            validated = validate_document_contract(document, source_text=task["natural_language"])
            if (validated["task_mode"] != task["task_mode"]
                    or validated["protocol_id"] != task["requirement_environment"]["protocol_id"]):
                raise ValueError("frozen host document_contract does not match task identity")

    def inherit(self, workflow_id: str, parent_workflow_id: str) -> dict:
        parent = self.load(parent_workflow_id)
        if parent is None:
            raise ValueError("parent host contract missing; needs_revalidation")
        body = {**deepcopy(parent), "workflow_id": _identifier(workflow_id),
                "parent_workflow_id": parent_workflow_id, "parent_contract_sha256": canonical_sha256(parent)}
        _write_new(self.root / "contracts" / f"{workflow_id}.json", {"contract": body, "authentication": self._tag(body)})
        return body

    def _validate_authorized_revision(self, workflow_id: str, task: Mapping) -> None:
        """Only a registered host task may authorize a separate design revision.

        This binds contract lineage, not the parent's proof or review. Every new
        candidate still needs its own complete evidence. Nothing is migrated.
        """
        if "authorized_revision" not in task:
            return
        revision = task["authorized_revision"]
        if (not isinstance(revision, Mapping)
                or set(revision) != {"parent_workflow_id", "parent_contract_sha256"}
                or task.get("task_mode") != "synthesize_new"
                or not isinstance(task.get("document_contract"), Mapping)):
            raise ValueError("authorized_revision requires a host-registered design contract and exact parent identity")
        parent_id = revision["parent_workflow_id"]
        if not isinstance(parent_id, str) or parent_id == workflow_id:
            raise ValueError("authorized_revision cannot refer to its own workflow")
        parent = self.load(parent_id)
        if parent is None or canonical_sha256(parent) != revision["parent_contract_sha256"]:
            raise ValueError("authorized_revision parent contract is missing or mismatched")

    def freeze(self, workflow_id: str, task_id: str, source: Mapping, *, benchmark_rag_manifest: Mapping | None = None) -> dict:
        task = self.registry["tasks"].get(task_id)
        if not isinstance(task, Mapping):
            raise ValueError("task_id is not registered by the host")
        self._validate_modeling_identity(task, source)
        self._validate_authorized_revision(workflow_id, task)
        if "authorized_revision" in source and source["authorized_revision"] != task.get("authorized_revision"):
            raise ValueError("candidate cannot change host authorized_revision")
        if _RESERVED_TASK_KEYS & set(task):
            raise ValueError("host task cannot override reserved contract identity fields")
        required = {"natural_language", "requirement_environment", "threat_model", "property_ast", "review_scope", "interpretation_status"}
        if not required <= task.keys() or task["interpretation_status"] not in {"needs_review", "reviewed"}:
            raise ValueError("incomplete host task contract")
        if (not isinstance(task["review_scope"], list) or not task["review_scope"]
                or any(not isinstance(item, str) or not item.strip() for item in task["review_scope"])
                or len(set(task["review_scope"])) != len(task["review_scope"])
                or not isinstance(task["threat_model"], Mapping) or not task["threat_model"]):
            raise ValueError("host review scope and threat model are required")
        if not isinstance(source, Mapping) or not isinstance(task["natural_language"], str) or not task["natural_language"].strip():
            raise ValueError("host natural-language source is missing or invalid")
        for key in ("natural_language", "requirement_environment"):
            if source.get(key) != task[key]:
                raise ValueError(f"request differs from frozen host {key}")
        from sylph_tr.generation.planning.semantic_action_plan import validate_requirement_environment
        validate_requirement_environment(task["requirement_environment"])
        targets = validate_compiled_property_document(task["property_ast"])
        properties = task["property_ast"]["properties"]
        body = {"schema_version": CONTRACT_SCHEMA, "acceptance_policy_version": POLICY_VERSION,
                "workflow_id": _identifier(workflow_id), "task_id": _identifier(task_id),
                **deepcopy(dict(task)), "required_lemmas": targets,
                "registry_sha256": canonical_sha256(self.registry),
                "property_ast_sha256": canonical_sha256(properties)}
        if task.get("benchmark_mode") is True:
            if benchmark_rag_manifest is None:
                raise ValueError("benchmark requires frozen host RAG policy")
            body["benchmark_rag_manifest"] = deepcopy(dict(benchmark_rag_manifest))
        path = self.root / "contracts" / f"{workflow_id}.json"
        if path.exists():
            previous = self.load(workflow_id)
            if previous != body:
                raise ValueError("host contract is immutable")
            return previous
        _write_new(path, {"contract": body, "authentication": self._tag(body)})
        return body

    def load(self, workflow_id: str) -> dict | None:
        path = self.root / "contracts" / f"{_identifier(workflow_id)}.json"
        if not path.exists():
            return None
        envelope = json.loads(path.read_text(encoding="utf-8"))
        if not isinstance(envelope, Mapping):
            raise ValueError("host contract envelope is malformed")
        body = envelope.get("contract")
        if (path.is_symlink() or not isinstance(body, dict)
                or not hmac.compare_digest(str(envelope.get("authentication", "")), self._tag(body))
                or body.get("schema_version") != CONTRACT_SCHEMA or body.get("workflow_id") != workflow_id
                or body.get("acceptance_policy_version") != POLICY_VERSION):
            raise ValueError("host contract authentication failed")
        targets = validate_compiled_property_document(body["property_ast"])
        if (targets != body.get("required_lemmas")
                or canonical_sha256(body["property_ast"]["properties"]) != body.get("property_ast_sha256")):
            raise ValueError("host contract property identity or target coverage changed")
        self._validate_authorized_revision(workflow_id, body)
        return body

    def execution_receipt(self, workflow_id: str, result: Mapping) -> dict:
        validate_execution_result(result)
        if not isinstance(self.source_fingerprint, str) or not re.fullmatch(r"[0-9a-f]{64}", self.source_fingerprint):
            raise ValueError("host execution source fingerprint is missing or unsupported")
        contract = self.load(workflow_id)
        if contract is None:
            raise ValueError("host contract missing")
        body = {"schema_version": "sylph-tr.host-execution-receipt/1.0", "workflow_id": workflow_id,
                "contract_sha256": canonical_sha256(contract), "result_sha256": canonical_sha256(result),
                "source_fingerprint": self.source_fingerprint}
        return {**body, "authentication": self._tag(body)}

    def validate_receipt(self, workflow_id: str, result: Mapping, receipt: Any) -> bool:
        if not isinstance(receipt, Mapping):
            return False
        try:
            expected = self.execution_receipt(workflow_id, result)
            return hmac.compare_digest(canonical_sha256(expected), canonical_sha256(receipt))
        except (OSError, ValueError, TypeError, KeyError):
            return False

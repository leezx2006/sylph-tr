"""Paired LLM-owned plans on one compiler; no protocol search or trust issuance.

Public task text must be reviewed separately before its hash is frozen. Hash
binding is NOT a proof that prose contains no answer. The host/scorer remains
trusted. This module never loads the legacy sketch catalog or an oracle.
"""
from __future__ import annotations

from contextlib import contextmanager
from copy import deepcopy
from dataclasses import asdict, dataclass
import json
from pathlib import Path
import sqlite3
from typing import Any, Mapping

from sylph_tr.hashing import canonical_sha256
from sylph_tr.requirements.semantic_action_environment import validate_requirement_environment
from sylph_tr.generation.planning.semantic_action_plan import semantic_action_plan_contract
from sylph_tr.generation.search.signature_operator_search import signature_atomic_operator_catalog
from sylph_tr.generation.search.signature_operator_search import SIGNATURE_TYPED_CONTRACT_VERSION
from sylph_tr.rag.semantic_action_rag import atomic_prompt_guidance


PUBLIC_FIELDS = {"schema_version", "task_id", "protocol_id", "task_mode", "natural_language",
                 "interface_notes", "identifiers", "state_kinds"}
SECTIONS = ("roles", "values", "keys", "messages", "states", "events")


def build_pair_packets(public_task: Mapping, *, approved_public_sha256: str, environment: Mapping) -> dict:
    """Allowlisted public document in; never redact a hidden task into a prompt."""
    task = deepcopy(dict(public_task))
    if set(task) != PUBLIC_FIELDS or task.get("schema_version") != "sylph-tr.public-paired-task/1.0":
        raise ValueError("unsupported public task fields/schema")
    if canonical_sha256(task) != approved_public_sha256:
        raise ValueError("public material differs from its approved snapshot")
    if task["task_mode"] not in {"model_existing", "synthesize"}:
        raise ValueError("task mode must be frozen explicitly")
    for key in ("task_id", "protocol_id", "natural_language", "interface_notes"):
        if not isinstance(task[key], str) or not task[key].strip():
            raise ValueError(f"public {key} is required")
    env = validate_requirement_environment(environment)
    expected_ids = {section: sorted(row["id"] for row in env.normalized[section]) for section in SECTIONS}
    ids = task["identifiers"]
    if not isinstance(ids, dict) or set(ids) != set(SECTIONS):
        raise ValueError("public interface sections do not match host")
    for section in SECTIONS:
        if not isinstance(ids[section], list) or any(not isinstance(x, str) for x in ids[section]) or sorted(ids[section]) != expected_ids[section]:
            raise ValueError("public identifiers do not match frozen host interface")
    if task["protocol_id"] != env.protocol_id or task["state_kinds"] != {
        row["id"]: "persistent" if row["persistent"] else "linear" for row in env.normalized["states"]
    }:
        raise ValueError("public protocol/state interface differs from host")
    # Only code-owned atomic contracts; callers cannot substitute a full plan,
    # family skeleton, arbitrary public catalog, or search result.
    catalog = signature_atomic_operator_catalog(version=SIGNATURE_TYPED_CONTRACT_VERSION)
    guidance = atomic_prompt_guidance({"retrieved_atomic_operators": catalog["operators"],
                                      "retrieval_sha256": catalog["catalog_sha256"]}, enabled=True)["operators"]
    payload = {"public_task": task,
               "instruction": "Propose the COMPLETE Semantic Action Plan using declared identifiers. Choose all steps and operations yourself. Do not return Tamarin code, properties, proof claims or a partial plan.",
               "atomic_guidance": []}
    schema = semantic_action_plan_contract(env)
    packets = {arm: {"payload": {**deepcopy(payload), "atomic_guidance": deepcopy(guidance) if arm == "B" else []},
                  "response_schema": deepcopy(schema), "public_sha256": approved_public_sha256,
                  "assistance_sha256": canonical_sha256(guidance if arm == "B" else []),
                  "estimand": "atomic guidance on a shared compiler, not raw Tamarin generation"}
            for arm in ("A", "B")}
    return {arm: {**packet, "packet_sha256": canonical_sha256(packet)} for arm, packet in packets.items()}


def formal_readiness(provider) -> dict:
    capabilities = provider.experiment_capabilities()
    blockers = []
    if provider.model != "gpt-5.6-sol" or provider.reasoning_effort != "low":
        blockers.append("requested_model_or_reasoning_mismatch")
    for capability, message in (("hard_token_limits", "hard_token_limits_unavailable"),
                                ("execution_model_identity", "execution_model_identity_unavailable"),
                                ("bounded_sampling_attempts", "internal_sampling_budget_unavailable"),
                                ("public_only_isolation_verified", "public_only_isolation_unverified")):
        if capabilities.get(capability) is not True:
            blockers.append(message)
    return {"ready": not blockers, "blockers": blockers, "capabilities": capabilities}


def generate_plan_once(provider, packet: Mapping, *, timeout_seconds: float) -> dict:
    """One dispatch. This low-level function is also used by labelled probes.

Formal callers MUST pass formal_readiness before dispatch. A provider response
is not necessarily from a real LLM; provenance records must identify transport
fixtures separately. Never silently mend/replace a rejected plan here.
"""
    if timeout_seconds <= 0:
        raise ValueError("candidate deadline exhausted")
    if packet.get("packet_sha256") != canonical_sha256({k: v for k, v in packet.items() if k != "packet_sha256"}):
        raise ValueError("generation packet changed after preparation")
    messages = [{"role": "user", "content": json.dumps(packet["payload"], ensure_ascii=False, sort_keys=True)}]
    result = provider.call_once(messages=messages, response_schema=deepcopy(packet["response_schema"]),
                                timeout_seconds=timeout_seconds)
    if not isinstance(result, Mapping):
        raise ValueError("model response must be a plan object")
    return {"plan": deepcopy(dict(result)), "candidate_origin": "provider_response",
            "request_sha256": canonical_sha256(messages), "response_sha256": canonical_sha256(result),
            "assistance_sha256": packet["assistance_sha256"]}


def dispatch_formal_attempt(provider, packets: Mapping, arm: str, *, journal, timeout_seconds: float) -> dict:
    """The formal boundary cannot be entered through a diagnostic fallback."""
    gate = formal_readiness(provider)
    if not gate["ready"]:
        raise ValueError("formal readiness blocked: " + ", ".join(gate["blockers"]))
    if arm not in {"A", "B"} or set(packets) != {"A", "B"}:
        raise ValueError("invalid paired arm set")
    journal.require_binding({"packets": canonical_sha256(packets)})
    with journal.exclusive():
        n = journal.reserve(arm)
        try:
            # A future bounded transport must enforce these limits per request;
            # the existing CLI cannot pass the readiness gate above.
            response = provider.call_once_bounded(packet=deepcopy(packets[arm]),
                limits=journal.limits, timeout_seconds=timeout_seconds)
            outcome = journal.complete(arm, n, status="generated", usage=response["usage"], evidence=response)
            return {"attempt": n, "outcome": outcome, "response": response}
        except Exception as exc:
            if journal.snapshot(arm)["attempts"][-1]["status"] == "in_flight":
                journal.complete(arm, n, status="timeout" if isinstance(exc, TimeoutError) else "tool_error",
                                 usage=None, evidence={"error": str(exc), "type": type(exc).__name__})
            raise


def scoring_queue_config(config):
    """Rebuild the SAME proof identity, including limits that affect reuse."""
    from sylph_tr.runtime.workflow.semantic_action_pipeline import _verifier_configuration
    from sylph_tr.verification.resumable_proofs import ResumableProofConfig
    return ResumableProofConfig(tamarin=config.tamarin,
        store_dir=config.proof_store_dir or config.artifact_dir / ".proof-store",
        timeout_seconds=config.proof_timeout_seconds, extra_args=_verifier_configuration(config)[0],
        max_output_chars=config.max_output_chars, max_attempts_per_lemma=config.max_attempts_per_lemma)


def evaluate_plan(plan: Mapping, *, run_id: str, workflow_id: str, store, config) -> dict:
    """Both arms use this exact frozen-target evaluator, without test reviewers.

The return includes the existing strict verdict, never a replacement three-
boolean scorer. Benchmark tasks stay rejected until their external host RAG
policy is supplied to the canonical strict verifier; no fabricated isolation.
"""
    from sylph_tr.runtime.workflow.semantic_action_pipeline import run_semantic_action_pipeline
    from sylph_tr.acceptance.strict_verdict import evaluate_strict_verdict
    from sylph_tr.verification.resumable_proofs import ResumableProofQueue
    contract = store.load(workflow_id)
    if contract is None:
        raise ValueError("frozen host contract required before candidate execution")
    if (config.artifact_dir / run_id).exists():
        raise ValueError("candidate output already exists; do not overwrite or re-run")
    result = run_semantic_action_pipeline(run_id=run_id,
        requirement_environment=deepcopy(contract["requirement_environment"]),
        semantic_action_plan=deepcopy(dict(plan)), config=config,
        frozen_properties=deepcopy(contract["property_ast"]["properties"]))
    if store.load(workflow_id) != contract:
        raise ValueError("frozen contract changed during candidate execution")
    receipt = store.execution_receipt(workflow_id, result)
    queue = None
    if result.get("proof_queue"):
        queue = ResumableProofQueue(scoring_queue_config(config))
    strict = evaluate_strict_verdict(result, contract=contract,
        receipt_valid=store.validate_receipt(workflow_id, result, receipt), queue=queue,
        model_root=config.artifact_dir, trusted_fidelity_evaluators=config.trusted_fidelity_evaluators)
    return {"result": result, "receipt": receipt, "strict_verdict": strict,
            "plan_sha256": canonical_sha256(plan), "contract_sha256": canonical_sha256(contract)}


@dataclass(frozen=True)
class GenerationLimits:
    max_calls: int = 4
    max_input_tokens: int = 32000
    max_output_tokens: int = 8000
    max_total_tokens: int = 160000

    def __post_init__(self):
        if any(type(value) is not int or value <= 0 for value in asdict(self).values()):
            raise ValueError("generation limits must be positive integers")


class PairedAttemptJournal:
    """Durable accounting, not a service-side token cap or proof cache.

Reserve worst-case tokens BEFORE dispatch. An interrupted/unknown-usage call
keeps that charge. SQLite serializes updates; a separate exclusive lease must
span dispatch and recovery to prevent reclaiming another live worker.
"""
    def __init__(self, path: Path, *, binding: Mapping, limits: GenerationLimits):
        self.path, self.limits = Path(path), limits
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self._leased = False
        with self._transaction() as db:
            db.execute("CREATE TABLE IF NOT EXISTS identity (id INTEGER PRIMARY KEY CHECK(id=1), body TEXT NOT NULL)")
            db.execute("CREATE TABLE IF NOT EXISTS units (arm TEXT PRIMARY KEY, terminal TEXT)")
            db.execute("CREATE TABLE IF NOT EXISTS attempts (arm TEXT, n INTEGER, status TEXT, charged INTEGER, evidence TEXT, PRIMARY KEY(arm,n))")
            material = json.dumps({"binding": binding, "limits": asdict(limits)}, sort_keys=True)
            old = db.execute("SELECT body FROM identity WHERE id=1").fetchone()
            if old and old[0] != material:
                raise ValueError("journal binding and budget are immutable")
            db.execute("INSERT OR IGNORE INTO identity VALUES (1, ?)", (material,))
            db.executemany("INSERT OR IGNORE INTO units VALUES (?, NULL)", [("A",), ("B",)])

    @contextmanager
    def _transaction(self):
        db = sqlite3.connect(self.path, timeout=10)
        try:
            db.execute("BEGIN IMMEDIATE")
            yield db
            db.commit()
        except BaseException:
            db.rollback()
            raise
        finally:
            db.close()

    @contextmanager
    def exclusive(self):
        import os
        with self.path.with_suffix(".lock").open("a+b") as handle:
            if os.name == "nt":
                import msvcrt
                if handle.tell() == 0:
                    handle.write(b"0")
                    handle.flush()
                handle.seek(0)
                msvcrt.locking(handle.fileno(), msvcrt.LK_NBLCK, 1)
            else:
                import fcntl
                fcntl.flock(handle, fcntl.LOCK_EX | fcntl.LOCK_NB)
            self._leased = True
            try:
                yield
            finally:
                self._leased = False
                if os.name == "nt":
                    handle.seek(0)
                    msvcrt.locking(handle.fileno(), msvcrt.LK_UNLCK, 1)
                else:
                    fcntl.flock(handle, fcntl.LOCK_UN)

    def reserve(self, arm: str) -> int:
        if arm not in {"A", "B"}:
            raise ValueError("unknown arm")
        with self._transaction() as db:
            if db.execute("SELECT terminal FROM units WHERE arm=?", (arm,)).fetchone()[0]:
                raise ValueError("terminal unit must not run again")
            rows = db.execute("SELECT n,status,charged FROM attempts WHERE arm=?", (arm,)).fetchall()
            if any(row[1] == "in_flight" for row in rows):
                raise ValueError("in-flight attempt requires exclusive recovery")
            reservation = self.limits.max_input_tokens + self.limits.max_output_tokens
            if len(rows) >= self.limits.max_calls or sum(row[2] for row in rows) + reservation > self.limits.max_total_tokens:
                raise ValueError("model-call or token budget exhausted")
            n = len(rows) + 1
            db.execute("INSERT INTO attempts VALUES (?, ?, 'in_flight', ?, '{}')", (arm, n, reservation))
            return n

    def require_binding(self, expected: Mapping):
        with self._transaction() as db:
            body = json.loads(db.execute("SELECT body FROM identity WHERE id=1").fetchone()[0])
        if body["binding"] != expected:
            raise ValueError("journal candidate packet identity differs from frozen binding")

    def complete(self, arm, n, *, status, usage, evidence):
        if status not in {"generated", "tool_error", "format_error", "timeout"}:
            raise ValueError("unknown attempt outcome")
        charged = self.limits.max_input_tokens + self.limits.max_output_tokens
        if usage is not None:
            if set(usage) != {"input_tokens", "output_tokens"} or any(type(v) is not int or v < 0 for v in usage.values()):
                raise ValueError("invalid token usage")
            charged = sum(usage.values())
            if usage["input_tokens"] > self.limits.max_input_tokens or usage["output_tokens"] > self.limits.max_output_tokens:
                status = "budget_exceeded"
        elif status == "generated":
            status = "usage_missing"
        with self._transaction() as db:
            changed = db.execute("UPDATE attempts SET status=?,charged=?,evidence=? WHERE arm=? AND n=? AND status='in_flight'",
                                (status, charged, json.dumps({"usage": usage, "evidence": evidence}, sort_keys=True), arm, n)).rowcount
            if changed != 1:
                raise ValueError("attempt is missing or already finalized")
        return {"status": status, "charged_tokens": charged}

    def mark_interrupted(self, arm):
        if not self._leased:
            raise ValueError("recovery requires exclusive lease")
        with self._transaction() as db:
            db.execute("UPDATE attempts SET status='interrupted' WHERE arm=? AND status='in_flight'", (arm,))

    def finish(self, arm, status):
        if status not in {"awaiting_fidelity", "failed", "budget_exhausted"}:
            raise ValueError("this generator cannot award strict acceptance")
        with self._transaction() as db:
            if db.execute("SELECT 1 FROM attempts WHERE arm=? AND status='in_flight'", (arm,)).fetchone():
                raise ValueError("cannot terminate an in-flight unit")
            if db.execute("UPDATE units SET terminal=? WHERE arm=? AND terminal IS NULL", (status, arm)).rowcount != 1:
                raise ValueError("terminal unit or unknown arm")

    def snapshot(self, arm):
        with self._transaction() as db:
            rows = db.execute("SELECT n,status,charged,evidence FROM attempts WHERE arm=? ORDER BY n", (arm,)).fetchall()
            terminal = db.execute("SELECT terminal FROM units WHERE arm=?", (arm,)).fetchone()
        if terminal is None:
            raise ValueError("unknown arm")
        return {"terminal": terminal[0], "charged_tokens": sum(row[2] for row in rows),
                "attempts": [{"index": n, "status": status, "charged_tokens": charge, "evidence": json.loads(evidence)}
                             for n, status, charge, evidence in rows]}

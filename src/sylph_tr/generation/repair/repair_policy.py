"""Host-bounded, task-local repair strategy learning; no candidate authority.

LinUCB with optional epsilon exploration, ridge prior I, bounded host features.
SQLite transactions bind the decision-time context to at-most-once feedback.
The database is trusted local runtime state, NOT a proof/certificate or an
unbiased counterfactual dataset. Never feed model-authored rewards into it.
"""
from contextlib import contextmanager
from copy import deepcopy
from datetime import datetime, timezone
import json
import math
from pathlib import Path
import random
import sqlite3

from sylph_tr.hashing import canonical_sha256

VERSION = "sylph-tr.repair-policy/1.0"
FEATURE_VERSION = "host-repair-context/1"
ACTIONS = ("local", "retrieve_local", "checkpoint")
STAGES = ("semantic_action_rejected", "rule_seal_rejected", "static_rejected", "proof_rejected")
ERRORS = ("scope", "key", "state", "lifecycle", "event", "knowledge", "transcript", "cycle", "proof", "other")


def _number(value, name, low=0, high=1_000_000):
    if isinstance(value, bool) or not isinstance(value, (int, float)) or not math.isfinite(value) or not low <= value <= high:
        raise ValueError(f"repair_policy.{name}: finite number in [{low},{high}] required")
    return float(value)


def normalize_config(raw=None):
    if raw is None:
        raw = {}
    if not isinstance(raw, dict) or set(raw) - {"mode", "alpha", "epsilon", "seed"}:
        raise ValueError("repair_policy.config: unknown fields")
    mode = raw.get("mode", "off")
    if mode not in ("off", "shadow", "linucb", "random", "rule"):
        raise ValueError("repair_policy.mode: unsupported")
    seed = raw.get("seed", 0)
    if type(seed) is not int or not 0 <= seed <= 2**31 - 1:
        raise ValueError("repair_policy.seed: bounded integer required")
    return {"mode": mode, "alpha": _number(raw.get("alpha", 1.), "alpha", high=10),
            "epsilon": _number(raw.get("epsilon", .1), "epsilon", high=1), "seed": seed}


def eligible_actions(context):
    classification = context.get('semantic_repair_class')
    if classification not in {None, 'representation_preserving', 'modeling_correction', 'protocol_redesign'}:
        raise ValueError('repair_policy.semantic_repair_class: host classification required')
    flags = ("local_allowed", "retrieval_allowed", "checkpoint_allowed", "cancelled",
             "tool_error", "needs_clarification", "operator_owned")
    for key in flags:
        if type(context.get(key, False)) is not bool:
            raise ValueError(f"repair_policy.{key}: host boolean required")
    remaining = _number(context.get("budget_remaining", 0), "budget_remaining")
    stop = next((key for key in ("cancelled", "tool_error", "needs_clarification", "operator_owned") if context.get(key)), None)
    if remaining <= 0:
        stop = "budget_exhausted"
    if context.get("failure_stage") not in STAGES:
        stop = "unsupported_failure_stage"
    if classification == 'protocol_redesign':
        stop = 'needs_authorized_revision'
    allowed = [] if stop else [name for name, permitted in (
        ("local", context.get("local_allowed")),
        ("retrieve_local", context.get("local_allowed") and context.get("retrieval_allowed")),
        ("checkpoint", context.get("checkpoint_allowed")),
    ) if permitted]
    return {"allowed": allowed, "stop_reason": stop,
            "blocked": {a: stop or "host_precondition_unsatisfied" for a in ACTIONS if a not in allowed}}


def features(context):
    code = str(context.get("failure_code", "")).lower()
    category = next((name for name in ERRORS[:-1] if name in code), "other")
    return [1., *[float(context.get("failure_stage") == s) for s in STAGES],
        *[float(category == name) for name in ERRORS],
        *[float(context.get(key, False)) for key in ("retrieval_allowed", "checkpoint_allowed")],
        *[min(_number(context.get(key, 0), key), bound) / bound for key, bound in
          (("step_count", 64), ("affected_steps", 64), ("attempt_count", 16), ("budget_remaining", 16))]]


def linucb_score(matrix, vector, x, alpha):
    """Solve SPD systems via Cholesky; never explicitly invert the covariance."""
    size = len(x)
    if len(matrix) != size or len(vector) != size or any(len(row) != size for row in matrix):
        raise ValueError("repair_policy.model: dimension mismatch")
    if not all(math.isfinite(v) for v in [*vector, *x, *[v for row in matrix for v in row]]):
        raise ValueError("repair_policy.model: non-finite state")
    lower = [[0.] * size for _ in range(size)]
    for i in range(size):
        for j in range(i + 1):
            if abs(matrix[i][j] - matrix[j][i]) > 1e-8:
                raise ValueError("repair_policy.model: asymmetric covariance")
            value = matrix[i][j] - sum(lower[i][k] * lower[j][k] for k in range(j))
            if i == j:
                if value <= 0:
                    raise ValueError("repair_policy.model: covariance is not positive definite")
                lower[i][j] = math.sqrt(value)
            else:
                lower[i][j] = value / lower[j][j]
    def solve(rhs):
        y, z = [0.] * size, [0.] * size
        for i in range(size):
            y[i] = (rhs[i] - sum(lower[i][j] * y[j] for j in range(i))) / lower[i][i]
        for i in reversed(range(size)):
            z[i] = (y[i] - sum(lower[j][i] * z[j] for j in range(i + 1, size))) / lower[i][i]
        return z
    estimate, projection = solve(vector), solve(x)
    prediction = sum(a * b for a, b in zip(estimate, x))
    uncertainty = math.sqrt(max(0., sum(a * b for a, b in zip(x, projection))))
    return {"prediction": prediction, "uncertainty": uncertainty, "score": prediction + alpha * uncertainty}


def _json(value):
    return json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":"), allow_nan=False)


class PolicyLedger:
    """One task lineage and fixed policy/runtime identity per SQLite database.

    A reserved decision cannot be executed again after uncertain interruption.
    Finish is an idempotent transaction updating both reward and chosen arm.
    External calls cannot be made exactly-once across a process crash: callers
    must stop on uncertain reservations, not silently retry them.
    """
    def __init__(self, path, *, binding, config):
        self.path = Path(path)
        self.config = normalize_config(config)
        if self.config["mode"] == "off":
            raise ValueError("repair_policy.off: no ledger should be created")
        self.identity = {"schema_version": VERSION, "feature_version": FEATURE_VERSION,
                         "config": self.config, "binding": deepcopy(binding)}
        self.path.parent.mkdir(parents=True, exist_ok=True)
        if self.path.is_symlink() or self.path.parent.is_symlink():
            raise ValueError("repair_policy.storage: symlinks are not accepted")
        with self._transaction() as db:
            db.execute("CREATE TABLE IF NOT EXISTS meta (key TEXT PRIMARY KEY, value TEXT NOT NULL)")
            db.execute("CREATE TABLE IF NOT EXISTS arms (name TEXT PRIMARY KEY, state TEXT NOT NULL)")
            db.execute("CREATE TABLE IF NOT EXISTS decisions (id TEXT PRIMARY KEY, workflow TEXT NOT NULL, body TEXT NOT NULL, feedback TEXT)")
            db.execute("CREATE UNIQUE INDEX IF NOT EXISTS one_pending ON decisions(workflow) WHERE feedback IS NULL")
            saved = db.execute("SELECT value FROM meta WHERE key='identity'").fetchone()
            if saved and saved[0] != _json(self.identity):
                raise ValueError("repair_policy.identity: database belongs to another policy/runtime")
            db.execute("INSERT OR IGNORE INTO meta VALUES ('identity', ?)", (_json(self.identity),))
            size = len(features({}))
            initial = {"A": [[float(i == j) for j in range(size)] for i in range(size)], "b": [0.] * size, "n": 0}
            for action in ACTIONS:
                db.execute("INSERT OR IGNORE INTO arms VALUES (?, ?)", (action, _json(initial)))

    @contextmanager
    def _transaction(self):
        db = sqlite3.connect(self.path, timeout=10)
        try:
            db.execute("PRAGMA synchronous=FULL")
            db.execute("BEGIN IMMEDIATE")
            yield db
            db.commit()
        except BaseException:
            db.rollback()
            raise
        finally:
            db.close()

    def begin(self, key, *, context, baseline):
        eligibility = eligible_actions(context)
        allowed = eligibility["allowed"]
        if not allowed or baseline not in allowed:
            raise ValueError("repair_policy.action: no legal baseline/action")
        ctx = json.loads(_json(context))
        if len(_json(ctx)) > 32000 or not isinstance(ctx.get("workflow_id"), str) or not ctx["workflow_id"]:
            raise ValueError("repair_policy.context: bounded host context with workflow ID required")
        x = features(ctx)
        identity = canonical_sha256({"identity": self.identity, "key": key, "workflow": ctx["workflow_id"]})
        with self._transaction() as db:
            if db.execute("SELECT 1 FROM decisions WHERE id=? OR (workflow=? AND feedback IS NULL)", (identity, ctx["workflow_id"])).fetchone():
                raise ValueError("repair_policy.already_reserved: completed or interrupted action requires explicit task retry")
            stats = {name: json.loads(raw) for name, raw in db.execute("SELECT name,state FROM arms")}
            scores = {a: linucb_score(stats[a]["A"], stats[a]["b"], x, self.config["alpha"]) for a in allowed}
            recommended = max(allowed, key=lambda a: scores[a]["score"])
            probabilities = {a: 0. for a in allowed}
            mode = self.config["mode"]
            if mode in {"shadow", "rule"}:
                probabilities[baseline] = 1.
            elif mode == "random":
                probabilities = {a: 1. / len(allowed) for a in allowed}
            else:
                probabilities = {a: self.config["epsilon"] / len(allowed) for a in allowed}
                probabilities[recommended] += 1 - self.config["epsilon"]
            rng = random.Random(int(canonical_sha256({"seed": self.config["seed"], "id": identity}), 16))
            point, total, executed = rng.random(), 0., allowed[-1]
            for action in allowed:
                total += probabilities[action]
                if point < total:
                    executed = action
                    break
            body = {"id": identity, "key": key, "context": ctx, "features": x,
                    "eligible": allowed, "blocked": eligibility["blocked"], "scores": scores,
                    "recommended": recommended, "executed": executed, "propensities": probabilities,
                    "mode": mode, "policy_identity": canonical_sha256(self.identity),
                    "model_updates_before": sum(s["n"] for s in stats.values()),
                    "created_at": datetime.now(timezone.utc).isoformat(),
                    "authority": "strategy_selection_not_candidate_acceptance"}
            db.execute("INSERT INTO decisions VALUES (?, ?, ?, NULL)", (identity, ctx["workflow_id"], _json(body)))
            return body

    def finish(self, identity, *, label, cost, evidence):
        labels = {"progress": 1., "no_progress": 0., "regression": -1., "timeout": 0.,
                  "tool_error": None, "interrupted": None, "missing_evidence": None}
        if label not in labels:
            raise ValueError("repair_policy.feedback: unsupported host label")
        cost = _number(cost, "cost", high=1)
        base = labels[label]
        reward = None if base is None else max(-1., min(1., base - .1 * cost))
        feedback = {"label": label, "reward": reward, "cost": cost, "evidence": deepcopy(evidence),
                    "reward_scope": "bounded_host_progress_proxy_not_strict_success"}
        serialized = _json(feedback)
        with self._transaction() as db:
            row = db.execute("SELECT body,feedback FROM decisions WHERE id=?", (identity,)).fetchone()
            if not row:
                raise ValueError("repair_policy.feedback: unknown decision")
            if row[1] is not None:
                if row[1] != serialized:
                    raise ValueError("repair_policy.feedback_conflict: immutable completed feedback")
                return json.loads(row[1])
            decision = json.loads(row[0])
            if reward is not None:
                action, x = decision["executed"], decision["features"]
                state = json.loads(db.execute("SELECT state FROM arms WHERE name=?", (action,)).fetchone()[0])
                # Validate persisted state before updating it. Learning state is
                # trusted host storage, never a signature or proof trust root.
                linucb_score(state["A"], state["b"], x, self.config["alpha"])
                for i in range(len(x)):
                    state["b"][i] += reward * x[i]
                    for j in range(len(x)):
                        state["A"][i][j] += x[i] * x[j]
                state["n"] += 1
                db.execute("UPDATE arms SET state=? WHERE name=?", (_json(state), action))
            db.execute("UPDATE decisions SET feedback=? WHERE id=?", (serialized, identity))
        return feedback

    def summary(self):
        with self._transaction() as db:
            rows = db.execute("SELECT body,feedback FROM decisions ORDER BY rowid").fetchall()
            states = [json.loads(row[0]) for row in db.execute("SELECT state FROM arms")]
        return {"schema_version": VERSION, "identity": canonical_sha256(self.identity),
                "update_count": sum(s["n"] for s in states),
                "decisions": [{**json.loads(body), "feedback": json.loads(fb) if fb else None} for body, fb in rows],
                "authority": "strategy_selection_not_candidate_acceptance"}

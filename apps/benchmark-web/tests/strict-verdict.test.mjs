import assert from "node:assert/strict";
import test from "node:test";

async function implementation() {
  const sourceModule = await import("../app/lib/strictVerdict.ts").catch(() => null);
  assert.ok(sourceModule, "a display-only strict verdict transport guard must exist");
  return sourceModule;
}

function fixture() {
  return {
    state: "succeeded", execution_state: "succeeded", accepted: false,
    semantic_fidelity_passed: false, executability_proved: false, security_goal_proved: false,
    unified_verdict: {
      schema_version: "sylph-tr.strict-verdict/1.0", status: "accepted", accepted: true,
      proof_status: "verified", semantic_fidelity_passed: true,
      executability_proved: true, security_goal_proved: true,
      reason: "host verified this candidate", scope: "frozen_contract",
    },
  };
}

test("legacy true claims and a successful process cannot paint a strict success", async () => {
  const { workflowResultDisplay } = await implementation();
  const value = workflowResultDisplay({ state: "succeeded", accepted: true,
    semantic_fidelity_passed: true, executability_proved: true, security_goal_proved: true,
    verification: { status: "tool_error" } });
  assert.equal(value.status, "needs_revalidation");
  assert.equal(value.accepted, false);
  assert.equal(value.proof_status, "unverified");
  assert.equal(value.security_goal_proved, undefined);
});

test("a known current backend verdict takes precedence over legacy false fields", async () => {
  const { workflowResultDisplay } = await implementation();
  const value = workflowResultDisplay(fixture());
  assert.equal(value.status, "accepted");
  assert.equal(value.accepted, true);
  assert.equal(value.executability_proved, true);
});

test("missing and unknown verdict versions never downgrade to legacy acceptance", async () => {
  const { workflowResultDisplay } = await implementation();
  for (const version of [undefined, null, "sylph-tr.strict-verdict/0.9", "sylph-tr.strict-verdict/99.0"]) {
    const payload = fixture(); payload.accepted = true;
    payload.unified_verdict.schema_version = version;
    const value = workflowResultDisplay(payload);
    assert.equal(value.accepted, false);
    assert.equal(value.status, "needs_revalidation");
    assert.equal(value.semantic_fidelity_passed, undefined);
  }
});

test("contradictory, incomplete or malformed verdict transports fail closed", async () => {
  const { workflowResultDisplay } = await implementation();
  const variants = [null, [], {},
    { ...fixture().unified_verdict, status: "unknown" },
    { ...fixture().unified_verdict, status: "rejected" },
    { ...fixture().unified_verdict, accepted: false },
    { ...fixture().unified_verdict, accepted: "true" },
    { ...fixture().unified_verdict, executability_proved: false },
    { ...fixture().unified_verdict, security_goal_proved: undefined },
    { ...fixture().unified_verdict, scope: undefined },
  ];
  for (const verdict of variants) {
    assert.equal(workflowResultDisplay({ ...fixture(), unified_verdict: verdict }).accepted, false);
  }
});

test("awaiting review retains host proof information without granting strict acceptance", async () => {
  const { workflowResultDisplay } = await implementation();
  const payload = fixture();
  Object.assign(payload.unified_verdict, { status: "awaiting_fidelity", accepted: false, semantic_fidelity_passed: false });
  const value = workflowResultDisplay(payload);
  assert.equal(value.status, "awaiting_fidelity");
  assert.equal(value.accepted, false);
  assert.equal(value.executability_proved, true);
  assert.equal(value.security_goal_proved, true);
  assert.equal(value.semantic_fidelity_passed, false);
});

test("rejection stays rejection even when every individual endpoint is true", async () => {
  const { workflowResultDisplay } = await implementation();
  const payload = fixture(); payload.accepted = true;
  Object.assign(payload.unified_verdict, { status: "rejected", accepted: false, reason: "RAG isolation failed" });
  const value = workflowResultDisplay(payload);
  assert.equal(value.status, "rejected");
  assert.equal(value.accepted, false);
});

test("browser cached acceptance is not current evidence and invalidation preserves original data", async () => {
  const { invalidateCachedVerdict, workflowResultDisplay } = await implementation();
  const input = { ...fixture(), id: "existing-history-id", label: "old task" };
  const restored = invalidateCachedVerdict(input);
  assert.equal(restored.id, "existing-history-id");
  assert.equal(workflowResultDisplay(restored).accepted, false);
  assert.equal(workflowResultDisplay(input).accepted, true);
});

test("process completion and a new task have no implicit security success", async () => {
  const { workflowResultDisplay, executionResultDisplay } = await implementation();
  assert.equal(workflowResultDisplay(null).status, "pending");
  assert.equal(executionResultDisplay("succeeded").state, "completed");
  assert.equal(executionResultDisplay("accepted").state, "completed");
  assert.equal(executionResultDisplay("running").state, "running");
});

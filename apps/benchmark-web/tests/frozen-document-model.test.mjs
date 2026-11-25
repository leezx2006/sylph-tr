import assert from "node:assert/strict";
import test from "node:test";

// Dynamic import makes the missing production capability an explicit failing
// assertion in the initial red run, rather than silently omitting the tests.
async function implementation() {
  const sourceModule = await import("../app/lib/frozenDocumentModel.ts").catch(() => null);
  assert.ok(sourceModule, "frozen-model request preparation must exist");
  return sourceModule;
}

function fixture() {
  return {
    task_mode: "model_existing", natural_language: "Encrypt the notification.",
    requirement_environment: { protocol_id: "Notification" },
    fixed_semantic_action_plan: { protocol_id: "Notification", steps: [] },
    document_contract: { protocol_id: "Notification", task_mode: "model_existing" },
  };
}

test("frozen request preserves source and artifacts, disables every design path", async () => {
  const { parseFrozenDocumentModel, frozenDocumentModelRequest } = await implementation();
  const input = fixture();
  const frozen = parseFrozenDocumentModel(input);
  input.natural_language = "Attacker changed source";
  input.fixed_semantic_action_plan.steps.push({ arbitrary: true });
  const request = frozenDocumentModelRequest(frozen, 180);
  assert.equal(request.natural_language, "Encrypt the notification.");
  assert.deepEqual(request.fixed_semantic_action_plan.steps, []);
  assert.equal(request.task_mode, "model_existing");
  assert.equal(request.executable_operator_mode, false);
  assert.equal(request.operator_cegis_enabled, false);
  assert.equal(request.text_rag_enabled, false);
  assert.equal(request.proof_timeout_seconds, 180);
  assert.equal(request.provider, undefined);
  assert.equal(request.signature_goal_mode, undefined);
  request.fixed_semantic_action_plan.steps.push({ changed: true });
  assert.deepEqual(frozen.fixed_semantic_action_plan.steps, []);
});

test("import cannot smuggle design flags or omit the document contract", async () => {
  const { parseFrozenDocumentModel } = await implementation();
  for (const field of ["signature_goal", "signature_goal_mode", "executable_operator_mode", "provider", "semantic_fidelity_passed"]) {
    assert.throws(() => parseFrozenDocumentModel({ ...fixture(), [field]: true }));
  }
  const missing = fixture(); delete missing.document_contract;
  assert.throws(() => parseFrozenDocumentModel(missing));
  assert.throws(() => parseFrozenDocumentModel({ ...fixture(), task_mode: "synthesize_new" }));
});

test("invalid budgets cannot enter a frozen request", async () => {
  const { frozenDocumentModelRequest } = await implementation();
  for (const value of [0, 9, 86401, NaN, Infinity, 10.5]) {
    assert.throws(() => frozenDocumentModelRequest(fixture(), value));
  }
});

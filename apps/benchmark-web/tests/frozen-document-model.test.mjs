import assert from "node:assert/strict";
import test from "node:test";

// Dynamic import makes the missing production capability an explicit failing
// assertion in the initial red run, rather than silently omitting the tests.
async function implementation() {
  const module = await import("../app/lib/frozenDocumentModel.ts").catch(() => null);
  assert.ok(module, "frozen-model request preparation must exist");
  return module;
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

function reviewed(input = fixture()) {
  return {schema_version: "sylph-tr.requirement-clarification/1.0", review_kind: "protocol_requirement_outline",
    clarification_id: "a".repeat(24), status: "resolved_requires_fidelity_review", original_source: input.natural_language,
    generation_input: {...structuredClone(input), protocol_id: "Notification", layer1_output: {unresolved_items: []}}};
}

test("optional structured review binds to the same frozen input without authorizing generation", async () => {
  const {frozenDocumentModelRequest} = await implementation();
  const record = reviewed();
  const request = frozenDocumentModelRequest(fixture(), 180, record);
  assert.equal(request.clarification_id, "a".repeat(24));
  assert.deepEqual(request.fixed_semantic_action_plan, fixture().fixed_semantic_action_plan);
  assert.equal(request.layer1_output, undefined, "host reloads the reviewed bundle by ID");
  assert.equal(request.text_rag_enabled, false);
  assert.equal(request.operator_cegis_enabled, false);
  for (const field of ["natural_language", "requirement_environment", "fixed_semantic_action_plan", "document_contract", "task_mode"]) {
    const changed = reviewed();
    changed.generation_input[field] = typeof changed.generation_input[field] === "string" ? "changed" : {...changed.generation_input[field], changed: true};
    assert.throws(() => frozenDocumentModelRequest(fixture(), 180, changed), field);
  }
  assert.throws(() => frozenDocumentModelRequest(fixture(), 180, {...record, status: "needs_outline_confirmation"}));
});

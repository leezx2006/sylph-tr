import assert from "node:assert/strict";
import test from "node:test";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { createElement } from "react";
import { renderToStaticMarkup } from "react-dom/server";
import { loadSource } from "./helpers/render-source.mjs";

async function implementation() {
  const result = await import("../app/lib/requirementClarification.ts").catch(() => null);
  assert.ok(result, "source-bound clarification UI preparation is missing");
  return result;
}
const draft = () => ({ schema_version: "sylph-tr.requirement-clarification/1.0", clarification_id: "a".repeat(24),
  draft_sha256: "b".repeat(64), status: "needs_clarification", ready_to_resolve: true,
  fixed_requirements: [{ id: "signer", expected: "Alice" }], host_determined: [], blockers: [],
  questions: [{ id: "coverage", question: "Which fields are signed?", source_spans: [{ quote: "Alice signs" }],
    options: [{ id: "nonce", label: "Nonce only", value: ["nonce"] }, { id: "bound", label: "Also identities", value: ["nonce", "Alice", "Bob"] }] }] });
const resolution = () => ({ ...draft(), status: "resolved_requires_fidelity_review", accepted: false, semantic_fidelity_passed: false,
  generation_input: { natural_language: "Original source\nHuman clarification", protocol_id: "Signed", task_mode: "synthesize_new",
    document_contract: { schema_version: "sylph-tr.protocol-document-contract/1.0" } } });

test("confirmation requires all choices and an explicit click, never a default", async () => {
  const { clarificationResponse } = await implementation();
  assert.throws(() => clarificationResponse(draft(), {}, true));
  assert.throws(() => clarificationResponse(draft(), { coverage: "bound" }, false));
  assert.throws(() => clarificationResponse(draft(), { coverage: "invented" }, true));
  assert.throws(() => clarificationResponse(draft(), { coverage: "bound", signer: "Mallory" }, true));
  assert.deepEqual(clarificationResponse(draft(), { coverage: "bound" }, true).answers,
    [{ question_id: "coverage", option_id: "bound" }]);
});

test("blocked, stale and registered contexts cannot be applied as a new generation input", async () => {
  const { clarifiedWorkflowInput, clarificationResponse } = await implementation();
  assert.throws(() => clarificationResponse({ ...draft(), blockers: [{ id: "unsupported" }] }, { coverage: "bound" }, true));
  assert.throws(() => clarifiedWorkflowInput(draft(), "", ""));
  assert.throws(() => clarifiedWorkflowInput(resolution(), "changed source", ""));
  assert.throws(() => clarifiedWorkflowInput(resolution(), resolution().generation_input.natural_language, "registered"));
  const request = clarifiedWorkflowInput(resolution(), resolution().generation_input.natural_language, "");
  assert.equal(request.clarification_id, "a".repeat(24));
  assert.equal(request.document_contract.schema_version, "sylph-tr.protocol-document-contract/1.0");
  assert.equal(request.accepted, undefined);
  assert.equal(request.semantic_fidelity_passed, undefined);
});

test("rendered questions show fixed requirements, no preselection and pending-review boundary", async () => {
  await implementation();
  const filename = fileURLToPath(new URL("../app/components/RequirementClarification.tsx", import.meta.url));
  const { ClarificationQuestions } = loadSource(path.resolve(filename));
  const html = renderToStaticMarkup(createElement(ClarificationQuestions, { draft: draft(), choices: {}, onChoice() {}, disabled: false }));
  assert.match(html, /Which fields are signed/);
  assert.match(html, /Alice signs/);
  assert.match(html, /Alice/);
  assert.match(html, /保真审核/);
  assert.doesNotMatch(html, /checked=""/);
  assert.doesNotMatch(html, /select name="signer"/);
});

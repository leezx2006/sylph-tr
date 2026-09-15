import assert from "node:assert/strict";
import test from "node:test";

import { executionResultDisplay } from "../app/lib/strictVerdict.ts";

test("an exhausted search budget displays an unfinished conclusion, not process completion", () => {
  const display = executionResultDisplay("budget_exhausted");

  assert.equal(display.state, "budget_exhausted");
  assert.match(display.label ?? "", /搜索预算.*用尽/);
  assert.match(display.label ?? "", /未.*结论/);
});

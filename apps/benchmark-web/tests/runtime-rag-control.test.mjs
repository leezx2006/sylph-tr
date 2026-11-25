import test from 'node:test';
import assert from 'node:assert/strict';
import path from 'node:path';
import {loadSource} from './helpers/render-source.mjs';

globalThis.window = globalThis;
const {SylphApi} = loadSource(path.resolve('app/lib/api.ts'));

test('extraction uses an async receipt, reads its result and exposes backend cancellation', async () => {
  const original = globalThis.fetch;
  const calls = [];
  globalThis.fetch = async (url, init) => {
    calls.push({url, init});
    const body = String(url).endsWith('/cancel') ? {clarification_id: 'a'.repeat(24), status: 'cancelled'}
      : init.method === 'POST' ? {clarification_id: 'a'.repeat(24), state: 'queued', status: 'extracting'}
      : {clarification_id: 'a'.repeat(24), status: 'needs_outline_confirmation'};
    return new Response(JSON.stringify(body), {status: init.method === 'POST' ? 202 : 200});
  };
  try {
    const api = new SylphApi('http://backend.test');
    const receipt = await api.startRequirementExtraction({intent: 'extract_protocol_requirements'});
    assert.equal(calls[0].init.headers.Prefer, 'respond-async');
    assert.equal(calls[0].init.headers['X-Sylph-TR-Client'], 'benchmark-console');
    const final = await api.waitRequirementExtraction(receipt);
    assert.equal(final.status, 'needs_outline_confirmation');
    assert.equal('state' in final, false);
    assert.match(calls[1].url, /requirement-clarifications\/a{24}$/);
    assert.equal((await api.cancelRequirementExtraction(receipt.clarification_id)).status, 'cancelled');
    assert.match(calls[2].url, /requirement-clarifications\/a{24}\/cancel$/);
  } finally {globalThis.fetch = original;}
});

test('aborting a poll suppresses its already in-flight response', async () => {
  const api = new SylphApi('http://backend.test');
  const controller = new AbortController();
  let resolveResponse;
  const late = new Promise(resolve => {resolveResponse = resolve;});
  const updates = [];
  const result = api.poll(() => late, {signal: controller.signal, onUpdate: row => updates.push(row)});
  controller.abort();
  resolveResponse({state: 'succeeded'});
  await assert.rejects(result, error => error.name === 'AbortError');
  assert.deepEqual(updates, []);
});

test('extraction polling abort propagates to the in-flight HTTP read and preserves explicit backend cancel', async t => {
  const controller = new AbortController();
  let started;
  const ready = new Promise(resolve => {started = resolve;});
  const calls = [];
  t.mock.method(globalThis, 'fetch', async (url, init) => {
    calls.push({url, init});
    if (String(url).endsWith('/cancel')) return Response.json({status: 'cancelled'});
    started();
    return new Promise((_resolve, reject) => init.signal.addEventListener('abort', () => reject(init.signal.reason), {once: true}));
  });
  const api = new SylphApi('http://controlled-backend.test');
  const pending = api.waitRequirementExtraction({clarification_id: 'a'.repeat(24)}, undefined, controller.signal);
  await ready;
  controller.abort();
  await assert.rejects(pending, error => error.name === 'AbortError');
  assert.equal(calls.length, 1);
  assert.equal(calls[0].init.signal.aborted, true);
  await api.cancelRequirementExtraction('a'.repeat(24));
  assert.equal(calls.length, 2);
  assert.match(calls[1].url, /\/cancel$/);
  assert.equal(calls[1].init.signal.aborted, false);
});

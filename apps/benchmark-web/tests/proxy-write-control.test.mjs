import assert from 'node:assert/strict';
import test from 'node:test';
import { GET, POST } from '../app/api/sylph/[...path]/route.ts';

const origin = 'http://127.0.0.1:3000';
const context = {params: Promise.resolve({path: ['api', 'generation-workflows']})};

function configure(t, changes = {}) {
  const values = {
    SYLPH_TR_PROXY_AUTH_MODE: 'local',
    SYLPH_TR_CONSOLE_TOKEN: 'synthetic-backend-token',
    SYLPH_TR_BACKEND_URL: 'http://127.0.0.1:8788',
    SYLPH_TR_PROXY_TIMEOUT_MS: '180000',
    ...changes,
  };
  for (const [name, value] of Object.entries(values)) {
    const old = process.env[name];
    if (value === undefined) delete process.env[name]; else process.env[name] = value;
    t.after(() => old === undefined ? delete process.env[name] : process.env[name] = old);
  }
}

function write(headers = {}, options = {}) {
  const combined = {origin,
    'content-type': 'application/json', 'sec-fetch-site': 'same-origin', ...headers};
  for (const name of Object.keys(combined)) if (combined[name] === undefined) delete combined[name];
  return new Request(`${origin}/api/sylph/api/generation-workflows`, {
    method: 'POST', headers: combined, body: '{}', ...options,
  });
}

for (const [name, headers, status, code] of [
  ['same-site different port', {origin: 'http://127.0.0.1:4000', 'sec-fetch-site': 'same-site'}, 403, 'same_origin_required'],
  ['cross-site origin', {origin: 'https://attacker.example', 'sec-fetch-site': 'cross-site'}, 403, 'same_origin_required'],
  ['null origin', {origin: 'null'}, 403, 'same_origin_required'],
  ['missing origin', {origin: undefined}, 403, 'same_origin_required'],
  ['conflicting fetch metadata', {'sec-fetch-site': 'cross-site'}, 403, 'same_origin_required'],
  ['same-site metadata', {'sec-fetch-site': 'same-site'}, 403, 'same_origin_required'],
  ['navigation', {'sec-fetch-mode': 'navigate'}, 403, 'same_origin_required'],
  ['no-cors', {'sec-fetch-mode': 'no-cors'}, 403, 'same_origin_required'],
  ['form', {'content-type': 'application/x-www-form-urlencoded'}, 415, 'json_content_type_required'],
  ['plain text', {'content-type': 'text/plain'}, 415, 'json_content_type_required'],
  ['binary', {'content-type': 'application/octet-stream'}, 415, 'json_content_type_required'],
  ['missing content type', {'content-type': undefined}, 415, 'json_content_type_required'],
]) {
  test(`local proxy rejects ${name} before injecting backend authority`, async t => {
    configure(t);
    t.mock.method(globalThis, 'fetch', () => assert.fail('forbidden backend call'));
    const response = await POST(write(headers), context);
    assert.equal(response.status, status);
    assert.equal((await response.json()).error, code);
  });
}

for (const headers of [{}, {'sec-fetch-site': undefined}, {'content-type': 'application/json; charset=utf-8'}]) {
  test(`same-origin JSON write accepts ${JSON.stringify(headers)}`, async t => {
    configure(t);
    let observed;
    t.mock.method(globalThis, 'fetch', async (target, init) => {
      observed = {target: String(target), init};
      return Response.json({state: 'queued'}, {status: 202, headers: {location: '/api/generation-workflows/job-1'}});
    });
    const response = await POST(write({...headers, authorization: 'Bearer browser-token', prefer: 'respond-async'}), context);
    assert.equal(response.status, 202);
    assert.equal(response.headers.get('location'), '/api/sylph/api/generation-workflows/job-1');
    assert.equal(observed.init.headers.get('authorization'), 'Bearer synthetic-backend-token');
    assert.equal(observed.init.headers.get('prefer'), 'respond-async');
    assert.ok(observed.init.signal instanceof AbortSignal);
    assert.equal(observed.init.signal.aborted, false);
    assert.equal(observed.init.redirect, 'manual');
  });
}

test('platform-authenticated writes still require same origin', async t => {
  configure(t, {SYLPH_TR_LOCAL_SESSION_TOKEN: '', SYLPH_TR_PROXY_AUTH_MODE: 'platform'});
  t.mock.method(globalThis, 'fetch', () => assert.fail('forbidden backend call'));
  const response = await POST(write({origin: 'http://127.0.0.1:4000', 'oai-authenticated-user-id': 'synthetic-user'}), context);
  assert.equal(response.status, 403);
});

test('unmodified default timeout and read-only GET remain usable', async t => {
  configure(t, {SYLPH_TR_PROXY_TIMEOUT_MS: undefined});
  t.mock.method(globalThis, 'fetch', async () => Response.json({ok: true}));
  const response = await GET(new Request(`${origin}/api/sylph/api/history`), {params: Promise.resolve({path: ['api', 'history']})});
  assert.equal(response.status, 200);
});

for (const value of ['', '0', '-1', '1.5', '600001', 'Infinity', 'wrong']) {
  test(`invalid proxy timeout ${JSON.stringify(value)} fails before backend execution`, async t => {
    configure(t, {SYLPH_TR_PROXY_TIMEOUT_MS: value});
    t.mock.method(globalThis, 'fetch', () => assert.fail('forbidden backend call'));
    const response = await POST(write(), context);
    assert.equal(response.status, 503);
    assert.equal((await response.json()).error, 'invalid_proxy_timeout');
  });
}

test('request abort reaches in-flight fetch without issuing background task cancellation', async t => {
  configure(t);
  const controller = new AbortController();
  let calls = 0;
  let started;
  const ready = new Promise(resolve => { started = resolve; });
  t.mock.method(globalThis, 'fetch', async (_target, init) => {
    calls += 1;
    started();
    return new Promise((_resolve, reject) => init.signal.addEventListener('abort', () => reject(init.signal.reason), {once: true}));
  });
  const pending = POST(write({}, {signal: controller.signal}), context);
  await ready;
  controller.abort();
  const response = await pending;
  assert.equal(response.status, 499);
  assert.equal((await response.json()).error, 'client_request_cancelled');
  assert.equal(calls, 1);
});

test('already-aborted request cannot start an upstream write', async t => {
  configure(t);
  t.mock.method(globalThis, 'fetch', () => assert.fail('forbidden backend call'));
  const controller = new AbortController();
  controller.abort();
  const response = await POST(write({}, {signal: controller.signal}), context);
  assert.equal(response.status, 499);
});

test('deadline aborts upstream fetch and returns a distinct timeout', async t => {
  configure(t, {SYLPH_TR_PROXY_TIMEOUT_MS: '10'});
  t.mock.method(globalThis, 'fetch', async (_target, init) => new Promise((_resolve, reject) => {
    init.signal.addEventListener('abort', () => reject(init.signal.reason), {once: true});
  }));
  const response = await POST(write(), context);
  assert.equal(response.status, 504);
  assert.equal((await response.json()).error, 'backend_timeout');
});

test('deadline also cancels a stalled response body after async task submission', async t => {
  configure(t, {SYLPH_TR_PROXY_TIMEOUT_MS: '10'});
  let cancelled = false;
  let calls = 0;
  t.mock.method(globalThis, 'fetch', async () => {
    calls += 1;
    return new Response(new ReadableStream({cancel() {cancelled = true;}}), {status: 202});
  });
  const response = await POST(write({prefer: 'respond-async'}), context);
  assert.equal(response.status, 504);
  assert.equal(cancelled, true);
  assert.equal(calls, 1, 'HTTP timeout must not implicitly cancel or retry the persisted job');
});

test('explicit task cancellation remains a normal same-origin POST', async t => {
  configure(t);
  let target;
  t.mock.method(globalThis, 'fetch', async value => {target = String(value); return Response.json({state: 'cancelling'});});
  const response = await POST(write(), {params: Promise.resolve({path: ['api', 'generation-workflows', 'job-1', 'cancel']})});
  assert.equal(response.status, 200);
  assert.match(target, /\/job-1\/cancel$/);
});

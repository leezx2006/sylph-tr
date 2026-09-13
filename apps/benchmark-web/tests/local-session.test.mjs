import assert from 'node:assert/strict';
import { test } from 'node:test';
import { GET, POST } from '../app/api/sylph/[...path]/route.ts';

const origin = 'http://127.0.0.1:3000';
const context = { params: Promise.resolve({ path: ['local-session'] }) };
const defaults = {
  SYLPH_TR_LOCAL_AUTO_LOGIN: '1',
  SYLPH_TR_PROXY_AUTH_MODE: 'local',
  SYLPH_TR_LOCAL_SESSION_TOKEN: 'test-browser-secret',
  SYLPH_TR_CONSOLE_TOKEN: 'test-backend-secret',
  SYLPH_TR_CONSOLE_TOKEN_FILE: '',
  SYLPH_TR_BACKEND_URL: 'http://127.0.0.1:8788',
};

function configure(t, changes = {}) {
  for (const [key, value] of Object.entries({ ...defaults, ...changes })) {
    const old = process.env[key];
    process.env[key] = value;
    t.after(() => old === undefined ? delete process.env[key] : process.env[key] = old);
  }
}

function login({ url = origin, headers = {}, body = { automatic: true } } = {}) {
  return POST(new Request(`${url}/api/sylph/local-session`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json', Origin: url, 'Sec-Fetch-Site': 'same-origin', ...headers },
    body: JSON.stringify(body),
  }), context);
}

test('same-origin local bootstrap issues an HttpOnly session, without disclosing tokens in JSON', async t => {
  configure(t);
  const response = await login();
  assert.equal(response.status, 200);
  assert.deepEqual(await response.json(), { authenticated: true });
  assert.match(response.headers.get('set-cookie'), /HttpOnly; SameSite=Strict; Path=\//);
  assert.equal(response.headers.get('cache-control'), 'no-store');
});

test('session inspection never grants a session and reports an existing cookie correctly', async t => {
  configure(t);
  const response = await GET(new Request(`${origin}/api/sylph/local-session`), context);
  assert.equal(response.status, 200);
  assert.deepEqual(await response.json(), { authenticated: false, automatic_available: true });
  assert.equal(response.headers.get('set-cookie'), null);
  const authenticated = await GET(new Request(`${origin}/api/sylph/local-session`, {
    headers: { Cookie: 'sylph_local_session=test-browser-secret' },
  }), context);
  assert.equal((await authenticated.json()).authenticated, true);
});

test('the local development proxy may forward the same loopback host, but not another host', async t => {
  configure(t);
  assert.equal((await login({ headers: { 'X-Forwarded-Host': '127.0.0.1:3000' } })).status, 200);
  assert.equal((await login({ headers: { 'X-Forwarded-Host': '127.0.0.1:4000' } })).status, 403);
});

for (const [name, options, env] of [
  ['disabled by default', {}, { SYLPH_TR_LOCAL_AUTO_LOGIN: '' }],
  ['hosted mode', {}, { SYLPH_TR_PROXY_AUTH_MODE: 'platform' }],
  ['non-loopback host', { url: 'http://192.168.1.10:3000' }, {}],
  ['DNS rebinding host', { url: 'http://attacker.example:3000' }, {}],
  ['foreign backend', {}, { SYLPH_TR_BACKEND_URL: 'https://backend.example' }],
  ['missing backend secret', {}, { SYLPH_TR_CONSOLE_TOKEN: '' }],
  ['missing session secret', {}, { SYLPH_TR_LOCAL_SESSION_TOKEN: '' }],
  ['cross-site origin', { headers: { Origin: 'https://attacker.example' } }, {}],
  ['different local port', { headers: { Origin: 'http://127.0.0.1:4000' } }, {}],
  ['missing origin', { headers: { Origin: '' } }, {}],
  ['cross-site fetch metadata', { headers: { 'Sec-Fetch-Site': 'cross-site' } }, {}],
  ['missing fetch metadata', { headers: { 'Sec-Fetch-Site': '' } }, {}],
  ['forwarded request', { headers: { Forwarded: 'host=example.com' } }, {}],
  ['forwarded host', { headers: { 'X-Forwarded-Host': 'example.com' } }, {}],
]) {
  test(`automatic login rejects ${name}`, async t => {
    configure(t, env);
    const response = await login(options);
    assert.ok(response.status >= 400, `unexpected status ${response.status}`);
    assert.equal(response.headers.get('set-cookie'), null);
  });
}

test('explicit token login remains usable when automatic login is disabled', async t => {
  configure(t, { SYLPH_TR_LOCAL_AUTO_LOGIN: '' });
  assert.equal((await login({ body: { token: 'test-browser-secret' } })).status, 200);
  assert.equal((await login({ body: { token: 'wrong' } })).status, 401);
});

test('automatic login does not make proxy API requests anonymous', async t => {
  configure(t);
  const response = await GET(new Request(`${origin}/api/sylph/api/history`), {
    params: Promise.resolve({ path: ['api', 'history'] }),
  });
  assert.equal(response.status, 401);
});

for (const url of ['http://localhost:3000', 'http://[::1]:3000', 'https://localhost:3000']) {
  test(`loopback alias ${url} supports automatic sessions`, async t => {
    configure(t);
    const response = await login({ url });
    assert.equal(response.status, 200);
    if (url.startsWith('https:')) assert.match(response.headers.get('set-cookie'), /; Secure$/);
  });
}

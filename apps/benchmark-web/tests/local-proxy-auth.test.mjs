import assert from 'node:assert/strict';
import test from 'node:test';
import { GET, POST } from '../app/api/sylph/[...path]/route.ts';

test('local proxy requires a session secret even if anonymous legacy flag is set', async () => {
  process.env.SYLPH_TR_LOCAL_SESSION_TOKEN = 'a'.repeat(64);
  process.env.SYLPH_TR_PROXY_ALLOW_ANONYMOUS = '1';
  const context = {params: Promise.resolve({path: ['api', 'runtime-identity']})};
  const response = await GET(new Request('http://127.0.0.1:3000/api/sylph/api/runtime-identity'), context);
  assert.equal(response.status, 401);
});

test('session login rejects wrong credential and accepts only exact local token', async () => {
  process.env.SYLPH_TR_LOCAL_SESSION_TOKEN = 'b'.repeat(64);
  const context = {params: Promise.resolve({path: ['local-session']})};
  const login = token => POST(new Request('http://127.0.0.1:3000/api/sylph/local-session', {
    method: 'POST', headers: {'Content-Type': 'application/json', Origin: 'http://127.0.0.1:3000'}, body: JSON.stringify({token})
  }), context);
  assert.equal((await login('wrong')).status, 401);
  const accepted = await login('b'.repeat(64));
  assert.equal(accepted.status, 200);
  assert.match(accepted.headers.get('set-cookie'), /HttpOnly/);
  assert.match(accepted.headers.get('set-cookie'), /SameSite=Strict/);
});

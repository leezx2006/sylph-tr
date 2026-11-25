import assert from 'node:assert/strict';
import {mkdtempSync,writeFileSync,rmSync} from 'node:fs';
import {tmpdir} from 'node:os';
import {join} from 'node:path';
import test from 'node:test';
import { GET } from '../app/api/sylph/[...path]/route.ts';
import { localProxyVars } from '../build/local-proxy-vars.ts';
const context={params:Promise.resolve({path:['api','history']})};
function configure(t,values={}){
  for(const[key,value]of Object.entries({SYLPH_TR_PROXY_AUTH_MODE:'local',SYLPH_TR_BACKEND_URL:'http://127.0.0.1:8788',SYLPH_TR_CONSOLE_TOKEN:'',SYLPH_TR_CONSOLE_TOKEN_FILE:'',...values})){
    const old=process.env[key];process.env[key]=value;t.after(()=>old===undefined?delete process.env[key]:process.env[key]=old);
  }
}
function tokenFile(t){
  const dir=mkdtempSync(join(tmpdir(),'sylph-no-login-')),file=join(dir,'synthetic-token.txt');
  writeFileSync(file,' synthetic-server-token\n');t.after(()=>rmSync(dir,{recursive:true,force:true}));return file;
}
test('missing server token gives configuration failure instead of browser login',async t=>{
  configure(t,{SYLPH_TR_PROXY_ALLOW_ANONYMOUS:'1'});t.mock.method(globalThis,'fetch',()=>assert.fail('no credential must not reach backend'));
  const response=await GET(new Request('http://localhost/api/sylph/api/history'),context);
  assert.equal(response.status,503);assert.equal((await response.json()).error,'backend_token_unconfigured');
});
test('server token file suffices; browser authorization and cookie never reach backend',async t=>{
  configure(t,{SYLPH_TR_CONSOLE_TOKEN_FILE:tokenFile(t)});
  t.mock.method(globalThis,'fetch',async(_url,init)=>{
    assert.equal(init.headers.get('authorization'),'Bearer synthetic-server-token');assert.equal(init.headers.get('cookie'),null);return Response.json({items:[]});
  });
  const response=await GET(new Request('http://localhost/api/sylph/api/history',{headers:{authorization:'Bearer browser-token',cookie:'sylph_local_session=old-cookie'}}),context);
  assert.equal(response.status,200);assert.deepEqual(await response.json(),{items:[]});assert.equal(response.headers.get('set-cookie'),null);
});
test('unreadable token file fails without exposing local path',async t=>{
  configure(t,{SYLPH_TR_CONSOLE_TOKEN_FILE:'Z:/not-present/private-token'});t.mock.method(globalThis,'fetch',()=>assert.fail('missing file must not reach backend'));
  const response=await GET(new Request('http://localhost/api/sylph/api/history'),context);
  assert.equal(response.status,503);assert.doesNotMatch(await response.text(),/private-token|Z:\//);
});
test('development Worker loads server-side token file without old session bindings',t=>{
  assert.deepEqual(localProxyVars('serve',{SYLPH_TR_CONSOLE_TOKEN_FILE:tokenFile(t),SYLPH_TR_LOCAL_SESSION_TOKEN:'obsolete',SYLPH_TR_LOCAL_AUTO_LOGIN:'1'}),
    {SYLPH_TR_CONSOLE_TOKEN:'synthetic-server-token',SYLPH_TR_BACKEND_URL:'http://127.0.0.1:8788',SYLPH_TR_PROXY_AUTH_MODE:'local'});
});
test('direct server token takes precedence over file',t=>{
  assert.equal(localProxyVars('serve',{SYLPH_TR_CONSOLE_TOKEN:' direct-token ',SYLPH_TR_CONSOLE_TOKEN_FILE:tokenFile(t)}).SYLPH_TR_CONSOLE_TOKEN,'direct-token');
});
test('production build never serializes local token bindings',t=>{
  assert.deepEqual(localProxyVars('build',{SYLPH_TR_CONSOLE_TOKEN:'synthetic-server-token',SYLPH_TR_CONSOLE_TOKEN_FILE:tokenFile(t)}),{});
});
test('development retains missing-token error, explicit platform mode and timeout',()=>{
  const vars=localProxyVars('serve',{SYLPH_TR_CONSOLE_TOKEN_FILE:'Z:/not-present',SYLPH_TR_PROXY_AUTH_MODE:'platform',SYLPH_TR_PROXY_TIMEOUT_MS:'10'});
  assert.equal(vars.SYLPH_TR_CONSOLE_TOKEN,'');assert.equal(vars.SYLPH_TR_PROXY_AUTH_MODE,'platform');assert.equal(vars.SYLPH_TR_PROXY_TIMEOUT_MS,'10');
});

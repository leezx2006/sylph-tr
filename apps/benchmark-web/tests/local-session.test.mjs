import assert from 'node:assert/strict';
import { test } from 'node:test';
import { GET, POST } from '../app/api/sylph/[...path]/route.ts';
const origin='http://127.0.0.1:3000';
const context={params:Promise.resolve({path:['api','history']})};
function configure(t,changes={}){
  const defaults={SYLPH_TR_PROXY_AUTH_MODE:'local',SYLPH_TR_CONSOLE_TOKEN:'test-backend-secret',SYLPH_TR_CONSOLE_TOKEN_FILE:'',
    SYLPH_TR_BACKEND_URL:'http://127.0.0.1:8788',SYLPH_TR_LOCAL_SESSION_TOKEN:'',SYLPH_TR_LOCAL_AUTO_LOGIN:''};
  for(const [key,value] of Object.entries({...defaults,...changes})){
    const old=process.env[key];if(value===undefined)delete process.env[key];else process.env[key]=value;
    t.after(()=>old===undefined?delete process.env[key]:process.env[key]=old);
  }
}
function history({url=origin,headers={}}={}){return GET(new Request(`${url}/api/sylph/api/history`,{headers}),context);}
function allowBackend(t){t.mock.method(globalThis,'fetch',async(_url,init)=>{
  assert.equal(init.headers.get('authorization'),'Bearer test-backend-secret');assert.equal(init.headers.get('cookie'),null);
  return Response.json({items:[]});
});}
test('local page connects without login, cookie or automatic bootstrap',async t=>{
  configure(t);allowBackend(t);const response=await history();
  assert.equal(response.status,200);assert.deepEqual(await response.json(),{items:[]});
  assert.equal(response.headers.get('set-cookie'),null);assert.equal(response.headers.get('cache-control'),'no-store');
});
test('unset mode defaults to loopback-only access',async t=>{
  configure(t,{SYLPH_TR_PROXY_AUTH_MODE:undefined});allowBackend(t);
  assert.equal((await history()).status,200);assert.equal((await history({url:'http://remote.example'})).status,403);
});
test('old session cookie and automatic login setting do not control local access',async t=>{
  configure(t,{SYLPH_TR_LOCAL_SESSION_TOKEN:'old-secret',SYLPH_TR_LOCAL_AUTO_LOGIN:'1'});allowBackend(t);
  for(const headers of [{},{cookie:'sylph_local_session=wrong'},{cookie:'sylph_local_session=old-secret'}])assert.equal((await history({headers})).status,200);
});
for(const [method,payload] of [['GET',undefined],['POST',{automatic:true}],['POST',{token:'old-secret'}],['POST',{token:'wrong'}]]){
  test(`retired session endpoint ${method} ${JSON.stringify(payload)} cannot establish login`,async t=>{
    configure(t,{SYLPH_TR_LOCAL_SESSION_TOKEN:'old-secret'});
    t.mock.method(globalThis,'fetch',()=>assert.fail('retired endpoint must not reach backend'));
    const response=await(method==='GET'?GET:POST)(new Request(`${origin}/api/sylph/local-session`,{
      method,...(payload?{body:JSON.stringify(payload),headers:{origin,'content-type':'application/json'}}:{}),
    }),{params:Promise.resolve({path:['local-session']})});
    assert.equal(response.status,410);assert.equal((await response.json()).error,'frontend_login_removed');assert.equal(response.headers.get('set-cookie'),null);
  });
}
for(const[name,options,env]of[
  ['non-loopback host',{url:'http://192.168.1.10:3000'},{}],
  ['DNS rebinding host',{url:'http://attacker.example:3000'},{}],
  ['foreign backend',{}, {SYLPH_TR_BACKEND_URL:'https://backend.example'}],
  ['backend URL credentials',{}, {SYLPH_TR_BACKEND_URL:'http://user:password@localhost:8788'}],
  ['invalid backend URL',{}, {SYLPH_TR_BACKEND_URL:'invalid-url'}],
  ['non-HTTP backend',{}, {SYLPH_TR_BACKEND_URL:'file:///localhost/private'}],
  ['platform identity absent',{}, {SYLPH_TR_PROXY_AUTH_MODE:'platform'}],
  ['platform identity empty',{headers:{'oai-authenticated-user-id':' '}}, {SYLPH_TR_PROXY_AUTH_MODE:'platform'}],
  ['unknown mode',{}, {SYLPH_TR_PROXY_AUTH_MODE:'anonymous'}],
  ['blank mode',{}, {SYLPH_TR_PROXY_AUTH_MODE:''}],
  ['cross-site origin',{headers:{origin:'https://attacker.example'}},{}],
  ['different local port',{headers:{origin:'http://127.0.0.1:4000'}},{}],
  ['null origin',{headers:{origin:'null'}},{}],
  ['cross-site metadata',{headers:{'sec-fetch-site':'cross-site'}},{}],
  ['same-site metadata',{headers:{'sec-fetch-site':'same-site'}},{}],
  ['forwarded request',{headers:{forwarded:'host=example.com'}},{}],
  ['forwarded client',{headers:{'x-forwarded-for':'127.0.0.1'}},{}],
  ['forwarded host',{headers:{'x-forwarded-host':'example.com'}},{}],
  ['forwarded local port',{headers:{'x-forwarded-host':'127.0.0.1:4000'}},{}],
])test(`local proxy denies ${name} before forwarding backend credentials`,async t=>{
  configure(t,env);t.mock.method(globalThis,'fetch',()=>assert.fail('forbidden backend call'));
  const response=await history(options);assert.equal(response.status,403);assert.equal((await response.json()).error,'proxy_access_denied');
});
test('old cookie cannot authorize a remote host',async t=>{
  configure(t,{SYLPH_TR_LOCAL_SESSION_TOKEN:'old-secret'});t.mock.method(globalThis,'fetch',()=>assert.fail('forbidden backend call'));
  assert.equal((await history({url:'http://remote.example',headers:{cookie:'sylph_local_session=old-secret'}})).status,403);
});
for(const url of ['http://127.0.0.1:3000','http://localhost:3000','http://[::1]:3000','https://localhost:3000'])test(`loopback ${url} connects without cookie`,async t=>{
  configure(t);allowBackend(t);assert.equal((await history({url})).status,200);
});
test('local Worker may repeat the original loopback host',async t=>{
  configure(t);allowBackend(t);assert.equal((await history({headers:{'x-forwarded-host':'127.0.0.1:3000','sec-fetch-site':'same-origin'}})).status,200);
});
test('hosted mode retains trusted platform identity requirement',async t=>{
  configure(t,{SYLPH_TR_PROXY_AUTH_MODE:'platform',SYLPH_TR_BACKEND_URL:'https://backend.example'});allowBackend(t);
  assert.equal((await history({url:'https://workspace.example',headers:{'oai-authenticated-user-id':'trusted-user'}})).status,200);
});

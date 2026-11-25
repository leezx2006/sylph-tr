import test from 'node:test';
import assert from 'node:assert/strict';
import {mkdtemp, mkdir, writeFile, rm} from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import {pathToFileURL} from 'node:url';
import {normalizeStaticCache, startConsole} from '../../../tools/environment/start_node_console.mjs';

test('cache normalization preserves assets and refuses aliases; hidden build metadata stays private',()=>{
  const asset = {value:'actual asset'};
  const cache=normalizeStaticCache({entries:new Map([['/assets\\app.js',asset],['/.vite\\manifest.json',{}]])});
  assert.equal(cache.entries.get('/assets/app.js'),asset);
  assert.equal(cache.entries.size,1);
  assert.throws(()=>normalizeStaticCache({entries:new Map([['/a\\b',{}],['/a/b',{}]])}),/Ambiguous/);
});

test('actual production server serves nested JS and CSS with matching MIME and bytes',async()=>{
  const root=await mkdtemp(path.join(os.tmpdir(),'sylph-production-console-'));
  let running;
  try {
    await mkdir(path.join(root,'dist/client/assets'),{recursive:true});
    await mkdir(path.join(root,'dist/client/.vite'),{recursive:true});
    await mkdir(path.join(root,'dist/server'),{recursive:true});
    await writeFile(path.join(root,'package.json'),'{"type":"module"}');
    await writeFile(path.join(root,'dist/client/assets/app.js'),'globalThis.fixtureLoaded=true;');
    await writeFile(path.join(root,'dist/client/assets/app.css'),'body{color:black}');
    await writeFile(path.join(root,'dist/client/.vite/manifest.json'),'private build manifest');
    await writeFile(path.join(root,'dist/server/index.js'), 'export default {fetch(){return new Response("Not Found",{status:404})}};');
    // Keep the actual local dependency resolver; only the candidate build is a
    // tiny fixture. No model, backend or protocol result is substituted.
    const web=path.resolve(import.meta.dirname,'..');
    const production=path.join(web,'node_modules/vinext/dist/server/prod-server.js');
    const {StaticFileCache}=await import(pathToFileURL(path.join(path.dirname(production),'static-file-cache.js')).href);
    const original=StaticFileCache.create;
    const {startProdServer}=await import(pathToFileURL(production).href);
    StaticFileCache.create=async function(...args){return normalizeStaticCache(await original.apply(this,args));};
    try { running=await startProdServer({port:0,host:'127.0.0.1',outDir:path.join(root,'dist')}); }
    finally { StaticFileCache.create=original; }
    const port=running.server.address().port;
    for(const [file,mime,bytes] of [['app.js','application/javascript','globalThis.fixtureLoaded=true;'],['app.css','text/css','body{color:black}']]) {
      const response=await fetch(`http://127.0.0.1:${port}/assets/${file}`);
      assert.equal(response.status,200);
      assert.match(response.headers.get('content-type'),new RegExp(mime));
      assert.equal(await response.text(),bytes);
    }
    assert.equal((await fetch(`http://127.0.0.1:${port}/.vite/manifest.json`)).status,404);
    await assert.rejects(()=>startConsole({web,port:3000,host:'0.0.0.0'}),/loopback/);
  } finally {
    if(running) { running.server.closeAllConnections(); await new Promise(resolve=>running.server.close(resolve)); }
    // Only the fixed mkdtemp directory, confined to this test's OS temp root.
    assert.ok(root.startsWith(path.join(os.tmpdir(),'sylph-production-console-')));
    await rm(root,{recursive:true,force:true});
  }
});

import assert from 'node:assert/strict';
import path from 'node:path';
import {createRequire} from 'node:module';
import {readFileSync,mkdirSync,writeFileSync} from 'node:fs';
import {createHash} from 'node:crypto';
import {createServer} from 'vite';
import react from '@vitejs/plugin-react';
const app=path.resolve(import.meta.dirname,'..'),out=path.resolve(process.env.SYLPH_UI_EVIDENCE);
const fixtureText=readFileSync(process.env.SYLPH_UI_FIXTURE,'utf8'),fixture=JSON.parse(fixtureText);
const sourceRoot=path.resolve(process.env.SYLPH_UI_SOURCE_ROOT || app);
const {chromium}=createRequire(import.meta.url)(process.env.SYLPH_PLAYWRIGHT_PATH);
const server=await createServer({configFile:false,root:path.join(app,'tests/fixtures/alignment'),plugins:[react(),{
  name:'offline-contract',configureServer(s){s.middlewares.use('/fixture',(_req,res)=>{res.setHeader('Content-Type','application/json');res.end(fixtureText);});}}],
  define:{'process.env.NEXT_PUBLIC_BENCHMARK_API_URL':JSON.stringify('/api/sylph')},
  resolve:{alias:{'@':sourceRoot,react:path.join(app,'node_modules/react'),'react-dom':path.join(app,'node_modules/react-dom')}},
  server:{host:'127.0.0.1',port:0,fs:{allow:[app,sourceRoot]}}});
await server.listen();
const browser=await chromium.launch({executablePath:process.env.SYLPH_CHROME_PATH,headless:true});
const origin=`http://127.0.0.1:${server.httpServer.address().port}`,checks=[],requests=[];
mkdirSync(out,{recursive:true});
console.log(JSON.stringify({sourceRoot,browser:browser.version(),origin,fixture_sha256:createHash('sha256').update(fixtureText).digest('hex')}));
async function check(name,fn){try{await fn();checks.push({name,passed:true});}catch(e){checks.push({name,passed:false,error:String(e)});}}
async function pageFor(initial,{pollTerminal=false,slowRestore=false,blockedStorage=false,workflowReadError=false}={}){
  const context=await browser.newContext({viewport:{width:1280,height:960},acceptDownloads:true});
  const page=await context.newPage();page.setDefaultTimeout(3000);
  if(blockedStorage)await page.addInitScript(()=>{
    for(const name of ['getItem','setItem'])Object.defineProperty(Storage.prototype,name,{configurable:true,value(){throw new DOMException('storage blocked by browser fixture','SecurityError');}});
  });
  let state=initial,reads=0;
  const id='a'.repeat(24),second='b'.repeat(24);
  const jobFor=(key,jobId=id)=>({...structuredClone(fixture.states[key]),workflow_id:jobId,
    input:{...fixture.states[key].input,natural_language:jobId===second?'Second task source must remain visible.':fixture.states[key].input.natural_language}});
  await page.route('**/*',async route=>{
    const request=route.request(),url=new URL(request.url());
    if(url.origin!==origin){await route.abort();return;}
    if(!url.pathname.startsWith('/api/sylph/')){await route.continue();return;}
    const endpoint=url.pathname.slice('/api/sylph'.length),method=request.method();
    requests.push({endpoint,method,body:request.postData()});
    const reply=(value,status=200)=>route.fulfill({status,contentType:'application/json',body:JSON.stringify(value)});
    if(endpoint==='/api/health')return reply({schema_version:'2.5',status:'degraded',checked_at:'2026-10-20',checks:{},
      capabilities:{direct_generation_providers:[],status_matrix:{},readiness:{}},generation_provider:{active:'disabled',adapter_loaded:false}});
    if(endpoint==='/api/history')return reply({schema_version:'fixture',items:[id,second].map(jobId=>({type:'semantic_action_workflow',id:jobId,state:initial,
      created_at:'2026-10-20',updated_at:'2026-10-20',unified_verdict:fixture.states[initial].unified_verdict})),limit:50,total:2,next_cursor:null,source:'offline fixture'});
    if(endpoint==='/api/protocol-sketches')return reply({schema_version:'fixture',items:[],count:0,raw_tamarin_from_caller_allowed:false,raw_protocol_dsl_from_caller_allowed:false});
    if(endpoint.startsWith('/api/generation-workflows/')&&method==='GET'){
      if(workflowReadError)return reply({error:'service_unavailable',message:'受控后端暂不可用，请稍后重新读取'},503);
      const jobId=endpoint.split('/').at(-1);reads++;
      if(slowRestore&&jobId===id)await new Promise(r=>setTimeout(r,450));
      return reply(jobFor(jobId===second?'completed':pollTerminal&&reads>1?'cancelled':state,jobId));
    }
    if(endpoint.endsWith('/cancel')&&method==='POST'){state='cancelling';return reply(jobFor(state),202);}
    if(endpoint.endsWith('/semantic-fidelity')&&method==='POST')return reply({error:'invalid_request',message:'offline rejection: current review requires review and evidence'},400);
    if(method==='POST')throw Error('Unexpected mutation: '+endpoint);
    return reply({error:'offline_fixture_unavailable'},503);
  });
  page.on('pageerror',e=>checks.push({name:'uncaught browser error',passed:false,error:String(e)}));
  await page.goto(origin);await page.getByRole('navigation',{name:'工作区导航'}).waitFor();
  await page.getByRole('button',{name:'运行历史',exact:true}).click();
  await page.getByRole('button',{name:'打开任务',exact:true}).first().waitFor();
  const open=async(jobId=id)=>page.locator('.task-table > div').filter({has:page.locator('code',{hasText:jobId})}).getByRole('button',{name:'打开任务'}).click();
  return {page,context,open,setState:value=>{state=value;},getReads:()=>reads};
}
try{
  await check('restored active workflow keeps polling its current backend record',async()=>{
    const {page,context,open,getReads}=await pageFor('running',{pollTerminal:true});
    try{await open();await page.waitForTimeout(1250);assert.ok(getReads()>1,'restored running task only read once');
      await page.getByText('已取消',{exact:true}).first().waitFor();}finally{await page.screenshot({path:path.join(out,'restored-running.png')});await context.close();}
  });
  await check('cancel acknowledgement is followed until terminal cancellation',async()=>{
    const {page,context,open,setState,getReads}=await pageFor('running');
    try{await open();await page.getByRole('button',{name:'停止运行',exact:true}).click();setState('cancelled');
      await page.waitForTimeout(1250);assert.ok(getReads()>1,'cancelling receipt stopped polling');
      await page.getByText('已取消',{exact:true}).first().waitFor();}finally{await page.screenshot({path:path.join(out,'cancel.png')});await context.close();}
  });
  await check('invalid review input preserves backend execution state and user input',async()=>{
    const {page,context,open}=await pageFor('reviewable_rejected');
    try{await open();await page.getByText('高级验证详情与审核操作',{exact:true}).click();
      const field=page.locator('label').filter({hasText:'Ed25519 证据 JSON'}).locator('textarea');
      writeFileSync(path.join(out,'review-dom.html'),await page.content());await field.fill('{');
      await page.getByRole('button',{name:'验证独立审核与绑定证据',exact:true}).click();
      assert.match(await page.getByLabel('后端执行状态',{exact:true}).innerText(),/已拒绝/);
      assert.ok(!(await page.locator('.studio-review-summary').innerText()).includes('验证已有结果，正在等待独立保真审核'),'invalid JSON fabricated a new execution state');
      assert.equal(await field.inputValue(),'{');}finally{await page.screenshot({path:path.join(out,'review-rejected.png')});await context.close();}
  });
  await check('backend rejection preserves the signed review envelope and its original execution state',async()=>{
    const {page,context,open}=await pageFor('reviewable_rejected');
    try{await open();await page.getByText('高级验证详情与审核操作',{exact:true}).click();
      const field=page.locator('label').filter({hasText:'Ed25519 证据 JSON'}).locator('textarea');
      const value=JSON.stringify({review:{fixture:'exact opaque binding'},evidence:{fixture:'no valid signature'}});
      await field.fill(value);await page.getByRole('button',{name:'验证独立审核与绑定证据',exact:true}).click();
      await page.getByRole('alert').filter({hasText:'offline rejection'}).waitFor();
      assert.ok(await page.getByRole('alert').filter({hasText:'offline rejection'}).evaluate(e=>e===document.activeElement));
      assert.equal(await field.inputValue(),value);
      assert.ok(!(await page.locator('.studio-review-summary').innerText()).includes('验证已有结果，正在等待独立保真审核'));
    }finally{await context.close();}
  });
  await check('late history response cannot replace a newer selected task',async()=>{
    const {page,context,open}=await pageFor('completed',{slowRestore:true});
    try{await open();await open('b'.repeat(24));await page.waitForTimeout(600);
      await page.getByRole('navigation',{name:'协议工作流'}).getByRole('button',{name:/^协议原文/}).click();assert.equal(await page.locator('.studio-setup textarea').first().inputValue(),'Second task source must remain visible.');}
    finally{await page.screenshot({path:path.join(out,'concurrent-restore.png')});await context.close();}
  });
  await check('editing source while a history read is pending preserves the newer input',async()=>{
    const {page,context,open}=await pageFor('completed',{slowRestore:true});
    try{await open();await page.getByRole('button',{name:'协议任务',exact:true}).click();
      const field=page.locator('.studio-setup textarea').first();await field.fill('User edited this while the record was loading.');
      await page.waitForTimeout(650);await page.getByRole('navigation',{name:'协议工作流'}).getByRole('button',{name:/^协议原文/}).click();
      assert.equal(await field.inputValue(),'User edited this while the record was loading.');
      assert.equal(requests.filter(r=>r.method==='POST'&&!r.endpoint.endsWith('/cancel')&&!r.endpoint.endsWith('/semantic-fidelity')).length,0);
    }finally{await context.close();}
  });
  await check('paused state stays paused and explicit refresh only reads the current task',async()=>{
    const {page,context,open,getReads}=await pageFor('paused');
    try{await open();await page.getByText('已暂停，尚未完成验证',{exact:true}).first().waitFor();
      const before=getReads();await page.getByRole('button',{name:'刷新进度',exact:true}).first().click();
      await page.waitForTimeout(250);assert.equal(getReads(),before+1);
      assert.equal(await page.getByRole('button',{name:'下载已验收模型'}).count(),0);
    }finally{await context.close();}
  });
  await check('browser storage denial cannot crash restored workflow updates or discard the current input',async()=>{
    const {page,context,open}=await pageFor('running',{pollTerminal:true,blockedStorage:true});
    try{await open();await page.waitForTimeout(1250);await page.getByRole('navigation',{name:'协议工作流'}).getByRole('button',{name:/^协议原文/}).click();
      assert.equal(await page.locator('.studio-setup textarea').first().inputValue(),fixture.states.running.input.natural_language);
    }finally{await page.screenshot({path:path.join(out,'storage-denied.png')});await context.close();}
  });
  await check('history import preserves service errors instead of misreporting a missing task',async()=>{
    const {page,context}=await pageFor('completed',{workflowReadError:true});
    try{await page.getByLabel('导入外部任务 ID').fill('a'.repeat(24));
      await page.getByRole('button',{name:'从后端导入',exact:true}).click();
      await page.getByRole('alert').filter({hasText:'受控后端暂不可用'}).waitFor();
    }finally{await context.close();}
  });
  for(const panel of ['repairs','retrieval'])await check(`${panel}: real receipt and repair records remain readable at 360px and 1280px`,async()=>{
    const context=await browser.newContext(),page=await context.newPage();
    try{await page.goto(origin+'?panel='+panel);
      await page.getByRole('heading',{name:'流程与产物',exact:true}).waitFor();
      if(panel==='repairs')for(const text of ['候选已推进','重新验证完成','未达到'])assert.ok((await page.locator('.evidence-content').innerText()).includes(text));
      else {await page.getByText(/已发送至提供方（不代表模型采用）/).waitFor();assert.equal(await page.locator('.knowledge-bound').count(),6);}
      for(const width of [1280,360]){await page.setViewportSize({width,height:900});
        await page.waitForTimeout(300);
        assert.ok(await page.evaluate(()=>document.documentElement.scrollWidth<=innerWidth),`${panel} overflow at ${width}`);
        await page.screenshot({path:path.join(out,`${panel}-${width}.png`),fullPage:true});}
    }finally{await context.close();}
  });
}finally{
  writeFileSync(path.join(out,'browser-results.json'),JSON.stringify(checks,null,2));
  writeFileSync(path.join(out,'http-requests.json'),JSON.stringify(requests,null,2));
  console.log(JSON.stringify(checks,null,2));await browser.close();await server.close();
}
if(checks.some(x=>!x.passed))process.exitCode=1;
